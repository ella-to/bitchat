// Command bitchat-relay runs a public bitchat-pq relay: an always-on mesh
// node that clients (and other relays) reach over WebSocket, bridging BLE
// meshes across the internet. It is also a courier: it stores envelopes for
// offline peers and delivers them when they come back.
//
// A relay needs no trust. Private traffic is end-to-end encrypted with the
// post-quantum session keys of the two endpoints and public traffic is
// ML-DSA signed, so the relay can only forward, delay or drop frames.
//
//	bitchat-relay -listen :8080
//	bitchat-relay -listen :443 -tls-cert cert.pem -tls-key key.pem
//	bitchat-relay -listen :8080 -peer wss://other-relay.example/ws   # federate
//
// Endpoints:
//
//	/ws       WebSocket endpoint for nodes (one binary message = one frame)
//	/healthz  liveness probe
//	/stats    JSON counters
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"ella.to/bitchat"
	"ella.to/bitchat/identity"
	"ella.to/bitchat/protocol"
	"ella.to/bitchat/transport"
	"ella.to/bitchat/transport/ble"
	"ella.to/bitchat/transport/udp"
	"ella.to/bitchat/transport/ws"
)

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

func main() {
	var peers listFlag
	var (
		listen     = flag.String("listen", ":8080", "HTTP listen address")
		idPath     = flag.String("id", "relay.id", "identity file (created if missing)")
		nick       = flag.String("nick", "relay", "nickname announced on the mesh")
		tlsCert    = flag.String("tls-cert", "", "TLS certificate (enables wss)")
		tlsKey     = flag.String("tls-key", "", "TLS private key")
		courier    = flag.Bool("courier", true, "store and forward envelopes for offline peers")
		transp     = flag.Bool("transparent", true, "relay without spending hops (clients see each other as direct neighbours)")
		syncWindow = flag.Duration("sync-window", 30*time.Minute, "how long broadcast and group traffic is kept for late joiners")
		syncItems  = flag.Int("sync-items", 5000, "maximum gossip sync items kept")
		maxConns   = flag.Int("max-conns", 1000, "maximum WebSocket clients")
		maxPerIP   = flag.Int("max-per-ip", 8, "maximum clients per IP address")
		rateFrames = flag.Float64("rate-frames", 300, "frames/s per client (negative = unlimited)")
		rateBytes  = flag.Float64("rate-bytes", 512*1024, "bytes/s per client (negative = unlimited)")
		trustProxy = flag.Bool("trust-proxy", false, "use X-Forwarded-For for per-IP limits (behind a reverse proxy)")
		announce   = flag.Duration("announce", time.Minute, "announce interval")
		useBLE     = flag.Bool("ble", false, "also join the local Bluetooth mesh")
		useLAN     = flag.Bool("lan", false, "also join the LAN multicast mesh")
		verbose    = flag.Bool("v", false, "debug logging")
	)
	flag.Var(&peers, "peer", "another relay to federate with (ws:// or wss:// URL, repeatable)")
	flag.Parse()

	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	id, err := identity.LoadOrCreate(*idPath)
	if err != nil {
		fatal(log, "identity", err)
	}

	server := ws.NewServer(ws.ServerConfig{
		MaxConns: *maxConns, MaxPerIP: *maxPerIP,
		RateFrames: *rateFrames, RateBytes: *rateBytes, TrustProxy: *trustProxy,
	})
	ts := []transport.Transport{server}
	for _, p := range peers {
		ts = append(ts, ws.NewClient(p, ws.ClientConfig{}))
	}
	if *useBLE {
		bt, err := ble.New(ble.Config{})
		if err != nil {
			fatal(log, "bluetooth", err)
		}
		ts = append(ts, bt)
	}
	if *useLAN {
		u, err := udp.New(udp.Config{})
		if err != nil {
			fatal(log, "lan", err)
		}
		ts = append(ts, u)
	}

	node, err := bitchat.New(bitchat.Config{
		Identity:         id,
		Nickname:         *nick,
		Transports:       ts,
		Courier:          *courier,
		Transparent:      *transp,
		SyncWindow:       *syncWindow,
		MaxSyncItems:     *syncItems,
		MaxSyncBytes:     64 << 20,
		Capabilities:     protocol.CapRelay,
		AnnounceInterval: *announce,
		Logger:           log.With("component", "mesh"),
	})
	if err != nil {
		fatal(log, "node", err)
	}
	if err := node.Start(); err != nil {
		fatal(log, "start", err)
	}
	go func() { // drain events; a relay has no UI
		for ev := range node.Events() {
			if l, ok := ev.(bitchat.LinkChanged); ok {
				log.Debug("link", "transport", l.Transport, "link", l.Link, "up", l.Up)
			}
		}
	}()

	started := time.Now()
	mux := http.NewServeMux()
	mux.Handle("/ws", server)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "ok") })
	mux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
		cur, total := server.Conns()
		st := node.Stats()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"peerID":           node.ID().String(),
			"fingerprint":      node.Fingerprint(),
			"uptimeSeconds":    int(time.Since(started).Seconds()),
			"clients":          cur,
			"clientsTotal":     total,
			"links":            st.Links,
			"peersOnline":      st.OnlinePeers,
			"peersKnown":       st.Peers,
			"syncItems":        st.SyncItems,
			"syncBytes":        st.SyncBytes,
			"courierEnvelopes": st.CourierEnvelopes,
			"courierBytes":     st.CourierBytes,
		})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprintf(w, "bitchat-pq relay %s\nfingerprint %s\nconnect: ws(s)://<this host>/ws\n", node.ID(), node.Fingerprint())
	})
	httpSrv := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}

	go func() {
		log.Info("relay listening", "addr", *listen, "peerID", node.ID().String(), "fingerprint", node.Fingerprint(),
			"courier", *courier, "transparent", *transp, "federation", len(peers))
		var err error
		if *tlsCert != "" {
			err = httpSrv.ListenAndServeTLS(*tlsCert, *tlsKey)
		} else {
			err = httpSrv.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fatal(log, "http", err)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	log.Info("shutting down")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	httpSrv.Shutdown(ctx)
	node.Close()
}

func fatal(log *slog.Logger, what string, err error) {
	log.Error(what, "err", err)
	os.Exit(1)
}
