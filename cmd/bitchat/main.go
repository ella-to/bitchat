// Command bitchat is a terminal client for the bitchat-pq mesh.
//
//	bitchat -nick ali              # Bluetooth LE (macOS, Linux, Windows)
//	bitchat -nick ali -ble=false -lan   # LAN multicast only (no Bluetooth)
//
// Type a line to broadcast it. Commands:
//
//	/msg <peer> <text>   end-to-end encrypted private message
//	/peers               list known peers
//	/connect <peer>      establish a post-quantum session
//	/nick <name>         change nickname
//	/whoami              show your peer ID and fingerprint
//	/quit
//
// <peer> is a peer ID, an ID prefix, or a nickname.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"ella.to/bitchat"
	"ella.to/bitchat/identity"
	"ella.to/bitchat/transport"
	"ella.to/bitchat/transport/ble"
	"ella.to/bitchat/transport/udp"
)

func main() {
	defaultID := "bitchat.id"
	if dir, err := os.UserConfigDir(); err == nil {
		defaultID = filepath.Join(dir, "bitchat-pq", "identity")
	}
	var (
		nick     = flag.String("nick", "", "nickname")
		idPath   = flag.String("id", defaultID, "identity file (created if missing)")
		useBLE   = flag.Bool("ble", true, "use Bluetooth LE")
		useLAN   = flag.Bool("lan", false, "use LAN UDP multicast")
		group    = flag.String("group", udp.DefaultGroup, "LAN multicast group")
		announce = flag.Duration("announce", 30*time.Second, "announce interval")
		unsigned = flag.Bool("unsigned", false, "do not sign public messages (saves 3.3 KB each)")
		verbose  = flag.Bool("v", false, "debug logging")
	)
	flag.Parse()

	logLevel := slog.LevelWarn
	if *verbose {
		logLevel = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: logLevel}))
	slog.SetDefault(logger)

	id, err := identity.LoadOrCreate(*idPath)
	if err != nil {
		fatal("identity: %v", err)
	}

	var ts []transport.Transport
	if *useBLE {
		bt, err := ble.New(ble.Config{})
		if err != nil {
			fatal("bluetooth: %v (try -ble=false -lan)", err)
		}
		ts = append(ts, bt)
	}
	if *useLAN {
		u, err := udp.New(udp.Config{Group: *group})
		if err != nil {
			fatal("lan: %v", err)
		}
		ts = append(ts, u)
	}
	if len(ts) == 0 {
		fatal("no transport enabled")
	}

	node, err := bitchat.New(bitchat.Config{
		Identity:              id,
		Nickname:              *nick,
		Transports:            ts,
		AnnounceInterval:      *announce,
		DisableMessageSigning: *unsigned,
		Logger:                logger,
	})
	if err != nil {
		fatal("%v", err)
	}
	if err := node.Start(); err != nil {
		fatal("%v", err)
	}
	fmt.Printf("bitchat-pq  id=%s  nick=%s\nfingerprint %s\n", node.ID(), node.Nickname(), node.Fingerprint())
	fmt.Println("type a message to broadcast, /help for commands")

	go printEvents(node)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	go func() {
		<-sig
		node.Close()
		os.Exit(0)
	}()

	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "/") {
			if err := node.SendPublic(line); err != nil {
				fmt.Println("! ", err)
			}
			continue
		}
		cmd, rest, _ := strings.Cut(line, " ")
		switch cmd {
		case "/quit", "/q":
			node.Close()
			return
		case "/help":
			fmt.Println("/msg <peer> <text> | /peers | /connect <peer> | /nick <name> | /whoami | /quit")
		case "/whoami":
			fmt.Printf("id=%s nick=%s\nfingerprint %s\n", node.ID(), node.Nickname(), node.Fingerprint())
		case "/nick":
			if err := node.SetNickname(strings.TrimSpace(rest)); err != nil {
				fmt.Println("! ", err)
			}
		case "/peers":
			listPeers(node)
		case "/connect":
			p, ok := resolve(node, strings.TrimSpace(rest))
			if !ok {
				continue
			}
			node.Connect(p)
		case "/msg", "/m":
			who, text, _ := strings.Cut(strings.TrimSpace(rest), " ")
			p, ok := resolve(node, who)
			if !ok {
				continue
			}
			if _, err := node.SendPrivate(p, text); err != nil {
				fmt.Println("! ", err)
			}
		default:
			fmt.Println("! unknown command, /help")
		}
	}
	node.Close()
}

func resolve(n *bitchat.Node, s string) (bitchat.PeerID, bool) {
	if id, err := bitchat.ParsePeerID(s); err == nil {
		return id, true
	}
	var match []bitchat.PeerInfo
	for _, p := range n.Peers() {
		if strings.HasPrefix(p.ID.String(), strings.ToLower(s)) || strings.EqualFold(p.Nickname, s) {
			match = append(match, p)
		}
	}
	switch len(match) {
	case 1:
		return match[0].ID, true
	case 0:
		fmt.Println("! no such peer:", s)
	default:
		fmt.Println("! ambiguous peer:", s)
	}
	return bitchat.PeerID{}, false
}

func listPeers(n *bitchat.Node) {
	ps := n.Peers()
	sort.Slice(ps, func(i, j int) bool { return ps[i].Nickname < ps[j].Nickname })
	if len(ps) == 0 {
		fmt.Println("(no peers yet)")
	}
	for _, p := range ps {
		state := "offline"
		if p.Online {
			state = "online"
		}
		if p.Direct {
			state += ",direct"
		}
		if p.HasSession {
			state += ",pq-session"
		}
		fmt.Printf("  %s  %-16s %-28s fp=%s…\n", p.ID, p.Nickname, state, p.Fingerprint[:16])
	}
}

func printEvents(n *bitchat.Node) {
	for ev := range n.Events() {
		ts := time.Now().Format("15:04:05")
		switch e := ev.(type) {
		case bitchat.PeerJoined:
			fmt.Printf("[%s] * %s (%s) joined\n", ts, e.Peer.Nickname, e.Peer.ID)
		case bitchat.PeerUpdated:
			fmt.Printf("[%s] * %s is now known as %s\n", ts, e.Peer.ID, e.Peer.Nickname)
		case bitchat.PeerLeft:
			fmt.Printf("[%s] * %s left\n", ts, e.Nickname)
		case bitchat.PublicMessage:
			mark := ""
			if !e.Verified {
				mark = " (unverified)"
			}
			fmt.Printf("[%s] <%s>%s %s\n", ts, e.Nickname, mark, e.Text)
		case bitchat.PrivateMessage:
			fmt.Printf("[%s] [private] <%s> %s\n", ts, e.Nickname, e.Text)
		case bitchat.Delivered:
			fmt.Printf("[%s] ✓ delivered to %s\n", ts, e.PeerID)
		case bitchat.SessionEstablished:
			fmt.Printf("[%s] * post-quantum session with %s (fp %s…)\n", ts, e.PeerID, e.Fingerprint[:16])
		case bitchat.SendFailed:
			fmt.Printf("[%s] ! message to %s failed: %s\n", ts, e.PeerID, e.Reason)
		case bitchat.LinkChanged:
			slog.Debug("link", "transport", e.Transport, "link", e.Link, "up", e.Up)
		}
	}
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "bitchat: "+format+"\n", args...)
	os.Exit(1)
}
