// Command bitchat is a terminal client for the bitchat-pq mesh.
//
//	bitchat -nick ali                                  # Bluetooth LE (macOS, Linux, Windows)
//	bitchat -nick ali -ble=false -lan                  # LAN multicast only
//	bitchat -nick ali -relay wss://relay.example/ws    # plus an internet relay
//	bitchat -nick ali -privacy                         # rotating addresses
//
// Type a line to broadcast it. Commands:
//
//	/msg <peer> <text>          end-to-end encrypted private message
//	/peers                      list known peers
//	/connect <peer>             establish a post-quantum session
//	/join <channel>             join a channel ("general", "geo:dr5ru", "*")
//	/geo <lat> <lon> [level]    join the location channel around a position
//	/c <channel> <text>         post to a channel
//	/gcreate <name> <peer...>   create a private group
//	/groups                     list groups
//	/g <group> <text>           message a group (group = name or ID prefix)
//	/nick <name>                change nickname
//	/whoami                     show your peer ID and fingerprint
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
	"strconv"
	"strings"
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
	defaultID := "bitchat.id"
	if dir, err := os.UserConfigDir(); err == nil {
		defaultID = filepath.Join(dir, "bitchat-pq", "identity")
	}
	var relays listFlag
	flag.Var(&relays, "relay", "internet relay WebSocket URL (repeatable)")
	var (
		privacy  = flag.Bool("privacy", false, "privacy mode: rotating addresses, identity-free presence")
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
	for _, r := range relays {
		ts = append(ts, ws.NewClient(r, ws.ClientConfig{}))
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
		Privacy:               *privacy,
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
			fmt.Println("/msg <peer> <text> | /peers | /connect <peer> | /join <chan> | /geo <lat> <lon> [level] | /c <chan> <text>")
			fmt.Println("/gcreate <name> <peer...> | /groups | /g <group> <text> | /nick <name> | /whoami | /quit")
		case "/join":
			if err := node.JoinChannel(strings.Fields(rest)...); err != nil {
				fmt.Println("! ", err)
			}
		case "/geo":
			f := strings.Fields(rest)
			if len(f) < 2 {
				fmt.Println("! usage: /geo <lat> <lon> [level 2-7]")
				continue
			}
			lat, _ := strconv.ParseFloat(f[0], 64)
			lon, _ := strconv.ParseFloat(f[1], 64)
			level := 6
			if len(f) > 2 {
				level, _ = strconv.Atoi(f[2])
			}
			chans := bitchat.NearbyChannels(lat, lon, level)
			node.JoinChannel(chans...)
			fmt.Println("joined", chans[0], "and its 8 neighbours")
		case "/c":
			ch, text, _ := strings.Cut(strings.TrimSpace(rest), " ")
			if err := node.SendChannel(ch, text); err != nil {
				fmt.Println("! ", err)
			}
		case "/gcreate":
			f := strings.Fields(rest)
			if len(f) < 2 {
				fmt.Println("! usage: /gcreate <name> <peer...>")
				continue
			}
			var members []bitchat.PeerID
			for _, w := range f[1:] {
				if p, ok := resolve(node, w); ok {
					members = append(members, p)
				}
			}
			gid, err := node.CreateGroup(f[0], members...)
			if err != nil {
				fmt.Println("! ", err)
				continue
			}
			fmt.Println("created group", f[0], gid)
		case "/groups":
			for _, g := range node.Groups() {
				fmt.Printf("  %s  %-16s members=%d epoch=%d\n", g.ID, g.Name, len(g.Members), g.Epoch)
			}
		case "/g":
			who, text, _ := strings.Cut(strings.TrimSpace(rest), " ")
			gid, ok := resolveGroup(node, who)
			if !ok {
				continue
			}
			if _, err := node.SendGroup(gid, text); err != nil {
				fmt.Println("! ", err)
			}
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

func resolveGroup(n *bitchat.Node, s string) (bitchat.GroupID, bool) {
	for _, g := range n.Groups() {
		if strings.EqualFold(g.Name, s) || strings.HasPrefix(g.ID.String(), strings.ToLower(s)) {
			return g.ID, true
		}
	}
	fmt.Println("! no such group:", s)
	return bitchat.GroupID{}, false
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
		if p.Capabilities&protocol.CapRelay != 0 {
			state += ",relay"
		}
		fp := "anonymous"
		if len(p.Fingerprint) >= 16 {
			fp = p.Fingerprint[:16] + "…"
		}
		fmt.Printf("  %s  %-16s %-34s fp=%s\n", p.ID, p.Nickname, state, fp)
	}
}

// who returns a display name, falling back to the peer ID before the
// peer's nickname is known.
func who(nick string, id bitchat.PeerID) string {
	if nick != "" {
		return nick
	}
	return id.String()[:8]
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
			fmt.Printf("[%s] <%s>%s %s\n", ts, who(e.Nickname, e.From), mark, e.Text)
		case bitchat.PrivateMessage:
			via := ""
			if e.ViaCourier {
				via = " (delivered by courier)"
			}
			fmt.Printf("[%s] [private] <%s>%s %s\n", ts, who(e.Nickname, e.From), via, e.Text)
		case bitchat.ChannelMessage:
			fmt.Printf("[%s] [#%s] <%s> %s\n", ts, e.Channel, who(e.Nickname, e.From), e.Text)
		case bitchat.ChannelFileReceived:
			fmt.Printf("[%s] [#%s] <%s> sent %s (%d bytes)\n", ts, e.Channel, who(e.Nickname, e.From), e.File.Name, len(e.File.Content))
		case bitchat.GroupMessage:
			fmt.Printf("[%s] [group %s] <%s> %s\n", ts, e.GroupID.String()[:8], who(e.Nickname, e.From), e.Text)
		case bitchat.GroupJoined:
			fmt.Printf("[%s] * joined group %q (%s)\n", ts, e.Group.Name, e.Group.ID.String()[:8])
		case bitchat.GroupRemoved:
			fmt.Printf("[%s] * removed from group %s\n", ts, e.GroupID.String()[:8])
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
