package bitchat

import (
	"crypto/sha256"
	"errors"
	"slices"
	"time"

	"ella.to/bitchat/noise"
	"ella.to/bitchat/protocol"
)

// File transfers.
//
// A private file for a peer that is here goes out in numbered parts
// (protocol.FilePartSize), each its own session message, and the peer
// acknowledges what arrives. That buys, over one huge fragmented message:
//
//   - pacing: only as much is under way as the path carries in about
//     queueTarget, so a chat message or a call is not stuck behind a photo,
//     no queue overflows, and no relay's rate limit is hit;
//   - repair: a lost part is sent again, not the file;
//   - resumption: a transfer goes on where it was when the peer comes back;
//   - something to look at: TransferProgress events on both sides.
//
// Peers without protocol.CapTransfer get the file in one piece, and peers
// who are away in a courier envelope, as ever.

const (
	maxOutgoingTransfers = 64
	maxIncomingPerPeer   = 4
	maxIncomingTransfers = 64
	maxIncomingBytes     = 32 << 20
	// incomingIdle is how long a file that stopped arriving is kept, for
	// the rest to follow.
	incomingIdle = 10 * time.Minute

	transferTickEvery = 100 * time.Millisecond
	progressEvery     = 150 * time.Millisecond

	startWindow = 4.0
	minWindow   = 2.0
	maxWindow   = 256.0
	// queueTarget is how long parts may wait in queues along the way: long
	// enough to keep a slow radio busy, short enough to talk over.
	queueTarget = 400 * time.Millisecond

	firstRTO = 3 * time.Second
	minRTO   = time.Second
	maxRTO   = 20 * time.Second
	ackEvery = 2 // parts
)

type outPart struct {
	at       time.Time // last sent
	times    int
	inFlight bool
	acked    bool
}

type outTransfer struct {
	to    PeerID
	offer protocol.FileOffer
	tid   protocol.TransferID
	data  []byte

	parts     []outPart
	lost      []int // sent, not acknowledged, to go again
	next      int   // first part never sent
	inFlight  int
	doneBytes int

	offerAt time.Time
	offered bool // the peer answered our latest offer
	resumed bool // it may hold parts already: wait for that answer

	window       float64
	slowStart    bool
	lastCut      time.Time
	srtt, rttvar time.Duration
	minRTT       time.Duration
	backoff      int
	progressAt   time.Time // last sign of life from the peer, or start
	probedAt     time.Time

	meter     rateMeter
	lastEvent time.Time
}

type inKey struct {
	from PeerID
	tid  protocol.TransferID
}

type inTransfer struct {
	from      PeerID
	offer     protocol.FileOffer
	tid       protocol.TransferID
	parts     [][]byte
	got       int
	bytes     int
	next      int // first missing part
	highest   int
	unacked   int
	lastAt    time.Time
	meter     rateMeter
	lastEvent time.Time
}

// rateMeter measures bytes per second over about a second.
type rateMeter struct {
	start time.Time
	bytes int
	rate  float64
}

func (m *rateMeter) add(n int, now time.Time) {
	if m.start.IsZero() {
		m.start = now
		return // what came before the clock started does not count
	}
	m.bytes += n
	if d := now.Sub(m.start); d >= time.Second {
		m.settle(d)
		m.start, m.bytes = now, 0
	}
}

func (m *rateMeter) settle(d time.Duration) {
	r := float64(m.bytes) / d.Seconds()
	if m.rate == 0 {
		m.rate = r
	} else {
		m.rate = 0.6*m.rate + 0.4*r
	}
}

// finish gives the rate of a transfer that is over, however short.
func (m *rateMeter) finish(now time.Time) float64 {
	if d := now.Sub(m.start); m.rate == 0 && !m.start.IsZero() && m.bytes > 0 && d > time.Millisecond {
		m.settle(d)
	}
	return m.rate
}

// startTransfer sends a file in parts if the peer takes them, and reports
// whether it does.
func (n *Node) startTransfer(to PeerID, f *protocol.File) (bool, error) {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return true, errors.New("bitchat: node closed")
	}
	now := time.Now()
	tid := protocol.NewTransferID(f.ID)
	for _, t := range n.outgoing[to] {
		if t.tid == tid {
			// Asked to send again what is under way: at most a push.
			var outs []outFrame
			if now.Sub(t.progressAt) > n.rtoOf(t) {
				outs = n.resumeTransfersLocked(to, now)
			}
			n.mu.Unlock()
			n.transmit(outs)
			return true, nil
		}
	}
	p := n.peers[to]
	if p == nil || !p.online || p.caps&protocol.CapTransfer == 0 || len(f.Content) == 0 {
		n.mu.Unlock()
		return false, nil
	}
	if err := n.initiateErrLocked(to); err != nil {
		n.mu.Unlock()
		return true, err
	}
	t := &outTransfer{
		to: to, tid: tid, data: f.Content,
		offer: protocol.FileOffer{
			ID: f.ID, Name: f.Name, MIME: f.MIME, Size: len(f.Content),
			PartSize: protocol.FilePartSize, Hash: sha256.Sum256(f.Content), Meta: f.Meta,
		},
		window: startWindow, slowStart: true, progressAt: now,
	}
	if _, err := t.offer.Encode(); err != nil {
		n.mu.Unlock()
		return false, nil // e.g. a very long name: the old way takes it
	}
	count := 0
	for _, ts := range n.outgoing {
		count += len(ts)
	}
	if count >= maxOutgoingTransfers {
		n.mu.Unlock()
		return true, errors.New("bitchat: too many files are being sent")
	}
	t.parts = make([]outPart, t.offer.Parts())
	n.outgoing[to] = append(n.outgoing[to], t)
	n.progressLocked(t, now, true)
	outs := n.pumpLocked(to, now)
	n.mu.Unlock()
	n.transmit(outs)
	return true, nil
}

// CancelTransfer stops sending a file (its ID) to a peer.
func (n *Node) CancelTransfer(to PeerID, fileID string) {
	n.mu.Lock()
	var outs []outFrame
	tid := protocol.NewTransferID(fileID)
	for _, t := range n.outgoing[to] {
		if t.tid == tid {
			n.dropTransferLocked(t)
			outs = n.pumpLocked(to, time.Now())
			break
		}
	}
	n.mu.Unlock()
	n.transmit(outs)
}

func (n *Node) dropTransferLocked(t *outTransfer) {
	ts := slices.DeleteFunc(n.outgoing[t.to], func(o *outTransfer) bool { return o == t })
	if len(ts) == 0 {
		delete(n.outgoing, t.to)
		return
	}
	n.outgoing[t.to] = ts
}

func (n *Node) rtoOf(t *outTransfer) time.Duration {
	d := firstRTO
	if t.srtt > 0 {
		d = max(minRTO, t.srtt+4*t.rttvar)
	}
	return min(d<<min(t.backoff, 5), maxRTO)
}

// pumpLocked sends what the window allows of the first file waiting for a
// peer (one at a time: two would only slow each other down).
func (n *Node) pumpLocked(to PeerID, now time.Time) []outFrame {
	ts := n.outgoing[to]
	p := n.peers[to]
	if len(ts) == 0 || p == nil || !p.online {
		return nil // goes on when the peer is back
	}
	n.armTransfersLocked()
	s := n.sessions[to]
	if s == nil || s.sess == nil {
		return n.ensureSessionLocked(to)
	}
	t := ts[0]
	var outs []outFrame
	if now.Sub(t.probedAt) > linkProofRefresh {
		t.probedAt = now
		outs = append(outs, n.pingLinksLocked(p, s.sess, now)...)
	}
	if !t.offered && (t.offerAt.IsZero() || now.Sub(t.offerAt) > n.rtoOf(t)) {
		if !t.offerAt.IsZero() {
			t.backoff++
		}
		t.offerAt = now
		b, _ := t.offer.Encode()
		more, err := n.bulkFramesLocked(to, s.sess, protocol.NoiseFileOffer, b, now)
		if err != nil {
			return outs
		}
		outs = append(outs, marked(more, to, t.offer.ID)...)
	}
	if t.resumed && !t.offered {
		return outs
	}
	for t.inFlight < int(t.window) {
		i := -1
		for len(t.lost) > 0 && i < 0 {
			if l := t.lost[0]; !t.parts[l].acked && !t.parts[l].inFlight {
				i = l
			}
			t.lost = t.lost[1:]
		}
		if i < 0 {
			for t.next < len(t.parts) && t.parts[t.next].acked {
				t.next++
			}
			if t.next == len(t.parts) {
				break
			}
			i = t.next
			t.next++
		}
		off := i * t.offer.PartSize
		b := protocol.EncodeFilePart(t.tid, i, t.data[off:off+t.offer.PartLen(i)])
		more, err := n.bulkFramesLocked(to, s.sess, protocol.NoiseFilePart, b, now)
		if err != nil {
			t.lost = append(t.lost, i)
			break
		}
		outs = append(outs, more...)
		if t.inFlight == 0 {
			t.progressAt = now // the clock starts with something to answer
		}
		if t.meter.start.IsZero() {
			t.meter.start = now
		}
		pt := &t.parts[i]
		pt.at, pt.inFlight = now, true
		pt.times++
		t.inFlight++
	}
	return outs
}

// bulkFramesLocked encrypts a payload of a transfer and routes it: to a
// neighbour only on the link that is proven to reach it (if one is).
func (n *Node) bulkFramesLocked(to PeerID, sess *noise.Session, t protocol.NoisePayloadType, data []byte, now time.Time) ([]outFrame, error) {
	wire := n.addressOfLocked(to)
	ts := nowMillis()
	ct, err := sess.Encrypt(associatedData(n.curAddr(), wire, ts), protocol.EncodeNoisePayload(t, data))
	if err != nil {
		return nil, err
	}
	pkt, err := n.newPacketAt(protocol.TypeNoiseEncrypted, &wire, ct, false, ts)
	if err != nil {
		return nil, err
	}
	p := n.peers[to]
	links := n.linksToLocked(p, nil)
	if len(links) == 0 {
		return n.directedFramesLocked(pkt, to, nil)
	}
	if ts := n.outgoing[to]; n.routes.Mode != RouteKnown && len(ts) > 0 && ts[0].backoff > 1 {
		links = n.allLinksLocked() // silence: where it was heard, it is no more
	}
	if k, ok := n.bestLinkLocked(p, links, now); ok {
		links = []linkKey{k}
	}
	frames, err := n.encodeOwn(pkt)
	if err != nil {
		return nil, err
	}
	outs := make([]outFrame, 0, len(frames)*len(links))
	for _, f := range frames {
		for _, k := range links {
			outs = append(outs, outFrame{key: k, frame: f})
		}
	}
	return outs, nil
}

func (n *Node) handleFileAck(from PeerID, data []byte) {
	a, err := protocol.DecodeFileAck(data)
	if err != nil {
		return
	}
	now := time.Now()
	n.mu.Lock()
	var t *outTransfer
	for _, o := range n.outgoing[from] {
		if o.tid == a.Transfer {
			t = o
		}
	}
	if t == nil {
		n.mu.Unlock()
		return
	}
	switch a.State {
	case protocol.FileAckComplete:
		t.doneBytes = t.offer.Size
		if r := t.meter.finish(now); r > 0 {
			n.rateLocked(from, r, now)
		}
		n.dropTransferLocked(t)
		n.progressLocked(t, now, true)
		n.events.push(Delivered{PeerID: from, MessageID: t.offer.ID})
	case protocol.FileAckUnknown:
		// The peer started again, or never got the offer. Each stray part
		// is answered so: one new offer is enough.
		if now.Sub(t.offerAt) > max(t.srtt, 300*time.Millisecond) {
			n.restartLocked(t, now)
		}
	default:
		n.ackedLocked(t, a, now)
	}
	outs := n.pumpLocked(from, now)
	n.mu.Unlock()
	n.transmit(outs)
}

// restartLocked begins with a new offer, whose answer tells what the peer
// has.
func (n *Node) restartLocked(t *outTransfer, now time.Time) {
	t.offered, t.resumed, t.offerAt = false, true, time.Time{}
	t.progressAt = now
	t.meter = rateMeter{rate: t.meter.rate}
	t.loseAll()
	t.window, t.slowStart = startWindow, true
}

func (t *outTransfer) loseAll() {
	for i := range t.parts {
		if p := &t.parts[i]; p.inFlight {
			p.inFlight = false
			t.lost = append(t.lost, i)
		}
	}
	t.inFlight = 0
}

func (n *Node) ackedLocked(t *outTransfer, a *protocol.FileAck, now time.Time) {
	fresh := !t.offered && t.resumed // the answer to a new offer
	t.offered = true
	t.progressAt, t.backoff = now, 0
	newly, bytes := 0, 0
	var latest time.Time // when the latest part it acknowledges was sent
	var sample time.Duration
	for i := range t.parts {
		p := &t.parts[i]
		if !a.Has(i) {
			if fresh && p.acked { // the peer lost it
				p.acked = false
				t.doneBytes -= t.offer.PartLen(i)
				t.lost = append(t.lost, i)
			}
			continue
		}
		if p.acked {
			continue
		}
		p.acked = true
		newly++
		bytes += t.offer.PartLen(i)
		if p.inFlight {
			p.inFlight = false
			t.inFlight--
			if p.times == 1 && p.at.After(latest) {
				sample = now.Sub(p.at)
			}
			if p.at.After(latest) {
				latest = p.at
			}
		}
	}
	if newly > 0 {
		t.doneBytes += bytes
		t.meter.add(bytes, now)
		if t.meter.rate > 0 {
			n.rateLocked(t.to, t.meter.rate, now)
		}
		n.progressLocked(t, now, false)
	}
	if sample > 0 {
		t.measured(sample)
		// Grow while nothing queues up along the way, and give way when it
		// does (the idea of LEDBAT, RFC 6817).
		waiting := sample - t.minRTT
		switch {
		case t.slowStart && waiting < queueTarget/2:
			t.window += float64(newly)
		default:
			t.slowStart = false
			off := float64(queueTarget-waiting) / float64(queueTarget)
			t.window += max(off, -1) * float64(newly) / t.window
		}
		t.window = min(max(t.window, minWindow), maxWindow)
	}
	// A part sent well before one that arrived is lost. Relays shuffle
	// packets a little (RelayJitter).
	if !latest.IsZero() {
		slack := 150*time.Millisecond + t.srtt/4
		lost := false
		for i := range t.parts {
			if p := &t.parts[i]; p.inFlight && latest.Sub(p.at) > slack {
				p.inFlight = false
				t.inFlight--
				t.lost = append(t.lost, i)
				lost = true
			}
		}
		if lost && now.Sub(t.lastCut) > t.srtt {
			t.lastCut, t.slowStart = now, false
			t.window = max(t.window/2, minWindow)
		}
	}
}

func (t *outTransfer) measured(rtt time.Duration) {
	if t.minRTT == 0 || rtt < t.minRTT {
		t.minRTT = rtt
	}
	if t.srtt == 0 {
		t.srtt, t.rttvar = rtt, rtt/2
		return
	}
	d := t.srtt - rtt
	if d < 0 {
		d = -d
	}
	t.rttvar = (3*t.rttvar + d) / 4
	t.srtt = (7*t.srtt + rtt) / 8
}

// resumeTransfersLocked goes on with the files for a peer that is back, or
// that we have a new session with.
func (n *Node) resumeTransfersLocked(to PeerID, now time.Time) []outFrame {
	for _, t := range n.outgoing[to] {
		if t.offerAt.IsZero() && t.next == 0 {
			continue // not begun
		}
		n.restartLocked(t, now)
		t.backoff = 0
	}
	return n.pumpLocked(to, now)
}

// armTransfersLocked keeps the clock of the transfers running.
func (n *Node) armTransfersLocked() {
	if n.transferClock || n.closed {
		return
	}
	n.transferClock = true
	time.AfterFunc(transferTickEvery, n.transferTick)
}

func (n *Node) transferTick() {
	now := time.Now()
	n.mu.Lock()
	n.transferClock = false
	if n.closed {
		n.mu.Unlock()
		return
	}
	var outs []outFrame
	busy := false
	for to, ts := range n.outgoing {
		p := n.peers[to]
		if p == nil || !p.online {
			continue
		}
		busy = true
		t := ts[0]
		if t.inFlight > 0 && now.Sub(t.progressAt) > n.rtoOf(t) {
			// Silence: nothing gets through, or no longer on this link.
			t.progressAt = now
			t.backoff++
			t.loseAll()
			t.window, t.slowStart = minWindow, false
			t.probedAt = time.Time{}
			p.proven = nil
		}
		outs = append(outs, n.pumpLocked(to, now)...)
	}
	for _, in := range n.incoming {
		if in.unacked > 0 {
			busy = true
			if now.Sub(in.lastAt) >= transferTickEvery/2 {
				outs = append(outs, n.fileAckLocked(in)...)
			}
		}
	}
	if busy {
		n.armTransfersLocked()
	}
	n.mu.Unlock()
	n.transmit(outs)
}

func (n *Node) progressLocked(t *outTransfer, now time.Time, always bool) {
	if !always && now.Sub(t.lastEvent) < progressEvery {
		return
	}
	t.lastEvent = now
	n.events.push(TransferProgress{
		PeerID: t.to, ID: t.offer.ID, Name: t.offer.Name, MIME: t.offer.MIME, Meta: t.offer.Meta,
		Done: t.doneBytes, Size: t.offer.Size, Rate: t.meter.rate,
	})
}

// ---------------------------------------------------------------------------
// receiving

func (n *Node) sendAckLocked(to PeerID, a *protocol.FileAck) []outFrame {
	s := n.sessions[to]
	if s == nil || s.sess == nil {
		return nil
	}
	outs, err := n.encryptedFramesLocked(to, s.sess, protocol.NoiseFileAck, a.Encode(), "")
	if err != nil {
		return nil
	}
	return outs
}

func (n *Node) fileAckLocked(in *inTransfer) []outFrame {
	in.unacked = 0
	a := &protocol.FileAck{Transfer: in.tid, Next: in.next}
	for i := in.next; i <= in.highest && i < len(in.parts); i++ {
		if in.parts[i] != nil {
			a.SetLater(i)
		}
	}
	return n.sendAckLocked(in.from, a)
}

func (n *Node) handleFileOffer(from PeerID, data []byte) {
	o, err := protocol.DecodeFileOffer(data)
	if err != nil || validMessageID(o.ID) != nil {
		return
	}
	now := time.Now()
	k := inKey{from, protocol.NewTransferID(o.ID)}
	n.mu.Lock()
	var outs []outFrame
	in := n.incoming[k]
	switch {
	case n.wasDelivered(from, o.ID):
		delete(n.incoming, k)
		outs = n.sendAckLocked(from, &protocol.FileAck{Transfer: k.tid, State: protocol.FileAckComplete})
	case in != nil && in.offer.Equal(o):
		in.lastAt = now
		outs = n.fileAckLocked(in)
	default:
		delete(n.incoming, k)
		n.makeRoomLocked(from, o.Size)
		in = &inTransfer{from: from, offer: *o, tid: k.tid, parts: make([][]byte, o.Parts()), lastAt: now, highest: -1}
		n.incoming[k] = in
		n.arrivingLocked(in, now, true)
		outs = n.fileAckLocked(in)
	}
	n.mu.Unlock()
	n.transmit(outs)
}

// makeRoomLocked drops the files that stopped arriving the longest ago,
// first those of the peer that now sends another.
func (n *Node) makeRoomLocked(from PeerID, size int) {
	drop := func(of func(*inTransfer) bool) bool {
		var oldest *inTransfer
		for _, in := range n.incoming {
			if of(in) && (oldest == nil || in.lastAt.Before(oldest.lastAt)) {
				oldest = in
			}
		}
		if oldest == nil {
			return false
		}
		delete(n.incoming, inKey{oldest.from, oldest.tid})
		return true
	}
	mine := func(in *inTransfer) bool { return in.from == from }
	any := func(*inTransfer) bool { return true }
	count, total, theirs := 0, 0, 0
	tally := func() {
		count, total, theirs = len(n.incoming), 0, 0
		for _, in := range n.incoming {
			total += in.offer.Size
			if mine(in) {
				theirs++
			}
		}
	}
	for tally(); theirs >= maxIncomingPerPeer && drop(mine); tally() {
	}
	for tally(); (count >= maxIncomingTransfers || total+size > maxIncomingBytes) && drop(any); tally() {
	}
}

func (n *Node) handleFilePart(from PeerID, data []byte) {
	tid, i, part, err := protocol.DecodeFilePart(data)
	if err != nil {
		return
	}
	now := time.Now()
	k := inKey{from, tid}
	n.mu.Lock()
	in := n.incoming[k]
	var outs []outFrame
	var file *protocol.File
	switch {
	case in == nil:
		outs = n.sendAckLocked(from, &protocol.FileAck{Transfer: tid, State: protocol.FileAckUnknown})
	case i >= len(in.parts) || len(part) != in.offer.PartLen(i):
		// not a part of what was offered
	default:
		in.lastAt = now
		in.unacked++
		inOrder := i == in.highest+1 && in.next == i
		isNew := in.parts[i] == nil
		if isNew {
			in.parts[i] = append([]byte(nil), part...)
			in.got++
			in.bytes += len(part)
			in.highest = max(in.highest, i)
			in.meter.add(len(part), now)
			for in.next < len(in.parts) && in.parts[in.next] != nil {
				in.next++
			}
		}
		if in.got == len(in.parts) {
			delete(n.incoming, k)
			content := make([]byte, 0, in.offer.Size)
			for _, p := range in.parts {
				content = append(content, p...)
			}
			if sha256.Sum256(content) != in.offer.Hash {
				n.log.Debug("file does not match its offer", "peer", from)
				outs = n.sendAckLocked(from, &protocol.FileAck{Transfer: tid, State: protocol.FileAckUnknown})
				break
			}
			file = &protocol.File{ID: in.offer.ID, Name: in.offer.Name, MIME: in.offer.MIME, Meta: in.offer.Meta, Content: content}
			if r := in.meter.finish(now); r > 0 {
				n.rateLocked(from, r, now)
			}
			outs = n.sendAckLocked(from, &protocol.FileAck{Transfer: tid, State: protocol.FileAckComplete})
			n.arrivingLocked(in, now, true)
			break
		}
		if isNew {
			n.arrivingLocked(in, now, false)
		}
		// Say so at once when something is missing, and in the beginning,
		// when the sender waits for it.
		if in.unacked >= ackEvery || !inOrder || in.got <= int(startWindow) {
			outs = n.fileAckLocked(in)
		} else {
			n.armTransfersLocked()
		}
	}
	nick := ""
	if p := n.peers[from]; p != nil {
		nick = p.nickname
	}
	n.mu.Unlock()
	if file != nil && n.firstDelivery(from, file.ID) {
		n.events.push(FileReceived{From: from, Nickname: nick, Private: true, Verified: true, File: *file})
	}
	n.transmit(outs)
}

// ArrivingFile returns a file that is on its way from a peer, with what
// has arrived without a gap from its start: a picture can be shown while it
// comes. (The content is from that peer, but not yet known to be whole.)
func (n *Node) ArrivingFile(from PeerID, fileID string) (protocol.File, bool) {
	n.mu.Lock()
	in := n.incoming[inKey{from, protocol.NewTransferID(fileID)}]
	if in == nil {
		n.mu.Unlock()
		return protocol.File{}, false
	}
	o, parts := in.offer, in.parts[:in.next:in.next]
	n.mu.Unlock()
	// (Parts that arrived do not change.)
	f := protocol.File{ID: o.ID, Name: o.Name, MIME: o.MIME, Meta: o.Meta, Content: make([]byte, 0, len(parts)*o.PartSize)}
	for _, p := range parts {
		f.Content = append(f.Content, p...)
	}
	return f, true
}

func (n *Node) arrivingLocked(in *inTransfer, now time.Time, always bool) {
	if !always && now.Sub(in.lastEvent) < progressEvery {
		return
	}
	in.lastEvent = now
	n.events.push(TransferProgress{
		PeerID: in.from, ID: in.offer.ID, Name: in.offer.Name, MIME: in.offer.MIME, Meta: in.offer.Meta, Incoming: true,
		Done: in.bytes, Size: in.offer.Size, Rate: in.meter.rate,
	})
}

// expireTransfersLocked forgets files that stopped arriving.
func (n *Node) expireTransfersLocked(now time.Time) {
	for k, in := range n.incoming {
		if now.Sub(in.lastAt) > incomingIdle {
			delete(n.incoming, k)
		}
	}
}
