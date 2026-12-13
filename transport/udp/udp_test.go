package udp

import (
	"errors"
	"testing"

	"ella.to/bitchat/transport"
)

type quiet struct{}

func (quiet) LinkUp(transport.Transport, transport.LinkID, transport.LinkInfo) {}
func (quiet) LinkDown(transport.Transport, transport.LinkID)                   {}
func (quiet) Frame(transport.Transport, transport.LinkID, []byte)              {}

// SendErr tells whether the last frame went out.
func TestSendErr(t *testing.T) {
	tr, err := New(Config{Group: "239.255.66.43:7276"})
	if err != nil {
		t.Fatal(err)
	}
	if err := tr.Start(quiet{}); err != nil {
		t.Skip("no multicast here:", err)
	}
	defer tr.Close()
	if err := tr.Send(linkID, make([]byte, 100<<10)); err == nil || !errors.Is(tr.SendErr(), err) {
		t.Fatalf("a frame larger than a datagram: send %v, SendErr %v", err, tr.SendErr())
	}
	if err := tr.Send(linkID, []byte("x")); err != nil {
		t.Skip("cannot send multicast here:", err)
	}
	if tr.SendErr() != nil {
		t.Fatal("SendErr still set after a send that worked:", tr.SendErr())
	}
}
