package protocol

import (
	"bytes"
	"strings"
	"testing"
)

func TestChannelFile(t *testing.T) {
	in := ChannelFile{Channel: strings.Repeat("c", MaxChannelNameLen), File: File{ID: "1", Name: "a", MIME: "b", Content: []byte("data"), Meta: []byte("m")}}
	b, err := in.Encode()
	if err != nil {
		t.Fatal(err)
	}
	out, err := DecodeChannelFile(b)
	if err != nil || out.Channel != in.Channel || out.File.ID != "1" || !bytes.Equal(out.File.Content, in.File.Content) || string(out.File.Meta) != "m" {
		t.Fatalf("%+v %v", out, err)
	}
	for n := range b {
		DecodeChannelFile(b[:n]) // (must not panic)
	}
	for _, n := range []int{0, 1, MaxChannelNameLen + 1, 254, 255} { // the name's length, from a stranger
		DecodeChannelFile(append([]byte{byte(n)}, make([]byte, 300)...))
		if _, err := DecodeChannelFile([]byte{byte(n)}); err == nil {
			t.Fatalf("%d: no file, and no error", n)
		}
	}
	in.Channel += "c"
	if _, err := in.Encode(); err == nil {
		t.Fatal("a name that is too long was encoded")
	}
}
