package protocol

import (
	"bytes"
	"testing"
)

func TestFileMetaEncoding(t *testing.T) {
	o := FileOffer{ID: "x", Name: "n", MIME: "m", Size: 5000, PartSize: FilePartSize}
	for _, meta := range [][]byte{nil, {1}, bytes.Repeat([]byte{7}, MaxFileMeta)} {
		o.Meta = meta
		b, err := o.Encode()
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodeFileOffer(b)
		if err != nil || !got.Equal(&o) {
			t.Fatalf("%v %v", got, err)
		}
		for n := range b {
			DecodeFileOffer(b[:n]) // (must not panic)
		}
		f := File{ID: "x", Content: []byte("c"), Meta: meta}
		if b, err = f.Encode(); err != nil {
			t.Fatal(err)
		}
		g, err := DecodeFile(b)
		if err != nil || !bytes.Equal(g.Meta, meta) || string(g.Content) != "c" {
			t.Fatalf("%v %v", g, err)
		}
	}
	o.Meta = make([]byte, MaxFileMeta+1)
	if _, err := o.Encode(); err == nil {
		t.Fatal("too much meta accepted")
	}
	if _, err := (&File{Meta: o.Meta}).Encode(); err == nil {
		t.Fatal("too much meta accepted")
	}
}
