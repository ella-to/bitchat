package protocol

import (
	"encoding/binary"
	"fmt"
)

// TLV encoding: [type u8][length u16 or u32][value]. Unknown types are
// skipped by decoders for forward compatibility.

type tlvWriter struct {
	buf   []byte
	width int // 2 or 4
}

func newTLV(width int) *tlvWriter { return &tlvWriter{width: width} }

func (w *tlvWriter) add(t uint8, v []byte) error {
	max := 0xFFFF
	if w.width == 4 {
		max = MaxPayloadSize
	}
	if len(v) > max {
		return fmt.Errorf("protocol: tlv 0x%02x value too long (%d bytes)", t, len(v))
	}
	w.buf = append(w.buf, t)
	if w.width == 4 {
		w.buf = binary.BigEndian.AppendUint32(w.buf, uint32(len(v)))
	} else {
		w.buf = binary.BigEndian.AppendUint16(w.buf, uint16(len(v)))
	}
	w.buf = append(w.buf, v...)
	return nil
}

func (w *tlvWriter) bytes() []byte { return w.buf }

// readTLV iterates entries, calling fn for each. Values alias data.
func readTLV(data []byte, width int, fn func(t uint8, v []byte) error) error {
	for off := 0; off < len(data); {
		if off+1+width > len(data) {
			return ErrMalformed
		}
		t := data[off]
		off++
		var n int
		if width == 4 {
			n = int(binary.BigEndian.Uint32(data[off:]))
		} else {
			n = int(binary.BigEndian.Uint16(data[off:]))
		}
		off += width
		if n < 0 || off+n > len(data) {
			return ErrMalformed
		}
		if err := fn(t, data[off:off+n]); err != nil {
			return err
		}
		off += n
	}
	return nil
}
