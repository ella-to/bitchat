package protocol

import (
	"errors"
	"unicode/utf8"
)

// MaxChannelNameLen bounds channel names.
const MaxChannelNameLen = 64

const (
	tlvChanName = 0x01
	tlvChanText = 0x02
)

// ChannelMessage is the payload of TypeChannelMessage: a public message
// in a named channel (e.g. "general" or a geohash channel "geo:dr5ru").
type ChannelMessage struct {
	Channel string
	Text    string
}

// Encode encodes the channel message TLV.
func (m *ChannelMessage) Encode() ([]byte, error) {
	if m.Channel == "" || len(m.Channel) > MaxChannelNameLen || !utf8.ValidString(m.Channel) || !utf8.ValidString(m.Text) {
		return nil, ErrMalformed
	}
	w := newTLV(2)
	if err := w.add(tlvChanName, []byte(m.Channel)); err != nil {
		return nil, err
	}
	if err := w.add(tlvChanText, []byte(m.Text)); err != nil {
		return nil, err
	}
	return w.bytes(), nil
}

// DecodeChannelMessage parses a channel message TLV.
func DecodeChannelMessage(b []byte) (*ChannelMessage, error) {
	m := &ChannelMessage{}
	err := readTLV(b, 2, func(t uint8, v []byte) error {
		switch t {
		case tlvChanName:
			if len(v) == 0 || len(v) > MaxChannelNameLen || !utf8.Valid(v) {
				return ErrMalformed
			}
			m.Channel = string(v)
		case tlvChanText:
			if !utf8.Valid(v) {
				return ErrMalformed
			}
			m.Text = string(v)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if m.Channel == "" || m.Text == "" {
		return nil, errors.New("protocol: channel message missing fields")
	}
	return m, nil
}

// ChannelFile is the payload of TypeChannelFile: a public file in a named
// channel. On the wire it is the channel's name (with a 1-byte length),
// then the file as in TypeFileTransfer.
type ChannelFile struct {
	Channel string
	File    File
}

// Encode encodes the channel file.
func (m *ChannelFile) Encode() ([]byte, error) {
	if m.Channel == "" || len(m.Channel) > MaxChannelNameLen || !utf8.ValidString(m.Channel) {
		return nil, ErrMalformed
	}
	f, err := m.File.Encode()
	if err != nil {
		return nil, err
	}
	b := make([]byte, 0, 1+len(m.Channel)+len(f))
	b = append(b, byte(len(m.Channel)))
	b = append(b, m.Channel...)
	return append(b, f...), nil
}

// DecodeChannelFile parses a channel file.
func DecodeChannelFile(b []byte) (*ChannelFile, error) {
	if len(b) < 1 || len(b) < 1+int(b[0]) {
		return nil, ErrShort
	}
	n := 1 + int(b[0])
	name, rest := b[1:n], b[n:]
	if len(name) == 0 || len(name) > MaxChannelNameLen || !utf8.Valid(name) {
		return nil, ErrMalformed
	}
	f, err := DecodeFile(rest)
	if err != nil {
		return nil, err
	}
	return &ChannelFile{Channel: string(name), File: *f}, nil
}
