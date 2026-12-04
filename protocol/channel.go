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
