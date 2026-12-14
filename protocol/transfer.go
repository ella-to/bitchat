package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"unicode/utf8"
)

// File transfers: a private file travels as an offer and numbered parts,
// which the receiver acknowledges, so it can be paced, resumed and watched
// (docs/PROTOCOL.md §8). Only peers with CapTransfer understand them; all of
// it is inside session messages.

const (
	// FilePartSize is how much of a file one part carries. The frame
	// around it stays within DefaultFrameSize.
	FilePartSize = 2400
	// TransferIDSize is the size of the short ID parts carry.
	TransferIDSize = 8

	maxOfferField = 255
	maxAckBitmap  = 64 // bytes
)

// TransferID names a transfer between two peers.
type TransferID [TransferIDSize]byte

// NewTransferID derives the transfer ID of a file ID.
func NewTransferID(fileID string) (t TransferID) {
	h := sha256.Sum256([]byte("bitchat-pq/v1/transfer" + fileID))
	copy(t[:], h[:])
	return t
}

var errTransfer = errors.New("protocol: malformed file transfer message")

// FileOffer announces a file and how it is cut.
type FileOffer struct {
	ID       string
	Name     string
	MIME     string
	Size     int
	PartSize int
	Hash     [sha256.Size]byte // of the content
	Meta     []byte            // File.Meta
}

// Equal reports whether two offers are the same.
func (o *FileOffer) Equal(p *FileOffer) bool {
	return o.ID == p.ID && o.Name == p.Name && o.MIME == p.MIME && o.Size == p.Size &&
		o.PartSize == p.PartSize && o.Hash == p.Hash && bytes.Equal(o.Meta, p.Meta)
}

// Parts returns the number of parts.
func (o *FileOffer) Parts() int { return (o.Size + o.PartSize - 1) / o.PartSize }

// PartLen returns the length of part i.
func (o *FileOffer) PartLen(i int) int { return min(o.PartSize, o.Size-i*o.PartSize) }

// Encode encodes the offer.
func (o *FileOffer) Encode() ([]byte, error) {
	if o.Size <= 0 || o.Size > MaxFileSize || o.PartSize <= 0 || o.PartSize > 1<<16-1 || o.Parts() > 1<<16-1 || len(o.Meta) > MaxFileMeta {
		return nil, ErrTooLarge
	}
	b := binary.BigEndian.AppendUint32(nil, uint32(o.Size))
	b = binary.BigEndian.AppendUint16(b, uint16(o.PartSize))
	b = append(b, o.Hash[:]...)
	for _, s := range []string{o.ID, o.Name, o.MIME} {
		if len(s) > maxOfferField {
			return nil, ErrTooLarge
		}
		b = append(b, uint8(len(s)))
		b = append(b, s...)
	}
	if len(o.Meta) > 0 {
		b = binary.BigEndian.AppendUint16(b, uint16(len(o.Meta)))
		b = append(b, o.Meta...)
	}
	return b, nil
}

// DecodeFileOffer parses an offer. Its size is within MaxFileSize.
func DecodeFileOffer(b []byte) (*FileOffer, error) {
	if len(b) < 6+sha256.Size {
		return nil, errTransfer
	}
	o := &FileOffer{Size: int(binary.BigEndian.Uint32(b)), PartSize: int(binary.BigEndian.Uint16(b[4:]))}
	copy(o.Hash[:], b[6:])
	b = b[6+sha256.Size:]
	for _, s := range []*string{&o.ID, &o.Name, &o.MIME} {
		if len(b) < 1 || len(b) < 1+int(b[0]) {
			return nil, errTransfer
		}
		*s, b = string(b[1:1+int(b[0])]), b[1+int(b[0]):]
		if !utf8.ValidString(*s) {
			return nil, errTransfer
		}
	}
	if len(b) >= 2 { // (optional; older versions end here)
		n := int(binary.BigEndian.Uint16(b))
		if n > MaxFileMeta || len(b) < 2+n {
			return nil, errTransfer
		}
		o.Meta = append([]byte(nil), b[2:2+n]...)
	}
	// Tiny parts would make the bookkeeping larger than the file.
	if o.ID == "" || o.Size <= 0 || o.Size > MaxFileSize || o.PartSize < 256 {
		return nil, errTransfer
	}
	return o, nil
}

// EncodeFilePart encodes part index of a transfer.
func EncodeFilePart(t TransferID, index int, data []byte) []byte {
	b := make([]byte, 0, TransferIDSize+2+len(data))
	b = append(b, t[:]...)
	b = binary.BigEndian.AppendUint16(b, uint16(index))
	return append(b, data...)
}

// DecodeFilePart parses a part. data is a slice of b.
func DecodeFilePart(b []byte) (t TransferID, index int, data []byte, err error) {
	if len(b) <= TransferIDSize+2 {
		return t, 0, nil, errTransfer
	}
	copy(t[:], b)
	return t, int(binary.BigEndian.Uint16(b[TransferIDSize:])), b[TransferIDSize+2:], nil
}

// File acknowledgement states.
const (
	FileAckGoOn     = 0 // Next and Later tell what has arrived
	FileAckComplete = 1 // the whole file has (now, or before)
	FileAckUnknown  = 2 // no such transfer here: offer it again
)

// FileAck tells the sender what has arrived: every part before Next, and
// those set in Later (bit 0 of byte 0 is part Next).
type FileAck struct {
	Transfer TransferID
	State    uint8
	Next     int
	Later    []byte
}

// Has reports whether the ack covers part i.
func (a *FileAck) Has(i int) bool {
	if i < a.Next {
		return true
	}
	i -= a.Next
	return i/8 < len(a.Later) && a.Later[i/8]&(1<<(i%8)) != 0
}

// SetLater marks part i, beyond Next, as arrived (if the ack has room).
func (a *FileAck) SetLater(i int) {
	if i -= a.Next; i < 0 || i/8 >= maxAckBitmap {
		return
	}
	for len(a.Later) <= i/8 {
		a.Later = append(a.Later, 0)
	}
	a.Later[i/8] |= 1 << (i % 8)
}

// Encode encodes the ack.
func (a *FileAck) Encode() []byte {
	b := append([]byte(nil), a.Transfer[:]...)
	b = append(b, a.State)
	b = binary.BigEndian.AppendUint16(b, uint16(a.Next))
	return append(b, a.Later...)
}

// DecodeFileAck parses an ack.
func DecodeFileAck(b []byte) (*FileAck, error) {
	if len(b) < TransferIDSize+3 || len(b) > TransferIDSize+3+maxAckBitmap {
		return nil, errTransfer
	}
	a := &FileAck{State: b[TransferIDSize], Next: int(binary.BigEndian.Uint16(b[TransferIDSize+1:]))}
	copy(a.Transfer[:], b)
	a.Later = append([]byte(nil), b[TransferIDSize+3:]...)
	return a, nil
}

// PingNonceSize is the size of the number a ping carries and a pong
// returns; whatever follows it in a ping is ballast.
const PingNonceSize = 8
