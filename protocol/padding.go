package protocol

// Padding uses PKCS#7-style trailing bytes (each padding byte holds the
// padding length) to round frames up to 256-byte buckets, hiding exact
// message length from passive observers. Frames larger than 2048 bytes are
// left unpadded (they are fragmented anyway).

var blockSizes = [...]int{256, 512, 768, 1024, 1280, 1536, 1792, 2048}

// Pad returns b padded to the next block size. b is modified in place when
// it has capacity.
func Pad(b []byte) []byte {
	target := len(b)
	for _, s := range blockSizes {
		if len(b) <= s {
			target = s
			break
		}
	}
	n := target - len(b)
	if n <= 0 || n > 255 {
		return b
	}
	for range n {
		b = append(b, byte(n))
	}
	return b
}

// unpaddedLen returns the length of b with padding removed, if b ends in a
// valid padding run.
func unpaddedLen(b []byte) (int, bool) {
	if len(b) == 0 {
		return 0, false
	}
	n := int(b[len(b)-1])
	if n == 0 || n > len(b) {
		return 0, false
	}
	for _, c := range b[len(b)-n:] {
		if int(c) != n {
			return 0, false
		}
	}
	return len(b) - n, true
}
