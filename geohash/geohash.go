// Package geohash encodes coordinates as geohash strings (base32,
// interleaved longitude/latitude bits) for location channels.
package geohash

import (
	"errors"
	"strings"
)

const alphabet = "0123456789bcdefghjkmnpqrstuvwxyz"

// Channel precision levels (characters), matching bitchat's location
// channels.
const (
	Region       = 2 // ~1250 km
	Province     = 4 // ~40 km
	City         = 5 // ~5 km
	Neighborhood = 6 // ~1.2 km
	Block        = 7 // ~150 m
)

// Encode returns the geohash of lat/lon with the given number of
// characters (1..12).
func Encode(lat, lon float64, precision int) string {
	precision = max(1, min(12, precision))
	latLo, latHi := -90.0, 90.0
	lonLo, lonHi := -180.0, 180.0
	var sb strings.Builder
	bit, ch, even := 0, 0, true
	for sb.Len() < precision {
		if even {
			mid := (lonLo + lonHi) / 2
			if lon >= mid {
				ch = ch<<1 | 1
				lonLo = mid
			} else {
				ch <<= 1
				lonHi = mid
			}
		} else {
			mid := (latLo + latHi) / 2
			if lat >= mid {
				ch = ch<<1 | 1
				latLo = mid
			} else {
				ch <<= 1
				latHi = mid
			}
		}
		even = !even
		if bit++; bit == 5 {
			sb.WriteByte(alphabet[ch])
			bit, ch = 0, 0
		}
	}
	return sb.String()
}

// Box is a geohash cell.
type Box struct{ MinLat, MaxLat, MinLon, MaxLon float64 }

// Center returns the centre of the box.
func (b Box) Center() (lat, lon float64) {
	return (b.MinLat + b.MaxLat) / 2, (b.MinLon + b.MaxLon) / 2
}

// Decode returns the cell of a geohash.
func Decode(hash string) (Box, error) {
	b := Box{-90, 90, -180, 180}
	if hash == "" {
		return b, errors.New("geohash: empty")
	}
	even := true
	for _, c := range strings.ToLower(hash) {
		v := strings.IndexRune(alphabet, c)
		if v < 0 {
			return b, errors.New("geohash: invalid character")
		}
		for i := 4; i >= 0; i-- {
			set := v>>i&1 == 1
			if even {
				mid := (b.MinLon + b.MaxLon) / 2
				if set {
					b.MinLon = mid
				} else {
					b.MaxLon = mid
				}
			} else {
				mid := (b.MinLat + b.MaxLat) / 2
				if set {
					b.MinLat = mid
				} else {
					b.MaxLat = mid
				}
			}
			even = !even
		}
	}
	return b, nil
}

// Valid reports whether s is a geohash.
func Valid(s string) bool {
	if s == "" || len(s) > 12 {
		return false
	}
	_, err := Decode(s)
	return err == nil
}

// Neighbors returns the 8 cells around hash (N, NE, E, SE, S, SW, W, NW).
func Neighbors(hash string) ([]string, error) {
	b, err := Decode(hash)
	if err != nil {
		return nil, err
	}
	lat, lon := b.Center()
	dLat, dLon := b.MaxLat-b.MinLat, b.MaxLon-b.MinLon
	p := len(hash)
	var out []string
	for _, d := range [][2]float64{{1, 0}, {1, 1}, {0, 1}, {-1, 1}, {-1, 0}, {-1, -1}, {0, -1}, {1, -1}} {
		la := lat + d[0]*dLat
		lo := lon + d[1]*dLon
		if la > 90 || la < -90 {
			continue // no cell beyond the poles
		}
		if lo > 180 {
			lo -= 360
		} else if lo < -180 {
			lo += 360
		}
		out = append(out, Encode(la, lo, p))
	}
	return out, nil
}
