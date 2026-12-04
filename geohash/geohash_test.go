package geohash

import (
	"testing"
)

func TestKnownVectors(t *testing.T) {
	cases := []struct {
		lat, lon float64
		p        int
		want     string
	}{
		{42.605, -5.603, 5, "ezs42"},
		{57.64911, 10.40744, 11, "u4pruydqqvj"},
	}
	for _, c := range cases {
		if got := Encode(c.lat, c.lon, c.p); got != c.want {
			t.Errorf("Encode(%v,%v,%d) = %s want %s", c.lat, c.lon, c.p, got, c.want)
		}
		b, err := Decode(c.want)
		if err != nil {
			t.Fatal(err)
		}
		if c.lat < b.MinLat || c.lat > b.MaxLat || c.lon < b.MinLon || c.lon > b.MaxLon {
			t.Errorf("%s does not contain point", c.want)
		}
	}
}

func TestNeighbors(t *testing.T) {
	ns, err := Neighbors("dpz88g")
	if err != nil || len(ns) != 8 {
		t.Fatalf("%v %v", ns, err)
	}
	b, _ := Decode("dpz88g")
	for _, n := range ns {
		nb, _ := Decode(n)
		// Adjacent boxes touch the original.
		if nb.MinLat > b.MaxLat+1e-9 || nb.MaxLat < b.MinLat-1e-9 || nb.MinLon > b.MaxLon+1e-9 || nb.MaxLon < b.MinLon-1e-9 {
			t.Fatalf("%s is not adjacent to dpz88g", n)
		}
		if n == "dpz88g" {
			t.Fatal("neighbour equals cell")
		}
	}
	// Antimeridian wrap.
	ns, _ = Neighbors(Encode(0, 179.99, 4))
	wrapped := false
	for _, n := range ns {
		b, _ := Decode(n)
		if b.MinLon < 0 {
			wrapped = true
		}
	}
	if !wrapped {
		t.Fatal("no wrap across the antimeridian")
	}
}

func TestInvalid(t *testing.T) {
	if Valid("abc") || Valid("") || !Valid("dpz8") {
		t.Fatal("validation wrong") // 'a' is not in the alphabet
	}
}
