package ble

import (
	"sync/atomic"
	"testing"
	"time"
)

type boostDriver struct {
	*fakeDriver
	on, off atomic.Int32
}

func (d *boostDriver) Boost(_ string, on bool) {
	if on {
		d.on.Add(1)
	} else {
		d.off.Add(1)
	}
}

// Chatting leaves a connection alone; a file makes both ends ask for a
// fast one, once.
func TestBoostWhileMuchMoves(t *testing.T) {
	da, db := &boostDriver{fakeDriver: newFakeDriver(512)}, &boostDriver{fakeDriver: newFakeDriver(512)}
	ta, _ := New(Config{Driver: da})
	tb, _ := New(Config{Driver: db})
	ta.Start(&collect{})
	tb.Start(&collect{})
	defer ta.Close()
	defer tb.Close()
	connectFake(da.fakeDriver, db.fakeDriver, "toB", "toA")

	ta.Send("toB", make([]byte, 500))
	time.Sleep(100 * time.Millisecond)
	if da.on.Load()+db.on.Load() != 0 {
		t.Fatal("boosted for a message")
	}
	for range 20 {
		ta.Send("toB", make([]byte, 2500))
	}
	time.Sleep(200 * time.Millisecond)
	if da.on.Load() != 1 || db.on.Load() != 1 || da.off.Load() != 0 {
		t.Fatalf("boosts: %d sending, %d receiving", da.on.Load(), db.on.Load())
	}
}
