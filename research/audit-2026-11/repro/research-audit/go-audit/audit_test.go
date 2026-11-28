package piano

import (
	"bytes"
	"encoding/binary"
	"math/rand"
	"testing"
)

func setup(t *testing.T, n uint64) (*Client, []byte) {
	c, err := New(n)
	if err != nil {
		t.Fatal(err)
	}
	db := make([]byte, n*RecordBytes)
	r := rand.New(rand.NewSource(7))
	r.Read(db)
	for j := uint64(0); j < c.SetSize; j++ {
		if err := c.Ingest(j, db[j*c.ChunkSize*RecordBytes:(j+1)*c.ChunkSize*RecordBytes]); err != nil {
			t.Fatal(err)
		}
	}
	return c, db
}

// (a) run random distinct queries until the client refuses; report where and why.
func TestAuditHorizon(t *testing.T) {
	for _, n := range []uint64{1024, 16384} {
		c, db := setup(t, n)
		r := rand.New(rand.NewSource(11))
		seen := map[uint64]bool{}
		ok := uint64(0)
		var lastErr error
		usedTags := map[uint32]int{}
		for {
			x := r.Uint64() % n
			if seen[x] {
				continue
			}
			seen[x] = true
			q, err := c.Prepare(x)
			if err != nil {
				lastErr = err
				break
			}
			if c.Pending.Hit >= 0 {
				usedTags[c.Hints[c.Pending.Hit].Tag]++
			}
			resp, err := Answer(db, q, c.ChunkSize, c.SetSize)
			if err != nil {
				t.Fatal(err)
			}
			ans, err := c.Recover(resp)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(ans, db[x*RecordBytes:(x+1)*RecordBytes]) {
				t.Fatalf("n=%d wrong record at query %d", n, ok)
			}
			ok++
		}
		reused := 0
		for _, v := range usedTags {
			if v > 1 {
				reused++
			}
		}
		t.Logf("n=%d horizon=%d backupPerGroup=%d: %d correct distinct queries before refusal (%v); hint tags used more than once: %d; misses=%d", n, c.Horizon, c.BackupPerGroup, ok, lastErr, reused, len(c.Misses))
	}
}

// (b) failure path: a prepared-but-unanswered query blocks everything (fail closed, no retry API).
func TestAuditPendingBlocks(t *testing.T) {
	c, _ := setup(t, 1024)
	q1, err := c.Prepare(5)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Prepare(5); err == nil {
		t.Fatal("second Prepare allowed while pending")
	} else {
		t.Logf("second Prepare after lost response: %v (len q1=%d); only recovery is a new client = full setup download", err, len(q1))
	}
	if _, err := c.Prepare(900); err == nil {
		t.Fatal("different-target Prepare allowed while pending")
	}
}

// (c) the client accepts any 1024-byte answer, caches it and programs the refreshed hint with it.
func TestAuditGarbageAnswerPoisons(t *testing.T) {
	c, db := setup(t, 1024)
	x := uint64(5)
	if _, err := c.Prepare(x); err != nil {
		t.Fatal(err)
	}
	hit := c.Pending.Hit
	garbage := make([]byte, RecordBytes)
	for i := range garbage {
		garbage[i] = 0xAA
	}
	ans, err := c.Recover(garbage)
	if err != nil {
		t.Fatal("garbage rejected:", err)
	}
	wrong := !bytes.Equal(ans, db[x*RecordBytes:(x+1)*RecordBytes])
	// repeat query: served from cache (wrong value), dummy on the wire
	q, _ := c.Prepare(x)
	resp, _ := Answer(db, q, c.ChunkSize, c.SetSize)
	again, _ := c.Recover(resp)
	// find another index covered by the poisoned (programmed) hint, in a different chunk
	h := c.Hints[hit]
	var y uint64
	found := false
	for chunk := uint64(0); chunk < c.SetSize && !found; chunk++ {
		if chunk == x/c.ChunkSize {
			continue
		}
		cand := chunk*c.ChunkSize + c.offset(h.Tag, chunk)
		// make sure no earlier hint covers cand so the poisoned one is selected
		first := -1
		for i := range c.Hints {
			hh := &c.Hints[i]
			if hh.Programmed && chunk == hh.Point/c.ChunkSize {
				continue
			}
			if c.offset(hh.Tag, chunk) == cand%c.ChunkSize {
				first = i
				break
			}
		}
		if first == hit {
			y, found = cand, true
		}
	}
	poisonedLater := false
	if found {
		q, err := c.Prepare(y)
		if err != nil {
			t.Fatal(err)
		}
		// does the later query put the earlier target x on the wire?
		containsX := false
		for i := 0; i < len(q); i += 8 {
			if binary.LittleEndian.Uint64(q[i:]) == x {
				containsX = true
			}
		}
		resp, _ := Answer(db, q, c.ChunkSize, c.SetSize)
		ans2, _ := c.Recover(resp)
		poisonedLater = !bytes.Equal(ans2, db[y*RecordBytes:(y+1)*RecordBytes])
		t.Logf("later query for y=%d through the refreshed hint: wrong=%v, wire query contains earlier target x=%v", y, poisonedLater, containsX)
	}
	t.Logf("garbage answer accepted without error: wrong record returned=%v; cached repeat still wrong=%v; later honest-server query via refreshed hint found=%v wrong=%v", wrong, !bytes.Equal(again, db[x*RecordBytes:(x+1)*RecordBytes]), found, poisonedLater)
}
