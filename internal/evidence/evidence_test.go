// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/evidence/evidence_test.go
//  Description:  Tests that the evidence log is actually tamper-evident:
//                altered, removed and reordered records are caught, and a
//                chain rebuilt from scratch is caught by its checkpoints.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package evidence

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newChain(t *testing.T, n int) (*Chain, string) {
	t.Helper()
	dir := t.TempDir()
	c, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if _, err := c.Append(KindFinding, "F-1", map[string]int{"i": i}); err != nil {
			t.Fatal(err)
		}
	}
	return c, dir
}

func rewrite(t *testing.T, path string, edit func([]string) []string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if err := os.WriteFile(path, []byte(strings.Join(edit(lines), "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestIntactChainVerifies(t *testing.T) {
	c, _ := newChain(t, 5)
	defer c.Close()
	rep := c.Verify()
	if !rep.OK || rep.Records != 6 { // genesis + 5
		t.Fatalf("want 6 verified records, got %+v", rep)
	}
}

func TestAlteredRecordIsCaught(t *testing.T) {
	c, _ := newChain(t, 5)
	defer c.Close()
	rewrite(t, c.Path(), func(l []string) []string {
		l[3] = strings.Replace(l[3], `"i":2`, `"i":9`, 1)
		return l
	})
	rep := c.Verify()
	if rep.OK || rep.BrokenAt != 4 {
		t.Fatalf("want break at record 4, got %+v", rep)
	}
}

func TestRemovedRecordIsCaught(t *testing.T) {
	c, _ := newChain(t, 5)
	defer c.Close()
	rewrite(t, c.Path(), func(l []string) []string { return append(l[:2], l[3:]...) })
	if rep := c.Verify(); rep.OK {
		t.Fatal("a removed record went unnoticed")
	}
}

func TestReopenRefusesBrokenChain(t *testing.T) {
	c, dir := newChain(t, 3)
	path := c.Path()
	c.Close()
	rewrite(t, path, func(l []string) []string { l[0], l[1] = l[1], l[0]; return l })
	if _, err := Open(dir); err == nil {
		t.Fatal("Open extended a broken chain")
	}
}

// chop ends the log n bytes early, or adds bytes when extra is given.
func chop(t *testing.T, path string, n int, extra string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(data[:len(data)-n], extra...), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestInterruptedWriteIsRecovered(t *testing.T) {
	for name, damage := range map[string]struct {
		cut     int
		extra   string
		records uint64 // after recovery: whole ones, plus the note about it
	}{
		"half a record":       {40, "", 4},
		"zeros after a crash": {0, "\x00\x00\x00\x00", 5},
		"only a line end":     {1, "", 4}, // nothing lost, nothing to note
	} {
		t.Run(name, func(t *testing.T) {
			c, dir := newChain(t, 3) // genesis + 3
			path := c.Path()
			c.Close()
			chop(t, path, damage.cut, damage.extra)
			c, err := Open(dir)
			if err != nil {
				t.Fatalf("Palamedes could not start after an interrupted write: %v", err)
			}
			defer c.Close()
			if rep := c.Verify(); !rep.OK || rep.Records != damage.records {
				t.Fatalf("after recovery: %+v, want %d records", rep, damage.records)
			}
			if _, err := c.Append(KindNote, "", "next"); err != nil {
				t.Fatal(err)
			}
			if rep := c.Verify(); !rep.OK {
				t.Fatalf("the chain broke after recovery: %+v", rep)
			}
			torn, _ := filepath.Glob(path + ".torn-*")
			if want := map[bool]int{true: 1, false: 0}[name != "only a line end"]; len(torn) != want {
				t.Errorf("%d files set aside, want %d", len(torn), want)
			}
		})
	}
}

func TestDamageBeforeTheEndIsNotRecovered(t *testing.T) {
	c, dir := newChain(t, 3)
	path := c.Path()
	c.Close()
	rewrite(t, path, func(l []string) []string { l[2] = l[2][:30]; return l })
	if _, err := Open(dir); err == nil {
		t.Fatal("a damaged record in the middle was accepted")
	}
}

func TestOneWriterAtATime(t *testing.T) {
	c, dir := newChain(t, 1)
	if _, err := Open(dir); !errors.Is(err, ErrInUse) {
		t.Fatalf("a second writer got %v, want ErrInUse", err)
	}
	r, err := OpenRead(dir)
	if err != nil {
		t.Fatal(err)
	}
	if rep := r.Verify(); !rep.OK || rep.Records != 2 {
		t.Fatalf("reading beside the writer: %+v", rep)
	}
	if _, err := r.Append(KindNote, "", "x"); err == nil {
		t.Fatal("a read-only chain accepted a record")
	}
	go func() { time.Sleep(300 * time.Millisecond); c.Close() }()
	c2, err := OpenWait(dir, 10*time.Second)
	if err != nil {
		t.Fatalf("waiting for the first writer to close: %v", err)
	}
	c2.Close()
}

func TestCheckpointAnchorsTheChain(t *testing.T) {
	c, dir := newChain(t, 3)
	s, err := LoadSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	cp, err := c.Checkpoint(s, dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySignature(cp, s.PublicKey()); err != nil {
		t.Fatalf("fresh checkpoint does not verify: %v", err)
	}
	if rep := c.VerifyAnchored([]Checkpoint{cp}, s.PublicKey()); !rep.OK || rep.Anchored != 1 {
		t.Fatalf("anchored verification failed: %+v", rep)
	}

	// An attacker deletes the log and rebuilds a clean-looking chain.
	c.Close()
	if err := os.Remove(filepath.Join(dir, FileName)); err != nil {
		t.Fatal(err)
	}
	forged, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer forged.Close()
	for i := 0; i < 4; i++ {
		_, _ = forged.Append(KindFinding, "F-1", map[string]string{"forged": "yes"})
	}
	if rep := forged.Verify(); !rep.OK {
		t.Fatal("the forged chain should be internally consistent")
	}
	if rep := forged.VerifyAnchored([]Checkpoint{cp}, s.PublicKey()); rep.OK {
		t.Fatal("a rebuilt chain passed against an off-machine checkpoint")
	}
}

func TestTamperedCheckpointSignatureFails(t *testing.T) {
	c, dir := newChain(t, 1)
	defer c.Close()
	s, _ := LoadSigner(dir)
	cp, _ := c.Checkpoint(s, dir)
	cp.Head = strings.Repeat("a", 64)
	if err := VerifySignature(cp, ""); err == nil {
		t.Fatal("a checkpoint with an edited head kept a valid signature")
	}
}

func TestSignerPersists(t *testing.T) {
	dir := t.TempDir()
	a, err := LoadSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	if a.PublicKey() != b.PublicKey() {
		t.Fatal("the signing key changed between loads")
	}
}
