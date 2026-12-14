// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/evidence/chain.go
//  Description:  The tamper-evident evidence log. Every finding, action and
//                checkpoint is appended as one JSON line whose hash covers its
//                own content and the previous record's hash, so changing,
//                removing or reordering any record breaks every hash after it.
//
//                  hash(n) = SHA-256( n | time | kind | hash(n−1) | SHA-256(data) )
//
//                A chain on one machine can still be rebuilt end to end by an
//                attacker with admin rights. That is what signed checkpoints
//                (checkpoint.go) are for: they pin the chain head somewhere the
//                host cannot rewrite.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

// Package evidence implements the hash-chained, signed evidence log.
package evidence

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"palamedes/internal/version"
)

// Genesis is the "previous hash" of the first record.
var Genesis = strings.Repeat("0", 64)

// Kinds of evidence record.
const (
	KindGenesis    = "genesis"
	KindFinding    = "finding"
	KindAction     = "action"
	KindCheckpoint = "checkpoint"
	KindHealth     = "health"
	KindConfig     = "config"
	KindFeedback   = "feedback"
	KindNote       = "note"
	KindEgress     = "egress" // data sent off this computer: where, what, why
)

// Record is one entry in the chain.
type Record struct {
	Seq      uint64          `json:"seq"`
	Time     time.Time       `json:"time"`
	Kind     string          `json:"kind"`
	Ref      string          `json:"ref,omitempty"` // e.g. the finding id
	Data     json.RawMessage `json:"data"`
	DataHash string          `json:"data_hash"`
	Prev     string          `json:"prev"`
	Hash     string          `json:"hash"`
}

// computeHash returns the record hash from its fields (not from r.Hash).
func (r *Record) computeHash() string {
	h := sha256.New()
	fmt.Fprintf(h, "%d|%s|%s|%s|%s", r.Seq, r.Time.UTC().Format(time.RFC3339Nano), r.Kind, r.Prev, r.DataHash)
	return hex.EncodeToString(h.Sum(nil))
}

func dataHash(d []byte) string {
	s := sha256.Sum256(d)
	return hex.EncodeToString(s[:])
}

// Report is the outcome of verifying the chain.
type Report struct {
	OK        bool      `json:"ok"`
	Records   uint64    `json:"records"`
	Head      string    `json:"head"`
	BrokenAt  uint64    `json:"broken_at,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
	Anchored  int       `json:"anchored"` // checkpoints that matched
}

// Chain is the append-only log. Safe for concurrent use.
type Chain struct {
	mu   sync.Mutex
	path string
	f    *os.File
	seq  uint64
	head string
	tail []Record // recent records for the dashboard
}

// FileName is the evidence log's name inside the data directory.
const FileName = "evidence.log"

// Open opens or creates the chain in dir. An existing log is verified while
// loading; a broken log is not silently extended: Open returns an error that
// names the first bad record, so the break stays visible.
func Open(dir string) (*Chain, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	c := &Chain{path: filepath.Join(dir, FileName), head: Genesis}
	rep, err := c.scan(func(r Record) {
		c.seq, c.head = r.Seq, r.Hash
		c.remember(r)
	})
	if err != nil {
		return nil, err
	}
	if !rep.OK {
		return nil, fmt.Errorf("evidence: log %s fails verification at record %d: %s", c.path, rep.BrokenAt, rep.Reason)
	}
	f, err := os.OpenFile(c.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	c.f = f
	if c.seq == 0 {
		if _, err := c.Append(KindGenesis, "", map[string]any{
			"product": version.Product, "version": version.Version,
			"format": version.EvidenceFormat, "note": "start of the evidence chain",
		}); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// Append adds a record and syncs it to disk before returning. Evidence is low
// volume, so durability wins over batching here.
func (c *Chain) Append(kind, ref string, v any) (Record, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return Record{}, fmt.Errorf("evidence: encode %s: %w", kind, err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.f == nil {
		return Record{}, errors.New("evidence: chain is closed")
	}
	r := Record{Seq: c.seq + 1, Time: time.Now().UTC(), Kind: kind, Ref: ref,
		Data: data, DataHash: dataHash(data), Prev: c.head}
	r.Hash = r.computeHash()
	line, err := json.Marshal(r)
	if err != nil {
		return Record{}, err
	}
	if _, err := c.f.Write(append(line, '\n')); err != nil {
		return Record{}, fmt.Errorf("evidence: write: %w", err)
	}
	if err := c.f.Sync(); err != nil {
		return Record{}, fmt.Errorf("evidence: sync: %w", err)
	}
	c.seq, c.head = r.Seq, r.Hash
	c.remember(r)
	return r, nil
}

func (c *Chain) remember(r Record) {
	c.tail = append(c.tail, r)
	if len(c.tail) > 200 {
		c.tail = c.tail[len(c.tail)-200:]
	}
}

// Head returns the sequence number and hash of the newest record.
func (c *Chain) Head() (uint64, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.seq, c.head
}

// Tail returns up to n of the newest records, newest first.
func (c *Chain) Tail(n int) []Record {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Record, 0, min(n, len(c.tail)))
	for i := len(c.tail) - 1; i >= 0 && len(out) < n; i-- {
		out = append(out, c.tail[i])
	}
	return out
}

// Find returns the record with the given sequence number. Recent records
// come from memory; older ones from a scan of the file.
func (c *Chain) Find(seq uint64) (Record, bool) {
	c.mu.Lock()
	for i := len(c.tail) - 1; i >= 0; i-- {
		if c.tail[i].Seq == seq {
			r := c.tail[i]
			c.mu.Unlock()
			return r, true
		}
	}
	c.mu.Unlock()
	var found Record
	ok := false
	_, _ = c.scan(func(r Record) {
		if r.Seq == seq {
			found, ok = r, true
		}
	})
	return found, ok
}

// Each calls fn for every verified record, oldest first. It stops at the first
// broken link, so fn never sees a record that does not verify.
func (c *Chain) Each(fn func(Record)) error {
	_, err := c.scan(fn)
	return err
}

// Verify re-reads the whole log from disk and checks every link.
func (c *Chain) Verify() Report {
	c.mu.Lock()
	defer c.mu.Unlock()
	rep, err := c.scan(nil)
	if err != nil {
		return Report{OK: false, Reason: err.Error(), CheckedAt: time.Now().UTC()}
	}
	return rep
}

// scan reads the log, verifying each record and calling fn for valid ones.
// It stops at the first broken link.
func (c *Chain) scan(fn func(Record)) (Report, error) {
	rep := Report{OK: true, Head: Genesis, CheckedAt: time.Now().UTC()}
	f, err := os.Open(c.path)
	if errors.Is(err, os.ErrNotExist) {
		return rep, nil
	}
	if err != nil {
		return rep, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 16<<20)
	prev, want := Genesis, uint64(1)
	for sc.Scan() {
		if len(strings.TrimSpace(sc.Text())) == 0 {
			continue
		}
		var r Record
		fail := func(why string) (Report, error) {
			rep.OK, rep.BrokenAt, rep.Reason = false, want, why
			return rep, nil
		}
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			return fail("record is not valid JSON")
		}
		switch {
		case r.Seq != want:
			return fail(fmt.Sprintf("expected sequence %d, found %d (record removed or reordered)", want, r.Seq))
		case r.Prev != prev:
			return fail("previous-hash link does not match (record removed or altered before it)")
		case dataHash(r.Data) != r.DataHash:
			return fail("record content does not match its data hash (content altered)")
		case r.computeHash() != r.Hash:
			return fail("record hash does not match its fields (record altered)")
		}
		if fn != nil {
			fn(r)
		}
		prev, want = r.Hash, want+1
		rep.Records, rep.Head = r.Seq, r.Hash
	}
	return rep, sc.Err()
}

// Path returns the log's location on disk.
func (c *Chain) Path() string { return c.path }

// Close closes the log file.
func (c *Chain) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.f == nil {
		return nil
	}
	err := c.f.Close()
	c.f = nil
	return err
}
