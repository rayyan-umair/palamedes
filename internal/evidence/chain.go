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
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

	size    int64 // bytes up to the end of the last whole record
	torn    bool  // the only fault is a last line that was cut short
	unended bool  // the last record is whole but has no line end
}

// Incomplete reports whether the only fault is a last record cut short: an
// interrupted write, or one that is happening right now.
func (r Report) Incomplete() bool { return r.torn }

// Chain is the append-only log. Safe for concurrent use.
type Chain struct {
	mu   sync.Mutex
	path string
	f    *os.File
	seq  uint64
	head string
	size int64    // bytes of whole, verified records in the file
	tail []Record // recent records for the dashboard

	unlock func() // releases this process's hold on the chain (nil: read only)
}

// FileName is the evidence log's name inside the data directory.
const FileName = "evidence.log"

// ErrInUse is returned by Open while another process holds the chain. Two
// writers would each extend the chain from the same head and break it.
var ErrInUse = errors.New("evidence: another Palamedes is using this evidence log")

// Open opens or creates the chain in dir for writing, and holds it for this
// process until Close. An existing log is verified while loading; a broken
// log is not silently extended: Open returns an error that names the first
// bad record, so the break stays visible.
//
// One kind of damage is not tampering: a last line cut short because the
// computer lost power while it was being written. Those bytes are moved to
// a file next to the log and the recovery is itself recorded.
func Open(dir string) (*Chain, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	unlock, err := lockFile(filepath.Join(dir, "evidence.lock"))
	if err != nil {
		return nil, err
	}
	c := &Chain{path: filepath.Join(dir, FileName), head: Genesis, unlock: unlock}
	if err := c.load(); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

// OpenWait is Open, waiting up to limit for a previous copy of Palamedes to
// finish closing the chain.
func OpenWait(dir string, limit time.Duration) (*Chain, error) {
	for deadline := time.Now().Add(limit); ; time.Sleep(200 * time.Millisecond) {
		c, err := Open(dir)
		if !errors.Is(err, ErrInUse) || time.Now().After(deadline) {
			return c, err
		}
	}
}

// OpenRead opens the chain for reading and verifying only. It changes
// nothing on disk, so it is safe while Palamedes is running.
func OpenRead(dir string) (*Chain, error) {
	c := &Chain{path: filepath.Join(dir, FileName), head: Genesis}
	if _, err := os.Stat(c.path); err != nil {
		return nil, fmt.Errorf("evidence: no log in %s: %w", dir, err)
	}
	return c, nil
}

// load verifies the log, recovers from an interrupted write and opens the
// file for appending.
func (c *Chain) load() error {
	rep, err := c.scan(func(r Record) {
		c.seq, c.head = r.Seq, r.Hash
		c.remember(r)
	})
	if err != nil {
		return err
	}
	if !rep.OK && !rep.torn {
		return fmt.Errorf("evidence: log %s fails verification at record %d: %s", c.path, rep.BrokenAt, rep.Reason)
	}
	c.size = rep.size
	saved := ""
	if rep.torn {
		if saved, err = c.setAside(); err != nil {
			return err
		}
	}
	if c.f, err = os.OpenFile(c.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err != nil {
		return err
	}
	if rep.unended { // the last record is whole; only its line end is missing
		if _, err := c.f.Write([]byte("\n")); err != nil {
			return err
		}
		c.size++
	}
	if c.seq == 0 {
		if _, err := c.Append(KindGenesis, "", map[string]any{
			"product": version.Product, "version": version.Version,
			"format": version.EvidenceFormat, "note": "start of the evidence chain",
		}); err != nil {
			return err
		}
	}
	if saved != "" {
		_, err = c.Append(KindHealth, "recovery", map[string]string{
			"note": "the last write was interrupted (power loss or a forced stop); the incomplete record was set aside",
			"file": filepath.Base(saved),
		})
	}
	return err
}

// setAside moves the bytes after the last whole record to their own file.
func (c *Chain) setAside() (string, error) {
	data, err := os.ReadFile(c.path)
	if err != nil {
		return "", err
	}
	saved := c.path + ".torn-" + time.Now().UTC().Format("20060102T150405.000")
	if err := os.WriteFile(saved, data[c.size:], 0o600); err != nil {
		return "", err
	}
	return saved, os.Truncate(c.path, c.size)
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
	line = append(line, '\n')
	if _, err := c.f.Write(line); err != nil {
		// A full disk can leave half a line; take it back, so the next
		// record does not continue it.
		_ = os.Truncate(c.path, c.size)
		return Record{}, fmt.Errorf("evidence: write: %w", err)
	}
	c.size += int64(len(line))
	// The record is in the file: the chain continues from it even if the
	// disk could not confirm the write.
	c.seq, c.head = r.Seq, r.Hash
	c.remember(r)
	if err := c.f.Sync(); err != nil {
		return r, fmt.Errorf("evidence: sync: %w", err)
	}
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
	in := bufio.NewReaderSize(f, 64<<10)
	prev, want := Genesis, uint64(1)
	for offset := int64(0); ; {
		line, rerr := in.ReadBytes('\n')
		if rerr != nil && rerr != io.EOF {
			return rep, rerr
		}
		last := rerr == io.EOF // no line end: the end of the file
		offset += int64(len(line))
		if len(bytes.TrimSpace(line)) == 0 {
			if last {
				return rep, nil
			}
			rep.size = offset
			continue
		}
		var r Record
		fail := func(why string) (Report, error) {
			rep.OK, rep.BrokenAt, rep.Reason = false, want, why
			return rep, nil
		}
		if err := json.Unmarshal(line, &r); err != nil {
			if last {
				rep.torn = true
				return fail("the last record is incomplete (interrupted write); Palamedes sets it aside when it next starts")
			}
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
		rep.Records, rep.Head, rep.size, rep.unended = r.Seq, r.Hash, offset, last
		if last {
			return rep, nil
		}
	}
}

// Path returns the log's location on disk.
func (c *Chain) Path() string { return c.path }

// Close closes the log file and lets another process open it.
func (c *Chain) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var err error
	if c.f != nil {
		err = c.f.Close()
		c.f = nil
	}
	if c.unlock != nil {
		c.unlock()
		c.unlock = nil
	}
	return err
}
