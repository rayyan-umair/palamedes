// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/store/journal.go
//  Description:  The local event store. Events are appended as JSON Lines to
//                one file per UTC day (events-2027-05-03.jsonl), written
//                through a buffer and flushed in batches, with a ring of recent
//                events kept in memory for the dashboard. Day files make
//                retention and "delete my data" exact and cheap: a day is
//                pruned by removing one file. Standard library only; see
//                docs/adr/0003-storage.md for why this replaces SQLite for now.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

// Package store persists the normalized event stream on the local machine.
package store

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"palamedes/internal/event"
)

const (
	filePrefix = "events-"
	fileSuffix = ".jsonl"
	dayLayout  = "2006-01-02"
)

// Stats describes what the store currently holds on disk.
type Stats struct {
	Files  int       `json:"files"`
	Bytes  int64     `json:"bytes"`
	Oldest time.Time `json:"oldest,omitempty"`
	Newest time.Time `json:"newest,omitempty"`
	Events uint64    `json:"events_written"` // since this process started
}

// Journal is an append-only, day-partitioned event store. It is safe for
// concurrent use.
type Journal struct {
	dir string

	mu      sync.Mutex
	day     string        // UTC day of the open file
	file    *os.File      // open day file, nil until first append
	w       *bufio.Writer // buffer in front of file
	written uint64

	ring    []event.Event // recent events, newest overwrites oldest
	ringPos int
	ringLen int
}

// Open opens (creating if needed) a journal in dir. ringSize bounds how many
// recent events are kept in memory for fast dashboard reads.
func Open(dir string, ringSize int) (*Journal, error) {
	if ringSize < 16 {
		ringSize = 16
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("store: create %s: %w", dir, err)
	}
	return &Journal{dir: dir, ring: make([]event.Event, ringSize)}, nil
}

// Dir returns the directory the journal writes to.
func (j *Journal) Dir() string { return j.dir }

// Append writes one event. The write is buffered; call Flush to force it to
// disk. The event is also added to the in-memory ring.
func (j *Journal) Append(e event.Event) error {
	line, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("store: encode: %w", err)
	}
	day := e.Time.UTC().Format(dayLayout)

	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.rotateLocked(day); err != nil {
		return err
	}
	if _, err := j.w.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("store: write: %w", err)
	}
	j.written++
	j.rememberLocked(e)
	return nil
}

// Remember adds an event that is already on disk to the in-memory ring
// (used after Replay at start-up).
func (j *Journal) Remember(e event.Event) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.rememberLocked(e)
}

func (j *Journal) rememberLocked(e event.Event) {
	j.ring[j.ringPos] = e
	j.ringPos = (j.ringPos + 1) % len(j.ring)
	if j.ringLen < len(j.ring) {
		j.ringLen++
	}
}

// rotateLocked makes sure the open file is the one for day. Caller holds mu.
func (j *Journal) rotateLocked(day string) error {
	if j.file != nil && j.day == day {
		return nil
	}
	if err := j.closeLocked(); err != nil {
		return err
	}
	name := filepath.Join(j.dir, filePrefix+day+fileSuffix)
	f, err := os.OpenFile(name, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("store: open %s: %w", name, err)
	}
	j.file, j.w, j.day = f, bufio.NewWriterSize(f, 64<<10), day
	if unended(name) { // a crash cut the last line short: do not continue it
		_ = j.w.WriteByte('\n')
	}
	return nil
}

// unended reports whether a file's last byte is not a line end.
func unended(name string) bool {
	f, err := os.Open(name)
	if err != nil {
		return false
	}
	defer f.Close()
	last := make([]byte, 1)
	if _, err := f.Seek(-1, io.SeekEnd); err != nil {
		return false // empty
	}
	_, err = f.Read(last)
	return err == nil && last[0] != '\n'
}

// Flush pushes buffered events to the operating system.
func (j *Journal) Flush() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.w == nil {
		return nil
	}
	return j.w.Flush()
}

// Close flushes and closes the open file.
func (j *Journal) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.closeLocked()
}

func (j *Journal) closeLocked() error {
	if j.file == nil {
		return nil
	}
	ferr := j.w.Flush()
	cerr := j.file.Close()
	j.file, j.w, j.day = nil, nil, ""
	return errors.Join(ferr, cerr)
}

// Recent returns up to n events from memory, newest first. When kinds is not
// empty only those kinds are returned.
func (j *Journal) Recent(n int, kinds ...event.Kind) []event.Event {
	j.mu.Lock()
	defer j.mu.Unlock()
	want := map[event.Kind]bool{}
	for _, k := range kinds {
		want[k] = true
	}
	out := make([]event.Event, 0, min(n, j.ringLen))
	for i := 0; i < j.ringLen && len(out) < n; i++ {
		idx := (j.ringPos - 1 - i + len(j.ring)) % len(j.ring)
		if e := j.ring[idx]; len(want) == 0 || want[e.Kind] {
			out = append(out, e)
		}
	}
	return out
}

// Replay calls fn for every stored event whose day is on or after since, in
// file order. It is used at start-up to rebuild the context graph.
func (j *Journal) Replay(since time.Time, fn func(event.Event) error) error {
	if err := j.Flush(); err != nil {
		return err
	}
	files, err := j.dayFiles()
	if err != nil {
		return err
	}
	cut := since.UTC().Format(dayLayout)
	for _, df := range files {
		if df.day < cut {
			continue
		}
		if err := replayFile(df.path, fn); err != nil {
			return err
		}
	}
	return nil
}

func replayFile(name string, fn func(event.Event) error) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		var e event.Event
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			continue // a torn final line after a crash is skipped, not fatal
		}
		if err := fn(e); err != nil {
			return err
		}
	}
	return sc.Err()
}

// Prune removes day files older than retain, relative to now.
func (j *Journal) Prune(now time.Time, retain time.Duration) (removed int, err error) {
	files, err := j.dayFiles()
	if err != nil {
		return 0, err
	}
	cut := now.Add(-retain).UTC().Format(dayLayout)
	j.mu.Lock()
	open := j.day
	j.mu.Unlock()
	for _, df := range files {
		if df.day < cut && df.day != open {
			if err := os.Remove(df.path); err != nil {
				return removed, err
			}
			removed++
		}
	}
	return removed, nil
}

// DeleteAll removes every stored event and clears the in-memory ring.
func (j *Journal) DeleteAll() error {
	j.mu.Lock()
	if err := j.closeLocked(); err != nil {
		j.mu.Unlock()
		return err
	}
	clear(j.ring)
	j.ringPos, j.ringLen = 0, 0
	j.mu.Unlock()

	files, err := j.dayFiles()
	if err != nil {
		return err
	}
	for _, df := range files {
		if err := os.Remove(df.path); err != nil {
			return err
		}
	}
	return nil
}

// Stats summarizes the files on disk.
func (j *Journal) Stats() Stats {
	_ = j.Flush()
	var s Stats
	files, _ := j.dayFiles()
	for _, df := range files {
		s.Files++
		if fi, err := os.Stat(df.path); err == nil {
			s.Bytes += fi.Size()
		}
		if t, err := time.Parse(dayLayout, df.day); err == nil {
			if s.Oldest.IsZero() || t.Before(s.Oldest) {
				s.Oldest = t
			}
			if t.After(s.Newest) {
				s.Newest = t
			}
		}
	}
	j.mu.Lock()
	s.Events = j.written
	j.mu.Unlock()
	return s
}

type dayFile struct{ day, path string }

// dayFiles lists the journal's day files, oldest first.
func (j *Journal) dayFiles() ([]dayFile, error) {
	entries, err := os.ReadDir(j.dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []dayFile
	for _, de := range entries {
		n := de.Name()
		if de.IsDir() || !strings.HasPrefix(n, filePrefix) || !strings.HasSuffix(n, fileSuffix) {
			continue
		}
		day := strings.TrimSuffix(strings.TrimPrefix(n, filePrefix), fileSuffix)
		out = append(out, dayFile{day: day, path: filepath.Join(j.dir, n)})
	}
	sort.Slice(out, func(a, b int) bool { return out[a].day < out[b].day })
	return out, nil
}
