// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/collect/sysmon_windows.go
//  Description:  The Sysmon collector. It reads Windows 11's built-in Sysmon
//                (Microsoft-Windows-Sysmon/Operational) through the Windows
//                Event Log API in wevtapi.dll, polling once a second for
//                records newer than the last one seen, and normalizes event
//                IDs 1, 3, 5, 10, 11, 13 and 22 into schema v1 (parsing is
//                in sysmon_parse.go). It starts at the newest record (no
//                history replay), picks up where it was after a restart of
//                the sensor, follows the log when it is cleared, leaves out
//                Palamedes' own work, watches the Sysmon service
//                through the Service Control Manager, and reports a clear,
//                actionable error when Sysmon is missing or access is denied.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

//go:build windows

package collect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
	"time"
	"unsafe"

	"palamedes/internal/event"
	"palamedes/internal/platform"
)

// SysmonChannel is the event channel of built-in and standalone Sysmon.
const SysmonChannel = "Microsoft-Windows-Sysmon/Operational"

var (
	wevtapi       = syscall.NewLazyDLL("wevtapi.dll")
	procEvtQuery  = wevtapi.NewProc("EvtQuery")
	procEvtNext   = wevtapi.NewProc("EvtNext")
	procEvtRender = wevtapi.NewProc("EvtRender")
	procEvtClose  = wevtapi.NewProc("EvtClose")
)

const (
	evtQueryChannelPath      = 0x1
	evtQueryReverseDirection = 0x200
	evtRenderEventXML        = 1
	infinite                 = 0xFFFFFFFF

	errNoMoreItems         syscall.Errno = 259
	errInsufficientBuffer  syscall.Errno = 122
	errAccessDenied        syscall.Errno = 5
	errEvtChannelNotFound  syscall.Errno = 15007
	errEvtInvalidQuery     syscall.Errno = 15001
	errWMIInstanceNotFound syscall.Errno = 4201 // the log exists, but Windows has not started it
)

// Sysmon collects from the Sysmon event channel.
type Sysmon struct {
	Channel string
	last    uint64 // newest EventRecordID processed
	placed  bool   // last is set: a restarted collector resumes there
	self    *selfTree
}

// NewSysmon returns a collector for the standard Sysmon channel.
func NewSysmon() *Sysmon {
	exe, _ := os.Executable()
	return &Sysmon{Channel: SysmonChannel, self: newSelfTree(os.Getpid(), exe, fileSHA256(exe))}
}

// fileSHA256 returns the hex SHA-256 of a file, or "" if it cannot be read.
func fileSHA256(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Name implements Collector.
func (s *Sysmon) Name() string { return "sysmon" }

// Heartbeat implements Collector.
func (s *Sysmon) Heartbeat() time.Duration { return 5 * time.Second }

// Run implements Collector.
func (s *Sysmon) Run(ctx context.Context, out chan<- event.Event) error {
	if !s.placed {
		newest, err := s.newestRecord()
		if err != nil {
			return explain(err)
		}
		s.last, s.placed = newest, true
	}

	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	nextBeat, nextSvc := time.Now(), time.Now()
	svcDetail := ""
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case now := <-tick.C:
			detail := ""
			if err := s.poll(ctx, out); err != nil {
				detail = explain(err).Error()
			}
			// A stopped Sysmon service leaves its log readable but silent:
			// the collector would keep beating while seeing nothing. Fail
			// closed by checking the service itself every 30 seconds.
			if !now.Before(nextSvc) {
				_, svcDetail = platform.SysmonService()
				nextSvc = now.Add(30 * time.Second)
			}
			if detail == "" {
				detail = svcDetail
			}
			if !now.Before(nextBeat) || detail != "" {
				if !send(ctx, out, Beat(s.Name(), now, detail)) {
					return ctx.Err()
				}
				nextBeat = now.Add(s.Heartbeat())
			}
		}
	}
}

// newestRecord returns the EventRecordID of the newest record (0 if empty).
func (s *Sysmon) newestRecord() (uint64, error) {
	h, err := evtQuery(s.Channel, "*", evtQueryChannelPath|evtQueryReverseDirection)
	if err != nil {
		return 0, err
	}
	defer evtClose(h)
	xmls, err := evtNext(h, 1)
	if err != nil || len(xmls) == 0 {
		return 0, err
	}
	x, err := parseRecord(xmls[0])
	if err != nil {
		return 0, err
	}
	return x.System.RecordID, nil
}

// poll reads every record newer than s.last and emits normalized events.
func (s *Sysmon) poll(ctx context.Context, out chan<- event.Event) error {
	h, err := evtQuery(s.Channel, "*", evtQueryChannelPath|evtQueryReverseDirection)
	if err != nil {
		return err
	}
	defer evtClose(h)
	recs, newest, skipped, err := newer(func() ([]string, error) { return evtNext(h, 32) }, s.last)
	if err != nil {
		return err
	}
	for _, x := range recs {
		if e, ok := normalize(x); ok && !s.self.own(e, x.hashes()) {
			if !send(ctx, out, e) {
				return ctx.Err()
			}
		}
		s.last = x.System.RecordID
	}
	s.last = newest
	if skipped {
		return fmt.Errorf("fell more than %d records behind; the oldest of them were not read", maxCatchUp)
	}
	return nil
}

// explain turns Event Log API errors into actionable messages.
func explain(err error) error {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case errEvtChannelNotFound:
			return errors.New("Sysmon is not turned on: run `palamedes setup` (or scripts\\enable-sysmon.ps1 as administrator)")
		case errAccessDenied:
			return errors.New("this account may not read the Sysmon log: run `palamedes setup` and use Fix with approval (or scripts\\enable-sysmon.ps1)")
		case errWMIInstanceNotFound:
			return errors.New("the Sysmon log has not been started by Windows yet; if this stays, restart Windows")
		case errEvtInvalidQuery:
			return errors.New("the Sysmon query was rejected by the Event Log service")
		}
	}
	return err
}

// ── wevtapi wrappers ─────────────────────────────────────────────────────────

func evtQuery(channel, query string, flags uint32) (uintptr, error) {
	c, err := syscall.UTF16PtrFromString(channel)
	if err != nil {
		return 0, err
	}
	q, err := syscall.UTF16PtrFromString(query)
	if err != nil {
		return 0, err
	}
	h, _, callErr := procEvtQuery.Call(0, uintptr(unsafe.Pointer(c)), uintptr(unsafe.Pointer(q)), uintptr(flags))
	if h == 0 {
		return 0, callErr
	}
	return h, nil
}

// evtNext fetches up to n events and renders each as XML.
func evtNext(results uintptr, n int) ([]string, error) {
	handles := make([]uintptr, n)
	var returned uint32
	// The timeout only matters for subscriptions; a query's results are
	// finite, so INFINITE returns as soon as they are read (as Microsoft's
	// samples do), where 0 can fail with ERROR_TIMEOUT on a busy log.
	r, _, err := procEvtNext.Call(results, uintptr(n), uintptr(unsafe.Pointer(&handles[0])), infinite, 0, uintptr(unsafe.Pointer(&returned)))
	if r == 0 {
		if errors.Is(err, errNoMoreItems) {
			return nil, nil
		}
		return nil, err
	}
	out := make([]string, 0, returned)
	for _, h := range handles[:returned] {
		s, rerr := evtRenderXML(h)
		evtClose(h)
		if rerr == nil {
			out = append(out, s)
		}
	}
	return out, nil
}

func evtRenderXML(h uintptr) (string, error) {
	buf := make([]uint16, 4096)
	for {
		var used, props uint32
		r, _, err := procEvtRender.Call(0, h, evtRenderEventXML, uintptr(len(buf)*2),
			uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
		if r != 0 {
			return syscall.UTF16ToString(buf[:used/2]), nil
		}
		if errors.Is(err, errInsufficientBuffer) && used > uint32(len(buf)*2) {
			buf = make([]uint16, used/2+1)
			continue
		}
		return "", err
	}
}

func evtClose(h uintptr) { procEvtClose.Call(h) }
