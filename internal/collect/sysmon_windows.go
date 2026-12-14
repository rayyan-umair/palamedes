// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/collect/sysmon_windows.go
//  Description:  The Sysmon collector. It reads Windows 11's built-in Sysmon
//                (Microsoft-Windows-Sysmon/Operational) through the Windows
//                Event Log API in wevtapi.dll, polling once a second for
//                records newer than the last one seen, and normalizes event
//                IDs 1, 3, 5, 10, 11, 12, 13 and 22 into schema v1. It starts
//                at the newest record (no history replay) and reports a clear,
//                actionable error when Sysmon is missing or access is denied.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

//go:build windows

package collect

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"palamedes/internal/event"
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
	evtQueryForwardDirection = 0x100
	evtQueryReverseDirection = 0x200
	evtRenderEventXML        = 1

	errNoMoreItems        syscall.Errno = 259
	errInsufficientBuffer syscall.Errno = 122
	errAccessDenied       syscall.Errno = 5
	errEvtChannelNotFound syscall.Errno = 15007
	errEvtInvalidQuery    syscall.Errno = 15001
)

// Sysmon collects from the Sysmon event channel.
type Sysmon struct {
	Channel string
	last    uint64 // newest EventRecordID processed
}

// NewSysmon returns a collector for the standard Sysmon channel.
func NewSysmon() *Sysmon { return &Sysmon{Channel: SysmonChannel} }

// Name implements Collector.
func (s *Sysmon) Name() string { return "sysmon" }

// Heartbeat implements Collector.
func (s *Sysmon) Heartbeat() time.Duration { return 5 * time.Second }

// Run implements Collector.
func (s *Sysmon) Run(ctx context.Context, out chan<- event.Event) error {
	newest, err := s.newestRecord()
	if err != nil {
		return explain(err)
	}
	s.last = newest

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
				svcDetail = serviceProblem()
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
	var x sysmonXML
	if err := xml.Unmarshal([]byte(xmls[0]), &x); err != nil {
		return 0, err
	}
	return x.System.RecordID, nil
}

// poll reads every record newer than s.last and emits normalized events.
func (s *Sysmon) poll(ctx context.Context, out chan<- event.Event) error {
	q := fmt.Sprintf("*[System[EventRecordID > %d]]", s.last)
	h, err := evtQuery(s.Channel, q, evtQueryChannelPath|evtQueryForwardDirection)
	if err != nil {
		return err
	}
	defer evtClose(h)
	for {
		xmls, err := evtNext(h, 64)
		if err != nil {
			return err
		}
		if len(xmls) == 0 {
			return nil
		}
		for _, raw := range xmls {
			var x sysmonXML
			if err := xml.Unmarshal([]byte(raw), &x); err != nil {
				continue
			}
			if x.System.RecordID > s.last {
				s.last = x.System.RecordID
			}
			if e, ok := normalize(x); ok {
				if !send(ctx, out, e) {
					return ctx.Err()
				}
			}
		}
	}
}

// sysmonXML is the subset of the rendered event XML Palamedes reads.
type sysmonXML struct {
	System struct {
		EventID  int    `xml:"EventID"`
		RecordID uint64 `xml:"EventRecordID"`
		Computer string `xml:"Computer"`
	} `xml:"System"`
	Data []struct {
		Name  string `xml:"Name,attr"`
		Value string `xml:",chardata"`
	} `xml:"EventData>Data"`
}

// fields returns the event's data values by name. Sysmon writes "-" for
// values it does not know (a host name it never resolved, a user it could
// not look up); those become empty strings, which the schema means as unknown.
func (x sysmonXML) fields() map[string]string {
	m := make(map[string]string, len(x.Data))
	for _, d := range x.Data {
		v := strings.TrimSpace(d.Value)
		if v == "-" {
			v = ""
		}
		m[d.Name] = v
	}
	return m
}

// normalize maps one Sysmon record to schema v1.
func normalize(x sysmonXML) (event.Event, bool) {
	f := x.fields()
	t, err := time.Parse("2006-01-02 15:04:05.000", f["UtcTime"])
	if err != nil {
		t = time.Now().UTC()
	}
	e := event.Event{Time: t, Source: "sysmon", Host: x.System.Computer, User: f["User"],
		Key: f["ProcessGuid"], PID: atoi(f["ProcessId"]), Image: f["Image"]}
	switch x.System.EventID {
	case 1:
		e.Kind = event.ProcessStart
		e.CommandLine, e.Integrity = f["CommandLine"], f["IntegrityLevel"]
		e.ParentKey, e.PPID, e.ParentImage = f["ParentProcessGuid"], atoi(f["ParentProcessId"]), f["ParentImage"]
	case 3:
		if !strings.EqualFold(f["Initiated"], "true") {
			return e, false // inbound connections are not behaviour of this host's processes
		}
		e.Kind = event.Network
		e.DestIP, e.DestHost, e.DestPort, e.Protocol = f["DestinationIp"], f["DestinationHostname"], atoi(f["DestinationPort"]), f["Protocol"]
	case 5:
		e.Kind = event.ProcessEnd
	case 10:
		e.Kind = event.ProcessOpen
		e.Key, e.PID, e.Image = f["SourceProcessGUID"], atoi(f["SourceProcessId"]), f["SourceImage"]
		e.TargetKey, e.TargetImage, e.Access = f["TargetProcessGUID"], f["TargetImage"], f["GrantedAccess"]
	case 11:
		e.Kind = event.FileCreate
		e.Path = f["TargetFilename"]
	case 12, 13:
		e.Kind = event.Registry
		e.Path = f["TargetObject"]
		if v := f["Details"]; len(v) > 256 {
			e.Value = v[:256]
		} else {
			e.Value = v
		}
	case 22:
		e.Kind = event.DNS
		e.DestHost = f["QueryName"]
	default:
		return e, false
	}
	return e, e.Validate() == nil
}

// serviceProblem returns "" when a Sysmon service is running, otherwise a
// description of what is wrong. Built-in and standalone Sysmon register as
// Sysmon64 or Sysmon.
func serviceProblem() string {
	for _, name := range []string{"Sysmon64", "Sysmon"} {
		cmd := exec.Command("sc.exe", "query", name)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
		out, err := cmd.Output()
		if err != nil {
			continue // 1060: no such service; try the other name
		}
		if strings.Contains(string(out), "RUNNING") {
			return ""
		}
		return "the " + name + " service is not running"
	}
	return "no Sysmon service is installed"
}

// explain turns Event Log API errors into actionable messages.
func explain(err error) error {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case errEvtChannelNotFound:
			return errors.New("Sysmon is not enabled: run scripts\\enable-sysmon.ps1 as administrator")
		case errAccessDenied:
			return errors.New("access to the Sysmon log was denied: add your account to the 'Event Log Readers' group or run as administrator")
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
	r, _, err := procEvtNext.Call(results, uintptr(n), uintptr(unsafe.Pointer(&handles[0])), 0, 0, uintptr(unsafe.Pointer(&returned)))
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

func atoi(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}
