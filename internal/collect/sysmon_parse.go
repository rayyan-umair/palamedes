// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/collect/sysmon_parse.go
//  Description:  Turning a Sysmon record, as the Windows Event Log renders it
//                in XML, into one schema v1 event; reading only the new
//                records of a log; and the filter that keeps Palamedes' own
//                work (status checks, notifications) out of what it scores.
//                Kept free of Windows calls, so all of it is tested on every
//                platform.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package collect

import (
	"encoding/xml"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"palamedes/internal/event"
)

// parseRecord decodes one rendered record.
func parseRecord(raw string) (sysmonXML, error) {
	var x sysmonXML
	err := xml.Unmarshal([]byte(raw), &x)
	return x, err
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

// hashes returns the Hashes field of a process start ("SHA256=…").
func (x sysmonXML) hashes() string {
	for _, d := range x.Data {
		if d.Name == "Hashes" {
			return d.Value
		}
	}
	return ""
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
	case 13:
		// Values being set. Event 12 (keys created or opened for writing,
		// keys and values deleted) says nothing about what was changed.
		e.Kind = event.Registry
		e.Path, e.Value = f["TargetObject"], cut(f["Details"], 256)
	case 22:
		e.Kind = event.DNS
		e.DestHost = f["QueryName"]
	default:
		return e, false
	}
	return e, e.Validate() == nil
}

// cut shortens s to at most n bytes without splitting a character.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// maxCatchUp bounds how many records one read brings in, so a long pause
// (the computer slept, the service was down) cannot use up memory.
const maxCatchUp = 20000

// newer reads a log from its newest record backwards until it reaches last,
// and returns what is new, oldest first, with the newest record's number.
// Reading backwards touches only new records; asking the log for "numbers
// above last" makes Windows read all of it, every second. next returns the
// following batch, newest first, and nothing at the end of the log.
//
// A log whose newest number is below last was cleared (numbers start again
// at 1): everything in it is new.
func newer(next func() ([]string, error), last uint64) (recs []sysmonXML, newest uint64, skipped bool, err error) {
	newest = last
	for first := true; ; {
		batch, err := next()
		if err != nil {
			return nil, last, false, err
		}
		if len(batch) == 0 {
			break
		}
		done := false
		for _, raw := range batch {
			x, err := parseRecord(raw)
			if err != nil {
				continue
			}
			if first {
				first = false
				if newest = x.System.RecordID; newest < last {
					last = 0
				}
			}
			if x.System.RecordID <= last {
				done = true
				break
			}
			if len(recs) == maxCatchUp {
				skipped, done = true, true
				break
			}
			recs = append(recs, x)
		}
		if done {
			break
		}
	}
	slices.Reverse(recs)
	return recs, newest, skipped, nil
}

func atoi(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}

// helpers are the Windows tools Palamedes starts for its own work. Only
// these are followed as part of it. The browser it opens is not: what the
// person does there afterwards is theirs, and must be watched.
var helpers = map[string]bool{
	"conhost.exe": true, "netsh.exe": true, "powershell.exe": true, "reg.exe": true, "rundll32.exe": true,
	"schtasks.exe": true, "shutdown.exe": true, "sysmon.exe": true, "taskkill.exe": true, "tasklist.exe": true,
	"wevtutil.exe": true, "whoami.exe": true,
}

// selfTree recognises Palamedes' own processes and the Windows tools they
// start, so its own work (a service check, a notification, a connection to
// an alert destination) never becomes behaviour it scores.
//
// This process is matched by process ID and image. Another copy (setup, or
// `palamedes open`) is matched by the SHA-256 that Sysmon computes of its
// file: the same bytes, whatever the name and folder. Their children are
// followed by Sysmon's process GUIDs, which Windows never reuses.
type selfTree struct {
	pid   int
	image string          // lower-case executable path of this process
	hash  string          // upper-case SHA-256 of this executable ("" if unknown)
	keys  map[string]bool // ProcessGuid of Palamedes' processes and their helpers
}

func newSelfTree(pid int, image, hash string) *selfTree {
	return &selfTree{pid: pid, image: strings.ToLower(image), hash: strings.ToUpper(hash), keys: map[string]bool{}}
}

// own reports whether e is Palamedes' own work, learning new members from
// process starts and forgetting them when they end. hashes is Sysmon's
// Hashes field ("SHA256=…"), present on process starts.
func (t *selfTree) own(e event.Event, hashes string) bool {
	if t == nil {
		return false
	}
	if e.Key != "" && !t.keys[e.Key] && e.PID == t.pid && (t.image == "" || strings.EqualFold(e.Image, t.image)) {
		t.keys[e.Key] = true // this process, first seen
	}
	switch e.Kind {
	case event.ProcessStart:
		if t.hash != "" && strings.Contains(strings.ToUpper(hashes), "SHA256="+t.hash) {
			t.keys[e.Key] = true
			return true
		}
		if t.keys[e.ParentKey] || (e.PPID == t.pid && strings.EqualFold(e.ParentImage, t.image)) {
			if helpers[e.Name()] && event.Protected(e.Image) {
				t.keys[e.Key] = true
			}
			return true // started by Palamedes; only helpers are followed further
		}
	case event.ProcessEnd:
		if t.keys[e.Key] {
			delete(t.keys, e.Key)
			return true
		}
	}
	return t.keys[e.Key]
}
