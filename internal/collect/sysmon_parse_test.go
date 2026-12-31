// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/collect/sysmon_parse_test.go
//  Description:  Tests for the Sysmon parser on records shaped exactly as
//                the Windows Event Log renders them (namespace, "-" for
//                unknown values, the GUID spellings of event 10), and for
//                the filter that leaves out Palamedes' own process tree.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package collect

import (
	"fmt"
	"strings"
	"testing"

	"palamedes/internal/event"
)

// record renders a Sysmon event the way EvtRender(EvtRenderEventXml) does.
func record(id int, recordID uint64, data map[string]string) string {
	var b strings.Builder
	fmt.Fprintf(&b, `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>`+
		`<Provider Name='Microsoft-Windows-Sysmon' Guid='{5770385f-c22a-43e0-bf4c-06f5698ffbd9}'/>`+
		`<EventID>%d</EventID><Version>5</Version><Level>4</Level><Task>%d</Task>`+
		`<TimeCreated SystemTime='2026-12-30T20:15:02.1234567Z'/><EventRecordID>%d</EventRecordID>`+
		`<Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>PALTEST</Computer>`+
		`<Security UserID='S-1-5-18'/></System><EventData>`, id, id, recordID)
	for k, v := range data {
		fmt.Fprintf(&b, `<Data Name='%s'>%s</Data>`, k, v)
	}
	b.WriteString(`</EventData></Event>`)
	return b.String()
}

func parse(t *testing.T, raw string) (event.Event, bool) {
	t.Helper()
	x, err := parseRecord(raw)
	if err != nil {
		t.Fatal(err)
	}
	return normalize(x)
}

func TestParseProcessStart(t *testing.T) {
	e, ok := parse(t, record(1, 4711, map[string]string{
		"UtcTime": "2026-12-30 20:15:02.123", "ProcessGuid": "{aaaa-1}", "ProcessId": "6120",
		"Image":       `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
		"CommandLine": `powershell -NoProfile -EncodedCommand VwByAGkAdABlAA==`, "User": `PALTEST\tester`,
		"IntegrityLevel": "Medium", "ParentProcessGuid": "{aaaa-0}", "ParentProcessId": "4100",
		"ParentImage": `C:\Windows\explorer.exe`,
	}))
	if !ok {
		t.Fatal("process start dropped")
	}
	if e.Kind != event.ProcessStart || e.PID != 6120 || e.PPID != 4100 || e.Key != "{aaaa-1}" || e.ParentKey != "{aaaa-0}" ||
		e.Host != "PALTEST" || e.User != `PALTEST\tester` || e.Integrity != "Medium" || !strings.Contains(e.CommandLine, "EncodedCommand") {
		t.Fatalf("got %+v", e)
	}
	if e.Time.Format("15:04:05.000") != "20:15:02.123" {
		t.Errorf("time = %v", e.Time)
	}
}

func TestHashesOfAProcessStart(t *testing.T) {
	x, err := parseRecord(record(1, 1, map[string]string{"Image": `C:\a.exe`, "Hashes": "SHA256=AB12"}))
	if err != nil || x.hashes() != "SHA256=AB12" {
		t.Fatalf("hashes = %q, %v", x.hashes(), err)
	}
}

func TestParseRecordID(t *testing.T) {
	x, err := parseRecord(record(5, 99, map[string]string{"ProcessGuid": "{b}", "Image": `C:\x.exe`}))
	if err != nil || x.System.RecordID != 99 || x.System.EventID != 5 {
		t.Fatalf("record id %d, event id %d, err %v", x.System.RecordID, x.System.EventID, err)
	}
}

func TestParseNetworkAndUnknownValues(t *testing.T) {
	e, ok := parse(t, record(3, 1, map[string]string{
		"UtcTime": "2026-12-30 20:15:02.123", "ProcessGuid": "{c}", "ProcessId": "1", "Image": `C:\p.exe`,
		"Initiated": "true", "Protocol": "tcp", "DestinationIp": "203.0.113.9", "DestinationHostname": "-", "DestinationPort": "443",
	}))
	if !ok || e.Kind != event.Network || e.DestIP != "203.0.113.9" || e.DestHost != "" || e.DestPort != 443 {
		t.Fatalf("got %+v, %v", e, ok)
	}
	if _, ok := parse(t, record(3, 2, map[string]string{"Initiated": "false", "DestinationIp": "10.0.0.1"})); ok {
		t.Error("an inbound connection was kept")
	}
}

func TestParseProcessAccessUsesGUIDSpellings(t *testing.T) {
	e, ok := parse(t, record(10, 1, map[string]string{
		"UtcTime": "2026-12-30 20:15:02.123", "SourceProcessGUID": "{src}", "SourceProcessId": "77",
		"SourceImage": `C:\Windows\System32\rundll32.exe`, "TargetProcessGUID": "{lsass}",
		"TargetImage": `C:\Windows\system32\lsass.exe`, "GrantedAccess": "0x1FFFFF",
	}))
	if !ok || e.Kind != event.ProcessOpen || e.Key != "{src}" || e.PID != 77 || e.TargetKey != "{lsass}" ||
		event.ExeName(e.TargetImage) != "lsass.exe" || e.Access != "0x1FFFFF" {
		t.Fatalf("got %+v, %v", e, ok)
	}
}

func TestParseFileRegistryDNS(t *testing.T) {
	base := map[string]string{"UtcTime": "2026-12-30 20:15:02.123", "ProcessGuid": "{d}", "ProcessId": "5", "Image": `C:\a.exe`}
	with := func(k, v string) map[string]string {
		m := map[string]string{}
		for a, b := range base {
			m[a] = b
		}
		m[k] = v
		return m
	}
	if e, _ := parse(t, record(11, 1, with("TargetFilename", `C:\Users\t\Downloads\x.ps1`))); e.Kind != event.FileCreate || !strings.HasSuffix(e.Path, "x.ps1") {
		t.Errorf("file: %+v", e)
	}
	long := strings.Repeat("v", 400)
	r := with("TargetObject", `HKU\S-1\Software\Microsoft\Windows\CurrentVersion\Run\X`)
	r["Details"] = long
	if e, _ := parse(t, record(13, 1, r)); e.Kind != event.Registry || len(e.Value) != 256 {
		t.Errorf("registry: kind %s, value length %d", e.Kind, len(e.Value))
	}
	if e, _ := parse(t, record(22, 1, with("QueryName", "example.com"))); e.Kind != event.DNS || e.DestHost != "example.com" {
		t.Errorf("dns: %+v", e)
	}
	if _, ok := parse(t, record(7, 1, base)); ok {
		t.Error("an event ID Palamedes does not read was kept")
	}
}

func TestCutKeepsCharactersWhole(t *testing.T) {
	if got := cut("ab"+strings.Repeat("é", 5), 5); got != "abé" {
		t.Errorf("cut = %q", got)
	}
}

func TestRegistryDeletesAreNotChanges(t *testing.T) {
	if _, ok := parse(t, record(12, 1, map[string]string{"EventType": "DeleteValue", "ProcessGuid": "{d}", "ProcessId": "5", "Image": `C:\a.exe`,
		"UtcTime": "2026-12-30 20:15:02.123", "TargetObject": `HKU\S-1\Software\Microsoft\Windows\CurrentVersion\Run\X`})); ok {
		t.Error("removing a Run entry was reported as adding one")
	}
}

// fakeLog serves records first…last, newest first, in batches, as EvtNext does.
func fakeLog(first, last uint64, reads *int) func() ([]string, error) {
	return func() ([]string, error) {
		var batch []string
		for ; len(batch) < 10 && last >= first && last > 0; last-- {
			batch = append(batch, record(5, last, nil))
			*reads++
		}
		return batch, nil
	}
}

func TestNewerReadsOnlyNewRecords(t *testing.T) {
	for _, c := range []struct {
		name              string
		first, last, from uint64
		want              int
		firstID           uint64
		maxReads          int
	}{
		{"nothing new", 1, 100000, 100000, 0, 0, 10},
		{"a few new, in a large log", 1, 100000, 99975, 25, 99976, 30},
		{"cleared log starts again at 1", 1, 7, 100000, 7, 1, 7},
		{"empty log", 1, 0, 50, 0, 0, 0},
		{"older records already dropped", 90, 100, 50, 11, 90, 11},
	} {
		t.Run(c.name, func(t *testing.T) {
			reads := 0
			recs, newest, skipped, err := newer(fakeLog(c.first, c.last, &reads), c.from)
			if err != nil || skipped || len(recs) != c.want || reads > c.maxReads {
				t.Fatalf("%d records, %d read, skipped %v, %v", len(recs), reads, skipped, err)
			}
			if want := max(c.last, 0); c.last > 0 && newest != want {
				t.Errorf("newest = %d, want %d", newest, want)
			}
			if c.last == 0 && newest != c.from {
				t.Errorf("an empty log moved the position to %d", newest)
			}
			for i, x := range recs {
				if x.System.RecordID != c.firstID+uint64(i) {
					t.Fatalf("record %d has number %d: not oldest first", i, x.System.RecordID)
				}
			}
		})
	}
	reads := 0
	recs, newest, skipped, _ := newer(fakeLog(1, maxCatchUp+500, &reads), 1)
	if !skipped || len(recs) != maxCatchUp || newest != maxCatchUp+500 || recs[len(recs)-1].System.RecordID != newest {
		t.Errorf("a long backlog: %d records, newest %d, skipped %v", len(recs), newest, skipped)
	}
}

func TestSelfTreeLeavesOutOwnWork(t *testing.T) {
	self := newSelfTree(500, `C:\Programs\Palamedes\palamedes.exe`, "ab12")
	start := func(key, parentKey string, pid, ppid int, image, parentImage string) event.Event {
		return event.Event{Kind: event.ProcessStart, Key: key, ParentKey: parentKey, PID: pid, PPID: ppid, Image: image, ParentImage: parentImage}
	}
	// A child started by Palamedes (a notification), and its own child.
	if !self.own(start("{ps}", "{pal}", 900, 500, `C:\Windows\System32\powershell.exe`, `C:\Programs\Palamedes\palamedes.exe`), "") {
		t.Error("Palamedes' child was not recognised")
	}
	if !self.own(start("{conhost}", "{ps}", 901, 900, `C:\Windows\System32\conhost.exe`, `C:\Windows\System32\powershell.exe`), "") {
		t.Error("a grandchild was not recognised")
	}
	if !self.own(event.Event{Kind: event.Network, Key: "{ps}", PID: 900, DestIP: "203.0.113.1"}, "") {
		t.Error("the child's connection was not left out")
	}
	// Palamedes' own connection (an alert delivery).
	if !self.own(event.Event{Kind: event.Network, Key: "{pal}", PID: 500, Image: `C:\Programs\Palamedes\palamedes.exe`, DestIP: "203.0.113.2"}, "") {
		t.Error("Palamedes' own connection was kept")
	}
	if !self.own(event.Event{Kind: event.ProcessEnd, Key: "{ps}", PID: 900}, "") || self.keys["{ps}"] {
		t.Error("an ended child was not forgotten")
	}
	// Someone else's process with a reused PID, and an unrelated process.
	if self.own(start("{x}", "{explorer}", 900, 4100, `C:\Windows\System32\powershell.exe`, `C:\Windows\explorer.exe`), "") {
		t.Error("a process that reused a child's PID was left out")
	}
	if self.own(event.Event{Kind: event.Network, Key: "{other}", PID: 500, Image: `C:\Temp\impostor.exe`, DestIP: "203.0.113.3"}, "") {
		t.Error("another image with Palamedes' PID was left out")
	}
	// The browser Palamedes opens: its start is Palamedes' doing, what
	// happens in it afterwards is not.
	if !self.own(start("{edge}", "{pal}", 910, 500, `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`, `C:\Programs\Palamedes\palamedes.exe`), "") {
		t.Error("opening the browser was scored")
	}
	if self.own(event.Event{Kind: event.Network, Key: "{edge}", PID: 910, DestIP: "203.0.113.4"}, "") ||
		self.own(start("{ps2}", "{edge}", 911, 910, `C:\Windows\System32\powershell.exe`, `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`), "") {
		t.Error("what happens in the browser Palamedes opened is not watched")
	}
	// Setup, running from another folder: the same file, and its checks.
	if !self.own(start("{setup}", "{explorer}", 920, 4100, `C:\Users\t\Downloads\Palamedes\bin\palamedes.exe`, `C:\Windows\explorer.exe`), "SHA256=AB12") ||
		!self.own(start("{who}", "{setup}", 921, 920, `C:\Windows\System32\whoami.exe`, `C:\Users\t\Downloads\Palamedes\bin\palamedes.exe`), "SHA256=FFFF") {
		t.Error("setup's own checks were scored")
	}
	if self.own(start("{fake}", "{explorer}", 930, 4100, `C:\Temp\palamedes.exe`, `C:\Windows\explorer.exe`), "SHA256=CD34") {
		t.Error("another program called palamedes.exe was left out")
	}
}
