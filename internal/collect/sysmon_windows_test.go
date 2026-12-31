// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/collect/sysmon_windows_test.go
//  Description:  Runs the Event Log API wrappers against a log every Windows
//                machine has (System), so the calls the Sysmon collector
//                makes are exercised on the CI's Windows runner, which has
//                no Sysmon; and checks the actionable errors.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

//go:build windows

package collect

import (
	"strings"
	"testing"
)

func TestEventLogAPIReadsSystemLog(t *testing.T) {
	s := &Sysmon{Channel: "System"}
	newest, err := s.newestRecord()
	if err != nil || newest == 0 {
		t.Fatalf("newest System record = %d, %v", newest, err)
	}
	h, err := evtQuery("System", "*", evtQueryChannelPath|evtQueryReverseDirection)
	if err != nil {
		t.Fatal(err)
	}
	defer evtClose(h)
	xmls, err := evtNext(h, 5)
	if err != nil || len(xmls) == 0 {
		t.Fatalf("evtNext: %d records, %v", len(xmls), err)
	}
	for _, raw := range xmls {
		x, err := parseRecord(raw)
		if err != nil || x.System.RecordID == 0 || x.System.Computer == "" {
			t.Fatalf("record %q: %+v, %v", raw[:min(len(raw), 120)], x.System, err)
		}
	}
	// Reading what is new, as poll does it: the last few records only.
	q, err := evtQuery("System", "*", evtQueryChannelPath|evtQueryReverseDirection)
	if err != nil {
		t.Fatal(err)
	}
	defer evtClose(q)
	from := newest - min(newest, 5)
	recs, to, _, err := newer(func() ([]string, error) { return evtNext(q, 32) }, from)
	if err != nil || to < newest || len(recs) == 0 || recs[0].System.RecordID <= from {
		t.Fatalf("newer(%d) = %d records up to %d, %v", from, len(recs), to, err)
	}
}

func TestMissingChannelIsExplained(t *testing.T) {
	s := &Sysmon{Channel: "Palamedes-No-Such-Channel/Operational"}
	_, err := s.newestRecord()
	if err == nil {
		t.Fatal("a missing channel was not reported")
	}
	if msg := explain(err).Error(); !strings.Contains(msg, "setup") {
		t.Errorf("unhelpful error: %s", msg)
	}
}
