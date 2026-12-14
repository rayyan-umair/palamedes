// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/graph/graph_test.go
//  Description:  Tests that any process can be traced to its origin and its
//                effects in one call (the milestone M2 definition of done).
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package graph

import (
	"testing"
	"time"

	"palamedes/internal/event"
)

func TestTraceOriginAndEffects(t *testing.T) {
	g := New()
	t0 := time.Now()
	p := func(at int, key, parent, image string) {
		g.Add(event.Event{Time: t0.Add(time.Duration(at) * time.Second), Kind: event.ProcessStart, Source: "t",
			Key: key, ParentKey: parent, Image: image})
	}
	p(0, "explorer", "", `C:\Windows\explorer.exe`)
	p(1, "word", "explorer", `C:\Office\WINWORD.EXE`)
	p(2, "cmd", "word", `C:\Windows\System32\cmd.exe`)
	p(3, "cu", "cmd", `C:\Windows\System32\certutil.exe`)
	g.Add(event.Event{Time: t0.Add(4 * time.Second), Kind: event.Network, Source: "t", Key: "cu", DestIP: "203.0.113.1"})
	g.Add(event.Event{Time: t0.Add(5 * time.Second), Kind: event.FileCreate, Source: "t", Key: "cu", Path: `C:\Temp\a.exe`})

	anc := g.Ancestry("cu", 10)
	if len(anc) != 4 || anc[0].Key != "explorer" || anc[3].Key != "cu" {
		t.Fatalf("ancestry root-first: %+v", anc)
	}
	tr := g.Trace("word", 3)
	rels := map[Relation]int{}
	for _, h := range tr.Effects {
		rels[h.Rel]++
	}
	if rels[Spawned] != 2 || rels[Connected] != 1 || rels[Wrote] != 1 {
		t.Fatalf("effects of word and its descendants: %v", rels)
	}
	if len(tr.Children) != 1 || tr.Children[0].Key != "cmd" {
		t.Fatalf("direct children: %+v", tr.Children)
	}
	if n := g.Prune(t0.Add(time.Hour)); n == 0 {
		t.Fatal("prune removed nothing")
	}
	if nodes, _ := g.Size(); nodes != 0 {
		t.Fatalf("%d nodes left after pruning everything", nodes)
	}
}
