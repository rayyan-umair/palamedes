// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/graph/graph.go
//  Description:  The Context Graph: entities (processes, files, hosts,
//                registry keys) and the relationships between them over time.
//                It is the shared memory of every engine and the thing that
//                makes "what led to this?" a single call: Trace returns a
//                process's ancestry back to its origin and everything it and
//                its descendants touched. In-memory, rebuilt from the journal
//                at start-up, pruned by age.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

// Package graph maintains the context graph of entities and relationships.
package graph

import (
	"sort"
	"strings"
	"sync"
	"time"

	"palamedes/internal/event"
)

// NodeType classifies an entity.
type NodeType string

// Entity types.
const (
	Process NodeType = "process"
	File    NodeType = "file"
	Host    NodeType = "host"
	RegKey  NodeType = "registry"
)

// Relation names an edge.
type Relation string

// Relationships.
const (
	Spawned   Relation = "spawned"   // process → child process
	Connected Relation = "connected" // process → host
	Resolved  Relation = "resolved"  // process → host (DNS)
	Wrote     Relation = "wrote"     // process → file
	Read      Relation = "read"      // process → file
	Set       Relation = "set"       // process → registry key
	Opened    Relation = "opened"    // process → process (handle)
)

// Node is one entity.
type Node struct {
	Key         string    `json:"key"`
	Type        NodeType  `json:"type"`
	Label       string    `json:"label"`
	Image       string    `json:"image,omitempty"`
	CommandLine string    `json:"cmdline,omitempty"`
	PID         int       `json:"pid,omitempty"`
	User        string    `json:"user,omitempty"`
	First       time.Time `json:"first"`
	Last        time.Time `json:"last"`
	Ended       bool      `json:"ended,omitempty"`
}

// Edge is one relationship, aggregated: repeated observations bump Count.
type Edge struct {
	From  string    `json:"from"`
	To    string    `json:"to"`
	Rel   Relation  `json:"rel"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
	Count int       `json:"count"`
}

// Trace answers "what led to this, and what did it do?" for one process.
type Trace struct {
	Ancestry []Node `json:"ancestry"` // root first, the traced process last
	Children []Node `json:"children"` // direct child processes
	Effects  []Hop  `json:"effects"`  // what the process and its descendants touched
}

// Hop is an edge with both ends resolved, ready to display.
type Hop struct {
	From  Node      `json:"from"`
	To    Node      `json:"to"`
	Rel   Relation  `json:"rel"`
	Time  time.Time `json:"time"`
	Count int       `json:"count"`
}

// Graph is safe for concurrent use.
type Graph struct {
	mu    sync.RWMutex
	nodes map[string]*Node
	out   map[string]map[string]*Edge // from → (to|rel) → edge
	in    map[string]map[string]*Edge // to   → (from|rel) → edge
}

// New returns an empty graph.
func New() *Graph {
	return &Graph{
		nodes: make(map[string]*Node),
		out:   make(map[string]map[string]*Edge),
		in:    make(map[string]map[string]*Edge),
	}
}

// Add folds one event into the graph.
func (g *Graph) Add(e event.Event) {
	g.mu.Lock()
	defer g.mu.Unlock()

	switch e.Kind {
	case event.ProcessStart:
		n := g.touchLocked(e.Key, Process, e.Name(), e.Time)
		n.Image, n.CommandLine, n.PID, n.User = e.Image, e.CommandLine, e.PID, e.User
		if e.ParentKey != "" {
			p := g.touchLocked(e.ParentKey, Process, e.ParentName(), e.Time)
			if p.Image == "" {
				p.Image = e.ParentImage
			}
			g.linkLocked(e.ParentKey, e.Key, Spawned, e.Time)
		}
	case event.ProcessEnd:
		if n, ok := g.nodes[e.Key]; ok {
			n.Ended, n.Last = true, e.Time
		}
	case event.ProcessOpen:
		g.ensureProcLocked(e)
		t := g.touchLocked(e.TargetKey, Process, event.ExeName(e.TargetImage), e.Time)
		if t.Image == "" {
			t.Image = e.TargetImage
		}
		g.linkLocked(e.Key, e.TargetKey, Opened, e.Time)
	case event.Network, event.DNS:
		g.ensureProcLocked(e)
		hk := "host:" + strings.ToLower(e.Destination())
		g.touchLocked(hk, Host, e.Destination(), e.Time)
		rel := Connected
		if e.Kind == event.DNS {
			rel = Resolved
		}
		g.linkLocked(e.Key, hk, rel, e.Time)
	case event.FileCreate, event.FileRead:
		g.ensureProcLocked(e)
		fk := "file:" + strings.ToLower(e.Path)
		g.touchLocked(fk, File, baseLabel(e.Path), e.Time)
		rel := Wrote
		if e.Kind == event.FileRead {
			rel = Read
		}
		g.linkLocked(e.Key, fk, rel, e.Time)
	case event.Registry:
		g.ensureProcLocked(e)
		rk := "reg:" + strings.ToLower(e.Path)
		g.touchLocked(rk, RegKey, baseLabel(e.Path), e.Time)
		g.linkLocked(e.Key, rk, Set, e.Time)
	}
}

// ensureProcLocked makes sure the acting process of e exists as a node.
func (g *Graph) ensureProcLocked(e event.Event) {
	if e.Key == "" {
		return
	}
	n := g.touchLocked(e.Key, Process, e.Name(), e.Time)
	if n.Image == "" {
		n.Image = e.Image
	}
}

func (g *Graph) touchLocked(key string, t NodeType, label string, at time.Time) *Node {
	n, ok := g.nodes[key]
	if !ok {
		n = &Node{Key: key, Type: t, Label: label, First: at, Last: at}
		g.nodes[key] = n
		return n
	}
	if n.Label == "" {
		n.Label = label
	}
	if at.After(n.Last) {
		n.Last = at
	}
	return n
}

func (g *Graph) linkLocked(from, to string, rel Relation, at time.Time) {
	id := to + "|" + string(rel)
	if g.out[from] == nil {
		g.out[from] = make(map[string]*Edge)
	}
	if ed, ok := g.out[from][id]; ok {
		ed.Count++
		if at.After(ed.Last) {
			ed.Last = at
		}
		return
	}
	ed := &Edge{From: from, To: to, Rel: rel, First: at, Last: at, Count: 1}
	g.out[from][id] = ed
	if g.in[to] == nil {
		g.in[to] = make(map[string]*Edge)
	}
	g.in[to][from+"|"+string(rel)] = ed
}

// Node returns a copy of the node with key, if present.
func (g *Graph) Node(key string) (Node, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	n, ok := g.nodes[key]
	if !ok {
		return Node{}, false
	}
	return *n, true
}

// Parent returns the process that spawned key.
func (g *Graph) Parent(key string) (Node, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.parentLocked(key)
}

func (g *Graph) parentLocked(key string) (Node, bool) {
	for _, ed := range g.in[key] {
		if ed.Rel == Spawned {
			if p, ok := g.nodes[ed.From]; ok {
				return *p, true
			}
		}
	}
	return Node{}, false
}

// Ancestry returns the chain of processes that led to key, root first and key
// last. max bounds the walk (a defence against cycles from PID reuse).
func (g *Graph) Ancestry(key string, max int) []Node {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.ancestryLocked(key, max)
}

func (g *Graph) ancestryLocked(key string, max int) []Node {
	var chain []Node
	seen := map[string]bool{}
	cur, ok := g.nodes[key]
	for ok && len(chain) < max && !seen[cur.Key] {
		seen[cur.Key] = true
		chain = append(chain, *cur)
		var p Node
		p, ok = g.parentLocked(cur.Key)
		if ok {
			cur = g.nodes[p.Key]
		}
	}
	for i, k := 0, len(chain)-1; i < k; i, k = i+1, k-1 {
		chain[i], chain[k] = chain[k], chain[i]
	}
	return chain
}

// Trace returns key's ancestry, direct children and the effects of the
// process and its descendants up to depth levels down.
func (g *Graph) Trace(key string, depth int) Trace {
	g.mu.RLock()
	defer g.mu.RUnlock()
	t := Trace{Ancestry: g.ancestryLocked(key, 32), Children: []Node{}, Effects: []Hop{}}

	type item struct {
		key   string
		level int
	}
	queue := []item{{key, 0}}
	seen := map[string]bool{key: true}
	for len(queue) > 0 && len(t.Effects) < 200 {
		it := queue[0]
		queue = queue[1:]
		from := g.nodes[it.key]
		for _, ed := range g.out[it.key] {
			to, ok := g.nodes[ed.To]
			if !ok || from == nil {
				continue
			}
			t.Effects = append(t.Effects, Hop{From: *from, To: *to, Rel: ed.Rel, Time: ed.First, Count: ed.Count})
			if ed.Rel == Spawned {
				if it.level == 0 {
					t.Children = append(t.Children, *to)
				}
				if it.level+1 < depth && !seen[ed.To] {
					seen[ed.To] = true
					queue = append(queue, item{ed.To, it.level + 1})
				}
			}
		}
	}
	sort.Slice(t.Effects, func(a, b int) bool { return t.Effects[a].Time.Before(t.Effects[b].Time) })
	sort.Slice(t.Children, func(a, b int) bool { return t.Children[a].First.Before(t.Children[b].First) })
	return t
}

// Prune drops entities last seen before cutoff, and their edges.
func (g *Graph) Prune(cutoff time.Time) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	removed := 0
	for k, n := range g.nodes {
		if n.Last.Before(cutoff) {
			delete(g.nodes, k)
			for _, ed := range g.out[k] {
				delete(g.in[ed.To], k+"|"+string(ed.Rel))
			}
			for _, ed := range g.in[k] {
				delete(g.out[ed.From], k+"|"+string(ed.Rel))
			}
			delete(g.out, k)
			delete(g.in, k)
			removed++
		}
	}
	return removed
}

// Size returns the number of nodes and edges.
func (g *Graph) Size() (nodes, edges int) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	for _, m := range g.out {
		edges += len(m)
	}
	return len(g.nodes), edges
}

// Reset removes everything (used by "delete my data").
func (g *Graph) Reset() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.nodes = make(map[string]*Node)
	g.out = make(map[string]map[string]*Edge)
	g.in = make(map[string]map[string]*Edge)
}

// baseLabel returns the last path element of a file or registry path.
func baseLabel(p string) string {
	p = strings.TrimRight(strings.ReplaceAll(p, `\`, "/"), "/")
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}
