// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/bus/bus.go
//  Description:  A small fan-out message bus. The engine publishes what it
//                learns (events, intent changes, findings, questions, actions,
//                sensor health) and any number of subscribers (the dashboard's
//                live stream) receive it. Publishing never blocks: a slow
//                subscriber loses messages rather than stalling detection.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

// Package bus implements a non-blocking publish/subscribe fan-out.
package bus

import (
	"sync"
	"sync/atomic"
)

// Message is one published item. Type names the payload ("event",
// "finding", "intent", ...) so subscribers can route without reflection.
type Message struct {
	Type string `json:"type"`
	Data any    `json:"data"`
}

// Bus fans messages out to subscribers. The zero value is not usable; call New.
type Bus struct {
	mu      sync.RWMutex
	subs    map[int]chan Message
	next    int
	dropped atomic.Uint64
}

// New returns an empty bus.
func New() *Bus { return &Bus{subs: make(map[int]chan Message)} }

// Subscribe registers a subscriber with the given buffer size. It returns the
// receive channel and a cancel function that unsubscribes and closes it.
func (b *Bus) Subscribe(buffer int) (<-chan Message, func()) {
	if buffer < 1 {
		buffer = 1
	}
	ch := make(chan Message, buffer)
	b.mu.Lock()
	id := b.next
	b.next++
	b.subs[id] = ch
	b.mu.Unlock()

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			b.mu.Lock()
			delete(b.subs, id)
			b.mu.Unlock()
			close(ch)
		})
	}
	return ch, cancel
}

// Publish delivers m to every subscriber whose buffer has room.
func (b *Bus) Publish(typ string, data any) {
	m := Message{Type: typ, Data: data}
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, ch := range b.subs {
		select {
		case ch <- m:
		default:
			b.dropped.Add(1) // the subscriber is behind; detection must not wait
		}
	}
}

// Dropped reports how many deliveries were skipped because a subscriber was full.
func (b *Bus) Dropped() uint64 { return b.dropped.Load() }
