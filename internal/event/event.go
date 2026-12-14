// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/event/event.go
//  Description:  Normalized event schema v1. Every sensor (Sysmon, the
//                foreground/input watcher, the simulator, scenario replay)
//                produces exactly this shape, so every engine downstream reads
//                one stable, timestamped stream. The schema is deliberately
//                flat: one struct, optional fields, JSON-serializable.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

// Package event defines the normalized event schema shared by all engines.
package event

import (
	"errors"
	"path"
	"strings"
	"time"
)

// Kind names what an event describes.
type Kind string

// The event kinds of schema v1.
const (
	ProcessStart Kind = "process_start" // a process was created (Sysmon 1)
	ProcessEnd   Kind = "process_end"   // a process exited (Sysmon 5)
	ProcessOpen  Kind = "process_open"  // a process opened another one (Sysmon 10)
	Network      Kind = "network"       // an outbound connection (Sysmon 3)
	DNS          Kind = "dns"           // a name was resolved (Sysmon 22)
	FileCreate   Kind = "file_create"   // a file was created or overwritten (Sysmon 11)
	FileRead     Kind = "file_read"     // a sensitive file was read (audit/simulated)
	Registry     Kind = "registry"      // a registry value was set (Sysmon 12/13)
	Foreground   Kind = "foreground"    // the foreground application changed
	Input        Kind = "input"         // user input activity, as counts only
	Auth         Kind = "auth"          // an authentication event (Security log)
	Health       Kind = "health"        // Palamedes' own sensor heartbeat/state
)

// Event is one normalized observation. Fields that do not apply are empty.
//
// Privacy contract: an Event never carries keystroke text, document contents
// or raw window titles. Window titles are reduced to Category and TitleHash
// by the privacy package before an Event is built.
type Event struct {
	Seq    uint64    `json:"seq"`            // assigned by the engine, monotonic
	Time   time.Time `json:"time"`           // when it happened (sensor clock)
	Kind   Kind      `json:"kind"`           // what it describes
	Source string    `json:"source"`         // which sensor produced it
	Host   string    `json:"host,omitempty"` // machine name
	User   string    `json:"user,omitempty"` // account, DOMAIN\name

	// Process identity. Key is a stable unique id for one process instance
	// (Sysmon ProcessGuid); PID values are reused by Windows, keys are not.
	Key         string `json:"key,omitempty"`
	ParentKey   string `json:"parent_key,omitempty"`
	PID         int    `json:"pid,omitempty"`
	PPID        int    `json:"ppid,omitempty"`
	Image       string `json:"image,omitempty"`        // full path of the executable
	ParentImage string `json:"parent_image,omitempty"` // full path of the parent
	CommandLine string `json:"cmdline,omitempty"`
	Integrity   string `json:"integrity,omitempty"` // Low, Medium, High, System
	Signed      *bool  `json:"signed,omitempty"`    // nil when unknown

	// Target of the action, when there is one.
	TargetKey   string `json:"target_key,omitempty"`   // process_open: the opened process
	TargetImage string `json:"target_image,omitempty"` // process_open: its image
	Access      string `json:"access,omitempty"`       // process_open: granted access mask
	Path        string `json:"path,omitempty"`         // file path or registry key
	Value       string `json:"value,omitempty"`        // registry data (truncated)

	// Network.
	DestIP   string `json:"dest_ip,omitempty"`
	DestHost string `json:"dest_host,omitempty"`
	DestPort int    `json:"dest_port,omitempty"`
	Protocol string `json:"proto,omitempty"`

	// Foreground and input. Category is a coarse class ("browser",
	// "documents", ...); TitleHash is a salted hash used only to notice that
	// the window changed. ActiveSecs counts seconds with input in the window.
	App        string `json:"app,omitempty"`
	Category   string `json:"category,omitempty"`
	TitleHash  string `json:"title_hash,omitempty"`
	ActiveSecs int    `json:"active_secs,omitempty"`

	// Health and auth details.
	State  string `json:"state,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// Validate reports whether the event carries the minimum every engine relies on.
func (e *Event) Validate() error {
	switch {
	case e.Time.IsZero():
		return errors.New("event: missing time")
	case e.Kind == "":
		return errors.New("event: missing kind")
	case e.Source == "":
		return errors.New("event: missing source")
	}
	switch e.Kind {
	case ProcessStart, ProcessEnd:
		if e.Key == "" || e.Image == "" {
			return errors.New("event: process event needs key and image")
		}
	case Network:
		if e.DestIP == "" && e.DestHost == "" {
			return errors.New("event: network event needs a destination")
		}
	}
	return nil
}

// ExeName returns the lower-case executable name of a Windows or POSIX path,
// e.g. `C:\Windows\System32\cmd.exe` → "cmd.exe".
func ExeName(p string) string {
	if p == "" {
		return ""
	}
	p = strings.ReplaceAll(p, `\`, "/")
	return strings.ToLower(path.Base(p))
}

// Name is ExeName applied to the event's own image.
func (e *Event) Name() string { return ExeName(e.Image) }

// ParentName is ExeName applied to the event's parent image.
func (e *Event) ParentName() string { return ExeName(e.ParentImage) }

// Destination returns the best human label for a network destination.
func (e *Event) Destination() string {
	if e.DestHost != "" {
		return e.DestHost
	}
	return e.DestIP
}

// Lower returns a lower-cased copy of s; a tiny helper that keeps rule code terse.
func Lower(s string) string { return strings.ToLower(s) }
