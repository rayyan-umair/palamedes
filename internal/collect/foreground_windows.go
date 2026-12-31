// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/collect/foreground_windows.go
//  Description:  The foreground and input collector. Once a second it asks
//                Windows which window is in front (user32 GetForegroundWindow)
//                and how long since the last keyboard or mouse input
//                (GetLastInputInfo). The window title is reduced on the spot
//                to a category and a salted hash and then dropped; input is
//                kept only as "seconds with input" per ten-second window. No
//                keystroke, no text, no screenshot ever leaves this function.
//                It must run in the user's desktop session (see ADR 0002).
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

//go:build windows

package collect

import (
	"context"
	"os"
	"syscall"
	"time"
	"unsafe"

	"palamedes/internal/event"
	"palamedes/internal/privacy"
)

var (
	user32                       = syscall.NewLazyDLL("user32.dll")
	kernel32                     = syscall.NewLazyDLL("kernel32.dll")
	procGetForegroundWindow      = user32.NewProc("GetForegroundWindow")
	procGetWindowTextW           = user32.NewProc("GetWindowTextW")
	procGetWindowThreadProcessID = user32.NewProc("GetWindowThreadProcessId")
	procGetLastInputInfo         = user32.NewProc("GetLastInputInfo")
	procGetTickCount             = kernel32.NewProc("GetTickCount")
	procOpenProcess              = kernel32.NewProc("OpenProcess")
	procQueryFullImageName       = kernel32.NewProc("QueryFullProcessImageNameW")
)

const processQueryLimitedInformation = 0x1000

// lastInputInfo mirrors the Win32 LASTINPUTINFO structure.
type lastInputInfo struct {
	cbSize uint32
	dwTime uint32
}

// Foreground watches the foreground window and input activity.
type Foreground struct {
	hasher *privacy.Hasher
	host   string
	user   string
}

// NewForeground returns the collector; titles are hashed with hasher.
func NewForeground(hasher *privacy.Hasher) *Foreground {
	host, _ := os.Hostname()
	user := os.Getenv("USERDOMAIN") + `\` + os.Getenv("USERNAME")
	return &Foreground{hasher: hasher, host: host, user: user}
}

// Name implements Collector.
func (f *Foreground) Name() string { return "foreground" }

// Heartbeat implements Collector.
func (f *Foreground) Heartbeat() time.Duration { return 5 * time.Second }

// Run implements Collector.
func (f *Foreground) Run(ctx context.Context, out chan<- event.Event) error {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var lastKey string
	active, window := 0, time.Now()
	nextBeat := time.Now()
	var lastActive time.Time
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case now := <-tick.C:
			// Someone is back at the keyboard: say so at once, and before the
			// window they turn to, not at the end of the ten seconds.
			here := idleFor() < time.Second+100*time.Millisecond
			if here && now.Sub(lastActive) > 30*time.Second {
				back := event.Event{Time: now, Kind: event.Input, Source: f.Name(), Host: f.host, User: f.user, ActiveSecs: 1}
				if !send(ctx, out, back) {
					return ctx.Err()
				}
			}
			if here {
				lastActive = now
				active++
			}
			if pid, image, title, ok := foreground(); ok {
				// The raw title is used for these two derivations only and
				// goes out of scope at the end of this block.
				titleHash := f.hasher.Sum(title)
				key := image + "|" + titleHash
				if key != lastKey {
					lastKey = key
					e := event.Event{Time: now, Kind: event.Foreground, Source: f.Name(), Host: f.host, User: f.user,
						PID: int(pid), Image: image, App: event.ExeName(image),
						Category: privacy.Categorize(image, title), TitleHash: titleHash}
					if !send(ctx, out, e) {
						return ctx.Err()
					}
				}
			}
			if now.Sub(window) >= 10*time.Second {
				if active > 0 {
					in := event.Event{Time: now, Kind: event.Input, Source: f.Name(), Host: f.host, User: f.user, ActiveSecs: active}
					if !send(ctx, out, in) {
						return ctx.Err()
					}
				}
				active, window = 0, now
			}
			if !now.Before(nextBeat) {
				if !send(ctx, out, Beat(f.Name(), now, "")) {
					return ctx.Err()
				}
				nextBeat = now.Add(f.Heartbeat())
			}
		}
	}
}

// foreground returns the PID, image path and title of the foreground window.
func foreground() (uint32, string, string, bool) {
	hwnd, _, _ := procGetForegroundWindow.Call()
	if hwnd == 0 {
		return 0, "", "", false // the desktop is locked or switching
	}
	var pid uint32
	procGetWindowThreadProcessID.Call(hwnd, uintptr(unsafe.Pointer(&pid)))

	buf := make([]uint16, 512)
	n, _, _ := procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	title := syscall.UTF16ToString(buf[:n])

	return pid, imageOf(pid), title, true
}

// imageOf returns the executable path of a process, or "" if unavailable.
func imageOf(pid uint32) string {
	h, _, _ := procOpenProcess.Call(processQueryLimitedInformation, 0, uintptr(pid))
	if h == 0 {
		return ""
	}
	defer syscall.CloseHandle(syscall.Handle(h))
	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	if r, _, _ := procQueryFullImageName.Call(h, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size))); r == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf[:size])
}

// idleFor returns the time since the last keyboard or mouse input.
func idleFor() time.Duration {
	info := lastInputInfo{cbSize: uint32(unsafe.Sizeof(lastInputInfo{}))}
	if r, _, _ := procGetLastInputInfo.Call(uintptr(unsafe.Pointer(&info))); r == 0 {
		return 0
	}
	tick, _, _ := procGetTickCount.Call()
	return time.Duration(uint32(tick)-info.dwTime) * time.Millisecond
}
