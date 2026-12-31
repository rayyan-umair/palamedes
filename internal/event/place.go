// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/event/place.go
//  Description:  Where a program lives. Folders only an administrator can
//                write to (Windows, Program Files, Defender's platform
//                folder) hold software that somebody with admin rights
//                installed; a program there is what its name says. A name
//                alone proves nothing: malware calls itself svchost.exe too.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package event

import "strings"

// protectedRoots are folders ordinary users cannot write to.
var protectedRoots = []string{`\windows\`, `\program files\`, `\program files (x86)\`, `\programdata\microsoft\windows defender\`}

// writableInWindows are the exceptions: users can create files here.
var writableInWindows = []string{`\windows\temp\`, `\windows\tasks\`, `\windows\tracing\`,
	`\windows\system32\tasks\`, `\windows\system32\spool\drivers\color\`, `\windows\system32\microsoft\crypto\rsa\machinekeys\`}

// Protected reports whether the program or file at path is on a local drive,
// in a folder that only administrators can write to. The kernel's own
// process, which Sysmon calls "System", counts as protected.
func Protected(path string) bool {
	p := strings.ToLower(strings.Trim(path, `" `))
	if p == "system" {
		return true
	}
	if len(p) < 4 || p[1] != ':' || strings.Contains(p, `\..`) {
		return false
	}
	rest := p[2:]
	for _, w := range writableInWindows {
		if strings.HasPrefix(rest, w) {
			return false
		}
	}
	for _, r := range protectedRoots {
		if strings.HasPrefix(rest, r) {
			return true
		}
	}
	return false
}

// OneDrive reports whether path is a OneDrive program in the folder Windows
// installs it to: the one part of Windows that lives in the user's profile.
func OneDrive(path string) bool {
	return strings.HasSuffix(Dir(path), `\appdata\local\microsoft\onedrive`) && strings.HasPrefix(ExeName(path), "onedrive")
}

// Dir returns the folder of a Windows path, lower case, without the final
// backslash ("" when there is none).
func Dir(path string) string {
	p := strings.ToLower(strings.Trim(path, `" `))
	if i := strings.LastIndexByte(p, '\\'); i > 0 {
		return p[:i]
	}
	return ""
}
