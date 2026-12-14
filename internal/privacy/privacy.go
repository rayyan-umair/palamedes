// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/privacy/privacy.go
//  Description:  The privacy boundary. Window titles routinely contain email
//                subjects, file names and URLs, so a raw title never leaves
//                this package: it is reduced to an application category (what
//                kind of work this is) and a salted HMAC (only good for noticing
//                that the window changed). Everything the Intent Engine needs,
//                nothing a person would mind being stored.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

// Package privacy reduces sensitive signals to safe, derived metadata.
package privacy

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
)

// Categories of foreground activity, used by the Intent Engine.
const (
	CatBrowser       = "browser"
	CatDocuments     = "documents"
	CatDevelopment   = "development"
	CatTerminal      = "terminal"
	CatInstaller     = "installer"
	CatAdmin         = "administration"
	CatCommunication = "communication"
	CatFiles         = "files"
	CatMedia         = "media"
	CatGame          = "game"
	CatSecurity      = "security"
	CatUnknown       = "unknown"
)

// appCategory maps executable names to categories. Lower-case keys.
var appCategory = map[string]string{
	"chrome.exe": CatBrowser, "msedge.exe": CatBrowser, "firefox.exe": CatBrowser,
	"brave.exe": CatBrowser, "opera.exe": CatBrowser, "vivaldi.exe": CatBrowser,

	"winword.exe": CatDocuments, "excel.exe": CatDocuments, "powerpnt.exe": CatDocuments,
	"acrord32.exe": CatDocuments, "acrobat.exe": CatDocuments, "sumatrapdf.exe": CatDocuments,
	"notepad.exe": CatDocuments, "onenote.exe": CatDocuments, "obsidian.exe": CatDocuments,

	"code.exe": CatDevelopment, "devenv.exe": CatDevelopment, "goland64.exe": CatDevelopment,
	"idea64.exe": CatDevelopment, "pycharm64.exe": CatDevelopment, "cursor.exe": CatDevelopment,

	"windowsterminal.exe": CatTerminal, "wt.exe": CatTerminal, "cmd.exe": CatTerminal,
	"powershell.exe": CatTerminal, "pwsh.exe": CatTerminal,

	"msiexec.exe": CatInstaller, "setup.exe": CatInstaller, "install.exe": CatInstaller,
	"winget.exe": CatInstaller, "appinstaller.exe": CatInstaller,

	"mmc.exe": CatAdmin, "regedit.exe": CatAdmin, "taskmgr.exe": CatAdmin,
	"control.exe": CatAdmin, "systemsettings.exe": CatAdmin, "perfmon.exe": CatAdmin,
	"eventvwr.exe": CatAdmin, "services.exe": CatAdmin,

	"outlook.exe": CatCommunication, "olk.exe": CatCommunication, "ms-teams.exe": CatCommunication,
	"teams.exe": CatCommunication, "slack.exe": CatCommunication, "discord.exe": CatCommunication,
	"zoom.exe": CatCommunication,

	"explorer.exe": CatFiles,
	"spotify.exe":  CatMedia, "vlc.exe": CatMedia, "wmplayer.exe": CatMedia,
	"steam.exe":        CatGame,
	"packettracer.exe": CatDevelopment, "wireshark.exe": CatSecurity,
}

// browserHints refine a browser window into a finer category, from words in
// the title. The title itself is discarded after this lookup.
var browserHints = []struct{ word, cat string }{
	{"outlook", "browser: mail"}, {"gmail", "browser: mail"}, {"inbox", "browser: mail"},
	{"netacad", "browser: study"}, {"course", "browser: study"}, {"lecture", "browser: study"},
	{"github", "browser: development"}, {"stack overflow", "browser: development"},
	{"youtube", "browser: media"}, {"netflix", "browser: media"},
	{"download", "browser: downloading"},
	{".pdf", "browser: documents"},
}

// Categorize returns the activity category for an executable and window title.
func Categorize(exe, title string) string {
	exe = strings.ToLower(filepath.Base(strings.ReplaceAll(exe, `\`, "/")))
	cat, ok := appCategory[exe]
	if !ok {
		t := strings.ToLower(title)
		for _, w := range []string{"setup", "install"} {
			if strings.Contains(exe, w) || strings.Contains(t, w) {
				return CatInstaller
			}
		}
		return CatUnknown
	}
	if cat == CatBrowser {
		t := strings.ToLower(title)
		for _, h := range browserHints {
			if strings.Contains(t, h.word) {
				return h.cat
			}
		}
	}
	return cat
}

// BaseCategory strips a refinement: "browser: mail" → "browser".
func BaseCategory(cat string) string {
	base, _, _ := strings.Cut(cat, ":")
	return strings.TrimSpace(base)
}

// Hasher produces salted HMAC-SHA-256 digests of sensitive strings.
type Hasher struct{ key []byte }

// NewHasher loads the per-install salt from path, creating it on first use.
// The salt never leaves the machine, so digests cannot be reversed by lookup.
func NewHasher(path string) (*Hasher, error) {
	key, err := os.ReadFile(path)
	if err == nil && len(key) == 32 {
		return &Hasher{key: key}, nil
	}
	key = make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, key, 0o600); err != nil {
		return nil, err
	}
	return &Hasher{key: key}, nil
}

// EphemeralHasher returns a hasher with a random in-memory salt (demo, tests).
func EphemeralHasher() *Hasher {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	return &Hasher{key: key}
}

// Sum returns a short hex digest of s (16 hex characters).
func (h *Hasher) Sum(s string) string {
	m := hmac.New(sha256.New, h.key)
	m.Write([]byte(s))
	return hex.EncodeToString(m.Sum(nil))[:16]
}
