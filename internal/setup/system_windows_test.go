// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/setup/system_windows_test.go
//  Description:  Windows-only checks that need no administrator and change
//                nothing: the sign-in task XML is well formed and runs the
//                right command, and the user-name check refuses anything
//                that could reach a command line.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

//go:build windows

package setup

import (
	"context"
	"encoding/xml"
	"strings"
	"testing"
)

func TestTaskXML(t *testing.T) {
	doc := Windows{}.taskXML(`C:\Users\a b\AppData\Local\Programs\Palamedes\palamedes.exe`, `C:\Users\a b\AppData\Local\Palamedes\palamedes.log`)
	var task struct {
		Command   string `xml:"Actions>Exec>Command"`
		Arguments string `xml:"Actions>Exec>Arguments"`
		RunLevel  string `xml:"Principals>Principal>RunLevel"`
		Logon     string `xml:"Principals>Principal>LogonType"`
	}
	// encoding/xml refuses the UTF-16 declaration; the body is what matters.
	body := doc[strings.Index(doc, "?>")+2:]
	if err := xml.Unmarshal([]byte(body), &task); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(strings.ToLower(task.Command), `\system32\conhost.exe`) {
		t.Errorf("command = %q", task.Command)
	}
	for _, want := range []string{"--headless", `"C:\Users\a b\AppData\Local\Programs\Palamedes\palamedes.exe"`, "run --background", "--log"} {
		if !strings.Contains(task.Arguments, want) {
			t.Errorf("arguments %q lack %q", task.Arguments, want)
		}
	}
	if task.RunLevel != "LeastPrivilege" || task.Logon != "InteractiveToken" {
		t.Errorf("principal = %s / %s", task.RunLevel, task.Logon)
	}
}

func TestUserPattern(t *testing.T) {
	for _, ok := range []string{`CONTOSO\rayyan`, "rayyan", `LAB-PC\Test User`, `AzureAD\RayyanUmair`, `PALTEST\José`, `PC-1\Ölçek`} {
		if !userPattern.MatchString(ok) {
			t.Errorf("refused %q", ok)
		}
	}
	for _, bad := range []string{"", `a"; calc`, "a$(x)", "a`b", `a\b\c`, "a|b", strings.Repeat("x", 80)} {
		if userPattern.MatchString(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

// ps must run a script whole: values arrive only through the environment,
// a throw stops the script with exit code 1 and one readable line, and
// return ends it. This runs on the CI's Windows runner (no elevation).
func TestPowerShellRunner(t *testing.T) {
	ctx := context.Background()
	out, err := ps(ctx, "\n$x = $env:PAL_NAME\nif ($x) {\n  \"hello $x\"\n}\n", map[string]string{"NAME": `a"b; Write-Output pwned`})
	if err != nil || out != `hello a"b; Write-Output pwned` {
		t.Fatalf("output %q, %v", out, err)
	}
	out, err = ps(ctx, "'before'\nthrow 'Restart Windows, then run setup again.'\n'after'", nil)
	if err == nil || strings.Contains(out, "after") || lastLine(out, err) != "Restart Windows, then run setup again." {
		t.Fatalf("a throw did not stop the script: output %q, %v", out, err)
	}
	out, err = ps(ctx, "'first'; return\n'second'", nil)
	if err != nil || strings.Contains(out, "second") {
		t.Fatalf("return did not end the script: output %q, %v", out, err)
	}
}
