// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/platform/notify_windows.go
//  Description:  Native Windows toast notifications, shown for high and
//                critical findings even when the dashboard is closed. Uses the
//                WinRT ToastNotificationManager through Windows PowerShell 5.1
//                (always present on Windows 11). Title and text travel in
//                environment variables and are XML-escaped inside the script,
//                so finding text can never be interpreted as code.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

//go:build windows

package platform

import (
	"os"
	"os/exec"
	"syscall"
)

const toastScript = `
$ErrorActionPreference = 'Stop'
[void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
[void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
$t = [Security.SecurityElement]::Escape($env:PALAMEDES_TOAST_TITLE)
$b = [Security.SecurityElement]::Escape($env:PALAMEDES_TOAST_BODY)
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml("<toast scenario='reminder'><visual><binding template='ToastGeneric'><text>$t</text><text>$b</text><text placement='attribution'>Palamedes</text></binding></visual></toast>")
$app = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app).Show([Windows.UI.Notifications.ToastNotification]::new($xml))
`

// Notify shows a desktop notification. It returns at once; the toast is
// shown by a short-lived, hidden PowerShell process.
func Notify(title, body string) error {
	cmd := exec.Command(System32(`WindowsPowerShell\v1.0\powershell.exe`), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", toastScript)
	cmd.Env = append(os.Environ(), "PALAMEDES_TOAST_TITLE="+clip(title, 120), "PALAMEDES_TOAST_BODY="+clip(body, 300))
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
