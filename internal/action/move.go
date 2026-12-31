// ─────────────────────────────────────────────────────────────────────────────
//  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
//
//  File:         internal/action/move.go
//  Description:  Moves a file into and out of quarantine, also between
//                drives, where a rename is not possible: copy, check the
//                size, then remove the original. Never overwrites.
//  Author:       Rayyan Umair
//  Copyright:    © 2026 Rayyan Umair. All rights reserved.
// ─────────────────────────────────────────────────────────────────────────────

package action

import (
	"errors"
	"fmt"
	"io"
	"os"
)

func move(from, to string) error {
	if _, err := os.Lstat(to); err == nil {
		return fmt.Errorf("a file already exists at %s", to)
	}
	err := os.Rename(from, to)
	if err == nil || errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
		return err
	}
	return copyAcross(from, to)
}

func copyAcross(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	want, err := in.Stat()
	if err != nil {
		return err
	}
	out, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	n, err := io.Copy(out, in)
	err = errors.Join(err, out.Sync(), out.Close())
	if err == nil && n != want.Size() {
		err = fmt.Errorf("copied %d of %d bytes", n, want.Size())
	}
	if err == nil {
		_ = in.Close() // Windows does not delete an open file
		err = os.Remove(from)
	}
	if err != nil {
		_ = os.Remove(to)
	}
	return err
}
