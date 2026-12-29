// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"errors"
	"os"
)

// Windows permission bits do not establish an ACL. Provisioning is accepted
// only on a private anonymous pipe; no credential file is opened here.
func protectedRead(_ string, _ any) error {
	return errors.New("Windows credentials require private pipe input")
}

// Readiness is public fixture metadata, never provisioning material.
func readReadiness(path string, value any) error {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 4096 {
		return errors.New("readiness must be a bounded regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return errors.New("readiness unavailable")
	}
	defer f.Close()
	return decodeInput(f, value)
}

func validateTLSDirectory(path string) error {
	st, err := os.Lstat(path)
	// Only public certificates are written; signer keys remain in memory. Do
	// not pretend POSIX permission bits establish Windows directory privacy.
	if err != nil || !st.IsDir() {
		return errors.New("TLS fixture directory required")
	}
	return nil
}
