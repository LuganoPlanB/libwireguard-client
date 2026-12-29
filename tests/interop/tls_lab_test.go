// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestTLSFixturesVerify(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	valid, expired, err := tlsFixtures(dir)
	if err != nil {
		t.Fatal(err)
	}
	bytes, err := os.ReadFile(filepath.Join(dir, "root.pem"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(bytes)
	if block == nil {
		t.Fatal("root PEM")
	}
	root, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	cert, err := x509.ParseCertificate(valid.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	options := x509.VerifyOptions{Roots: pool, DNSName: "lab.example", CurrentTime: time.Now()}
	if _, err = cert.Verify(options); err != nil {
		t.Fatal(err)
	}
	options.DNSName = "wrong.example"
	if _, err = cert.Verify(options); err == nil {
		t.Fatal("mismatched name accepted")
	}
	options.DNSName = "lab.example"
	cert, err = x509.ParseCertificate(expired.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err = cert.Verify(options); err == nil {
		t.Fatal("expired fixture accepted")
	}
}

func TestTLSFixturesRejectUnsafeDirectory(t *testing.T) {
	dir := t.TempDir()
	if runtime.GOOS == "windows" {
		// Windows fixtures write public certificates only and reject files or
		// absent directories; POSIX modes are not an ACL test.
		dir = filepath.Join(dir, "regular-file")
		if err := os.WriteFile(dir, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tlsFixtures(dir); err == nil {
		t.Fatal("unprotected directory accepted")
	}
}
