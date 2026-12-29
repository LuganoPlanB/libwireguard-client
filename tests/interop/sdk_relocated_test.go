// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build sdkinterop

package main

import (
	"crypto/sha256"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Use only installed public-API examples, the installed reference-lab source,
// and synthetic provisioning over the existing private-pipe peer harness.
func TestSDKRelocated(t *testing.T) {
	manifest := os.Getenv("WGC_RELOCATED_MANIFEST")
	if !filepath.IsAbs(manifest) {
		t.Fatal("absolute relocated consumer manifest required")
	}
	var consumers []struct {
		Name   string `json:"name"`
		Binary string `json:"binary"`
	}
	data, err := os.ReadFile(manifest)
	if err != nil || json.Unmarshal(data, &consumers) != nil || len(consumers) != 4 {
		t.Fatal("four relocated consumers required")
	}
	expected := map[string]int{"cmake-c17": 17, "cmake-cpp20": 16, "explicit-c17": 17, "explicit-cpp20": 16}
	for _, consumer := range consumers {
		if _, ok := expected[consumer.Name]; !ok || !filepath.IsAbs(consumer.Binary) {
			t.Fatal("unexpected or duplicate consumer identity")
		}
		delete(expected, consumer.Name)
		binary, err := os.ReadFile(consumer.Binary)
		if err != nil {
			t.Fatal("relocated consumer unavailable")
		}
		t.Logf("RESULT relocated-binary name=%s sha256=%x", consumer.Name, sha256.Sum256(binary))
	}
	assertHidden := func(t *testing.T) {
		t.Helper()
		for _, name := range []string{"WGC_HIDDEN_SOURCE", "WGC_HIDDEN_BUILD"} {
			path := os.Getenv(name)
			if !filepath.IsAbs(path) {
				t.Fatal("absolute absent producer paths required")
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatal("producer path remains accessible")
			}
		}
	}
	assertHidden(t)
	lab := buildCurrentLab(t)
	for _, consumer := range consumers {
		for _, inline := range []string{"1", "0"} {
			t.Run(consumer.Name+"-inline"+inline, func(t *testing.T) {
				assertHidden(t)
				pair := newPipePair(t, lab)
				ready := filepath.Join(t.TempDir(), "ready.json")
				peer := startPipePeer(t, lab, ready, pair.Server)
				info := peer.readiness(t, ready)
				_, text, err := net.SplitHostPort(info.Endpoint)
				if err != nil {
					t.Fatal("reference peer endpoint invalid")
				}
				port, err := strconv.Atoi(text)
				if err != nil {
					t.Fatal("reference peer port invalid")
				}
				output := sdkRun(t, consumer.Binary, pair, port, inline)
				c17 := strings.HasSuffix(consumer.Name, "-c17")
				portableResult(t, output, c17, 0)
				peerOutput := gracefulSDKPeer(t, peer, pair, info.Endpoint)
				seed := 16
				if c17 {
					seed = 17
				}
				payload := make([]byte, 4096)
				for i := range payload {
					payload[i] = byte(i*37 + seed)
				}
				receipt(t, peerOutput, "RECEIPT", routedIP, payload)
				receipt(t, peerOutput, "UDP_RECEIPT", tunnelIP, payload[:32])
				t.Logf("RESULT relocated-case name=%s inline=%s tcp_bytes=4096 tcp_sha256=%x udp_bytes=32 udp_sha256=%x receipts=verified peer-closed=1",
					consumer.Name, inline, sha256.Sum256(payload), sha256.Sum256(payload[:32]))
			})
		}
	}
}
