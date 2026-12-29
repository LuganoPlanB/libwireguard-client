// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build sdkinterop

package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Probe provider availability/schema only. No payload field has yet been
// decoded into a socket/destination accounting contract; qualification is false.
func TestOwnedEgressETWProbe(t *testing.T) {
	binary := os.Getenv("WGC_OWNED_EGRESS")
	directory := os.Getenv("WGC_OWNED_EGRESS_REPORTS")
	if !filepath.IsAbs(binary) || !filepath.IsAbs(directory) {
		t.Fatal("absolute owned ETW probe paths required")
	}
	image, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal("native ETW probe unavailable")
	}
	hash := fmt.Sprintf("%x", sha256.Sum256(image))
	t.Logf("RESULT owned-etw-probe-binary sha256=%s", hash)
	if err = os.MkdirAll(directory, 0700); err != nil {
		t.Fatal("owned ETW report directory")
	}
	for _, family := range []int{4, 6} {
		for _, mode := range []string{"tcp", "udp", "dns", "child", "delegate", "refused"} {
			t.Run(fmt.Sprintf("%s-v%d", mode, family), func(t *testing.T) {
				var nonce [16]byte
				if _, err := rand.Read(nonce[:]); err != nil {
					t.Fatal("synthetic probe marker")
				}
				marker := hex.EncodeToString(nonce[:])
				// Provider discovery/session activation precedes client execution.
				// Keep the sink ready for that bounded setup, rather than expiring
				// it after five seconds while the debuggee is still paused.
				port, receipts := ownedSinkDeadline(t, mode, marker, family, 30*time.Second)
				ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
				defer cancel()
				command := exec.CommandContext(ctx, binary, "observe-etw", mode, strconv.Itoa(family), strconv.Itoa(port), marker)
				command.Stdin = strings.NewReader("")
				command.WaitDelay = 5 * time.Second
				began := time.Now()
				output, runErr := command.CombinedOutput()
				if runErr != nil || ctx.Err() != nil || command.ProcessState == nil {
					t.Logf("owned ETW probe diagnostic: %s", strings.TrimSpace(string(output)))
					t.Fatal("native PID-scoped ETW probe failed/deadline")
				}
				value := ownedEvidence{Scenario: mode, Marker: marker, BinarySHA256: hash, ObservedAt: began.UTC().Format(time.RFC3339Nano), Family: family, ObserverPID: command.Process.Pid, Exit: command.ProcessState.ExitCode(), ElapsedSeconds: time.Since(began).Seconds(), Complete: true, Qualification: false, Gaps: []string{"Provider schema probe only: destination/send-attempt and resolver semantics are not yet established.", "No host DNS requests or shared-service tracing performed. No AFD/kernel provider enabled."}}
				var native []string
				starts, ends, filters := 0, 0, 0
				socketPIDs := map[int]bool{}
				filterPIDs, endPIDs := map[int]int{}, map[int]int{}
				for _, line := range strings.Split(strings.TrimSpace(strings.ReplaceAll(string(output), "\r\n", "\n")), "\n") {
					if !strings.HasPrefix(line, "ETW_") {
						value.Lines = append(value.Lines, line)
						continue
					}
					native = append(native, line)
					kind, fields, err := ownedFields(line)
					if err != nil {
						t.Fatal(err)
					}
					switch kind {
					case "ETW_LIFETIME":
						if fields["pid"] == "" || fields["qpc"] == "" {
							t.Fatal("native lifecycle timestamp missing")
						}
					case "ETW_STAGE":
						elapsed, err := strconv.ParseInt(fields["elapsedUs"], 10, 64)
						if err != nil || elapsed < 0 || fields["qpc"] == "" || fields["session"] == "" {
							t.Fatal("native phase timing missing")
						}
					case "ETW_BEGIN":
						if fields["providers"] != "3" || fields["filter"] != "pid" {
							t.Fatal("probe provider scope")
						}
						starts++
					case "ETW_FILTER":
						if fields["before-continue"] != "1" || fields["count"] != "1" || fields["pids"] == "" {
							t.Fatal("empty/unfiltered probe enable")
						}
						pid, _ := strconv.Atoi(fields["pids"])
						if pid <= 0 {
							t.Fatal("single-PID scope missing")
						}
						filterPIDs[pid]++
						filters++
					case "ETW_EVENT":
						pid, _ := strconv.Atoi(fields["pid"])
						if pid <= 0 || fields["schema"] == "" {
							t.Fatal("native event PID/schema missing")
						}
						switch fields["provider"] {
						case "sockets":
							socketPIDs[pid] = true
						case "name_resolution", "dns_client":
						default:
							t.Fatal("unexpected probe provider")
						}
					case "ETW_END":
						if fields["lost"] != "0" || fields["stopped"] != "1" || fields["drained"] != "1" || fields["filter_updates"] != "1" || fields["qualification"] != "unavailable" {
							t.Fatal("native trace loss/cleanup/gate")
						}
						pid, _ := strconv.Atoi(fields["pid"])
						if pid <= 0 {
							t.Fatal("session completion PID missing")
						}
						endPIDs[pid]++
						ends++
					default:
						t.Fatal("unknown native probe record")
					}
				}
				if mode != "refused" {
					select {
					case receipt := <-receipts:
						value.Receipts = append(value.Receipts, receipt)
					case <-time.After(time.Second):
						t.Fatal("independent probe receipt missing")
					}
				}
				if err := ownedValidate(value); err != nil {
					t.Logf("probe lifecycle: %s", string(output))
					t.Fatal(err)
				}
				decoded, err := nativeSockets(native)
				if err != nil {
					t.Logf("native observations: %s", string(output))
					t.Fatal(err)
				}
				if err = nativeControl(decoded, mode, family, port); err != nil {
					t.Fatal(err)
				}
				if onlyPeerUDP(decoded, family, port%65535+1) == nil {
					t.Fatal("direct control was authorized against a different peer")
				}
				rejected := 0
				for _, address := range offPeerLoopbackAddresses(family) {
					// Keep the socket and connection history mutually consistent and
					// preserve the real destination port; reject the address itself.
					candidate := nativeAddressMutation(decoded, address)
					if nativeControl(candidate, mode, family, port) == nil {
						t.Fatal("consistent off-peer control address accepted")
					}
					rejected++
				}
				for _, kind := range []string{"create", "close"} {
					candidate := append([]string(nil), native...)
					changed := false
					for i, line := range candidate {
						if strings.Contains(line, " kind="+kind+" ") {
							candidate[i] = strings.Replace(line, "kind="+kind, "kind=metadata", 1)
							changed = true
							break
						}
					}
					if !changed {
						t.Fatal("actual socket mutation precondition absent")
					}
					result, err := nativeSockets(candidate)
					if err == nil {
						err = nativeControl(result, mode, family, port)
					}
					if err == nil {
						t.Fatal("missing actual native correlation accepted")
					}
					rejected++
				}
				for _, fault := range []string{"loss", "filter", "completion"} {
					candidate := append([]string(nil), native...)
					changed := false
					for i, line := range candidate {
						if fault == "loss" && strings.HasPrefix(line, "ETW_END ") {
							candidate[i] = strings.Replace(line, "lost=0", "lost=1", 1)
							changed = true
							break
						}
						if (fault == "filter" && strings.HasPrefix(line, "ETW_FILTER ")) || (fault == "completion" && strings.HasPrefix(line, "ETW_END ")) {
							candidate = append(candidate[:i], candidate[i+1:]...)
							changed = true
							break
						}
					}
					if !changed {
						t.Fatal("native coverage mutation precondition missing")
					}
					if _, err := nativeSockets(candidate); err == nil {
						t.Fatal("native coverage/loss mutation accepted")
					}
					rejected++
				}
				created := map[int]bool{}
				for _, line := range value.Lines {
					kind, fields, _ := ownedFields(line)
					pid, _ := strconv.Atoi(fields["pid"])
					if kind == "CREATE" {
						created[pid] = true
					}
					if kind == "SEND" && !socketPIDs[pid] {
						t.Fatal("sending owned process has no independent Winsock event")
					}
				}
				for _, line := range native {
					kind, fields, _ := ownedFields(line)
					if kind == "ETW_EVENT" {
						pid, _ := strconv.Atoi(fields["pid"])
						if !created[pid] {
							t.Fatal("out-of-scope native event")
						}
					}
					if kind == "ETW_FILTER" {
						pids := strings.Split(fields["pids"], ",")
						count, _ := strconv.Atoi(fields["count"])
						if count != len(pids) {
							t.Fatal("PID filter count mismatch")
						}
						for _, text := range pids {
							pid, _ := strconv.Atoi(text)
							if !created[pid] {
								t.Fatal("out-of-scope PID filter")
							}
						}
					}
				}
				if starts != len(created) || ends != len(created) || filters != len(created) {
					t.Fatal("probe start/stop/child filter coverage")
				}
				for pid := range created {
					if filterPIDs[pid] != 1 || endPIDs[pid] != 1 {
						t.Fatal("missing/duplicate immutable per-process session")
					}
				}
				path := filepath.Join(directory, fmt.Sprintf("etw-%s-v%d.json", mode, family))
				data, _ := json.MarshalIndent(struct {
					Evidence          ownedEvidence
					NativeMetadata    []string
					Decoded           nativeSocketReport
					RejectedMutations int
				}{value, native, decoded, rejected}, "", "  ")
				if err := os.WriteFile(path, append(data, '\n'), 0600); err != nil {
					t.Fatal("sanitized native metadata report")
				}
				t.Logf("RESULT owned-etw-probe mode=%s family=%d native-records=%d full-qualification=unavailable report=%s", mode, family, len(native), path)
			})
		}
	}
}
