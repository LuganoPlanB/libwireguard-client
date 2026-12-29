// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build sdkinterop

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func protectedObserved(t *testing.T, binary string, pair pipePair, port int, inline, selector, scenario, marker string, family, outer int) ([]byte, []string, nativeSocketReport) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binary, "observe-sdk", selector, scenario, strconv.Itoa(family), strconv.Itoa(outer), marker)
	command.Env = append(os.Environ(), "WG_INLINE_CRYPTO="+inline)
	command.Stdin = strings.NewReader(fmt.Sprintf("%s\n%s\n%d\n", pair.Client.Private, pair.Client.Peer, port))
	command.WaitDelay = 5 * time.Second
	output, err := command.CombinedOutput()
	noSecretOutput(t, output, pair.Server, pair.Client)
	if err != nil || ctx.Err() != nil {
		t.Logf("protected observer diagnostic: %s", strings.TrimSpace(string(output)))
		t.Fatal("protected native observation failed/deadline")
	}
	var native, application []string
	created, exited, summary := 0, 0, 0
	expectedExit := "0"
	if scenario == "denied" || scenario == "failed-dns" || scenario == "no-resolver" || scenario == "timeout" || scenario == "peer-failure" {
		expectedExit = "1"
	}
	for _, line := range strings.Split(strings.TrimSpace(strings.ReplaceAll(string(output), "\r\n", "\n")), "\n") {
		if strings.HasPrefix(line, "ETW_") {
			native = append(native, line)
			continue
		}
		kind, f, err := ownedFields(line)
		if err == nil {
			switch kind {
			case "CREATE":
				if f["image"] != "owned" {
					t.Fatal("unknown protected image")
				}
				created++
				continue
			case "EXIT":
				if f["code"] != expectedExit || f["retired"] != "1" {
					t.Fatal("protected exit mismatch")
				}
				exited++
				continue
			case "OBSERVED":
				if f["created"] != "1" || f["exited"] != "1" || f["complete"] != "1" {
					t.Fatal("protected process completeness")
				}
				summary++
				continue
			}
		}
		application = append(application, line)
	}
	if created != 1 || exited != 1 || summary != 1 {
		t.Fatal("protected process lifetime loss/child")
	}
	decoded, err := nativeSockets(native)
	if err != nil {
		t.Logf("protected native rows: %s", string(output))
		t.Fatal(err)
	}
	if err = onlyPeerUDP(decoded, outer, port); err != nil {
		t.Fatal(err)
	}
	return []byte(strings.Join(application, "\n") + "\n"), native, decoded
}

func TestProtectedEgressETW(t *testing.T) {
	binary := os.Getenv("WGC_OWNED_EGRESS")
	directory := os.Getenv("WGC_OWNED_EGRESS_REPORTS")
	if !filepath.IsAbs(binary) || !filepath.IsAbs(directory) {
		t.Fatal("absolute protected observer/report paths required")
	}
	for _, name := range []string{"owned_egress.exe", "sdk_cpp.exe", "sdk_c17.exe", "sdk_data.exe"} {
		path := filepath.Join(filepath.Dir(binary), name)
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal("just-built sibling image missing")
		}
		t.Logf("RESULT protected-image name=%s sha256=%x", name, sha256.Sum256(data))
	}
	lab := buildCurrentLab(t)
	type testCase struct {
		name, selector, scenario string
		family, outer            int
	}
	var cases []testCase
	for _, family := range []int{4, 6} {
		for _, scenario := range []string{"success", "denied", "failed-dns", "no-resolver", "timeout", "peer-failure"} {
			cases = append(cases, testCase{fmt.Sprintf("%s-v%d", scenario, family), "cpp", scenario, family, 4})
		}
		cases = append(cases, testCase{fmt.Sprintf("cancel-v%d", family), "data", "cancel", family, 4}, testCase{fmt.Sprintf("outer6-v%d", family), "data", "matrix", family, 6})
	}
	cases = append(cases, testCase{"c17-v4", "c17", "success", 4, 4})
	for _, inline := range []string{"1", "0"} {
		for _, fixture := range cases {
			t.Run(fixture.name+"-inline"+inline, func(t *testing.T) {
				var nonce [16]byte
				if _, err := rand.Read(nonce[:]); err != nil {
					t.Fatal("protected request identity")
				}
				marker := hex.EncodeToString(nonce[:])
				pair := newPipePair(t, lab)
				ready := filepath.Join(t.TempDir(), "ready.json")
				peer := startPipePeer(t, lab, ready, pair.Server)
				info := peer.readiness(t, ready)
				_, text, _ := net.SplitHostPort(info.Endpoint)
				peerPort, _ := strconv.Atoi(text)
				port := peerPort
				var peerOutput []byte
				if fixture.scenario == "peer-failure" {
					peerOutput = gracefulSDKPeer(t, peer, pair, info.Endpoint)
					silent, err := net.ListenPacket("udp4", info.Endpoint)
					if err != nil {
						t.Fatal("owned stopped-peer tuple reservation")
					}
					defer silent.Close()
				}
				if fixture.scenario == "timeout" {
					pair.Client.Peer = newPipePair(t, lab).Client.Peer
				}
				if fixture.outer == 6 {
					path := newSDKPath(t, 6, peerPort, 1504)
					port = path.socket.LocalAddr().(*net.UDPAddr).Port
				}
				application, native, decoded := protectedObserved(t, binary, pair, port, inline, fixture.selector, fixture.scenario, marker, fixture.family, fixture.outer)
				if fixture.selector == "data" {
					if !bytes.Contains(application, []byte("RESULT sdk-data passed=1 failed=0 skipped=0")) {
						t.Fatal("protected data execution missing")
					}
				} else {
					result := 0
					switch fixture.scenario {
					case "denied":
						result = 3
					case "failed-dns", "no-resolver":
						result = 9
					case "timeout", "peer-failure":
						result = 5
					}
					portableResult(t, application, fixture.selector == "c17", result)
				}
				if fixture.scenario != "peer-failure" {
					peerOutput = gracefulSDKPeer(t, peer, pair, info.Endpoint)
				}
				service := tunnelIP
				if fixture.family == 6 {
					service = tunnelIP6
				}
				if fixture.scenario == "success" || fixture.scenario == "denied" {
					seed := 16
					if fixture.selector == "c17" {
						seed = 17
					}
					payload := make([]byte, 4096)
					for i := range payload {
						payload[i] = byte(i*37 + seed)
					}
					if fixture.selector == "cpp" {
						copy(payload, []byte(marker))
					}
					tcpService := routedIP
					if fixture.family == 6 {
						tcpService = service
					}
					receipt(t, peerOutput, "RECEIPT", tcpService, payload)
					if fixture.scenario == "success" {
						receipt(t, peerOutput, "UDP_RECEIPT", service, payload[:32])
					}
				} else if fixture.scenario == "matrix" {
					receipt(t, peerOutput, "TCP_FINAL", service, sdkBytes(65536, fixture.family, 1420))
				} else if fixture.scenario == "cancel" {
					if !bytes.Contains(peerOutput, []byte("STALL_ACCEPT service="+service+"\n")) {
						t.Fatal("independent stalled stream missing")
					}
				} else if fixture.scenario == "failed-dns" {
					if !bytes.Contains(peerOutput, []byte("DNS_RECEIPT kind=nx\n")) {
						t.Fatal("independent failed DNS receipt missing")
					}
				} else if bytes.Contains(peerOutput, []byte("RECEIPT service=")) {
					t.Fatal("silent/unauthenticated case delivered service data")
				}
				// Alter actual decoded evidence to exercise policy rejections beyond the
				// native session completeness checks, without creating any extra traffic.
				mutations := 0
				reject := func(candidate nativeSocketReport) {
					t.Helper()
					mutations++
					if onlyPeerUDP(candidate, fixture.outer, port) == nil {
						t.Fatal("altered protected evidence accepted")
					}
				}
				candidate := decoded
				for _, address := range offPeerLoopbackAddresses(fixture.outer) {
					// Both views use the same changed address and unchanged port,
					// so history consistency cannot substitute for exact-peer policy.
					reject(nativeAddressMutation(decoded, address))
				}
				candidate.ResolverActivity = 1
				reject(candidate)
				candidate = decoded
				candidate.Sockets = append([]nativeSocket(nil), decoded.Sockets...)
				candidate.Sockets[0].Type = 1
				reject(candidate)
				candidate = decoded
				candidate.Sockets = append([]nativeSocket(nil), decoded.Sockets...)
				candidate.Sockets[0].Port = port%65535 + 1
				reject(candidate)
				candidate = decoded
				candidate.Connections = append(append([]nativeSocket(nil), decoded.Connections...), decoded.Connections[0])
				reject(candidate)
				path := filepath.Join(directory, "protected-"+fixture.name+"-inline"+inline+".json")
				var receipts []string
				for _, line := range strings.Split(strings.TrimSpace(string(peerOutput)), "\n") {
					for _, prefix := range []string{"RECEIPT ", "UDP_RECEIPT ", "TCP_FINAL ", "DNS_RECEIPT ", "STALL_ACCEPT ", "STOP "} {
						if strings.HasPrefix(line, prefix) {
							receipts = append(receipts, line)
							break
						}
					}
				}
				report := struct {
					Case, Marker      string
					MarkerPlacement   string
					Native            []string
					Decoded           nativeSocketReport
					PeerReceiptSHA256 string
					PeerReceipts      []string
					Application       string
					RejectedMutations int
					Qualification     bool
					Gaps              []string
				}{fixture.name, marker, map[bool]string{true: "CPP request payload prefix", false: "run correlation only; fixed fixture payload and fresh peer profile"}[fixture.selector == "cpp"], native, decoded, fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(receipts, "\n")))), receipts, string(application), mutations, false, []string{decoded.Gap, "No shared resolver tracing or deliberate host DNS query; caller resolver positive control not established."}}
				data, _ := json.MarshalIndent(report, "", "  ")
				if err := os.WriteFile(path, append(data, '\n'), 0600); err != nil {
					t.Fatal("protected sanitized report write")
				}
				t.Logf("RESULT protected-etw case=%s inline=%s native-sockets=%d receipts-checked=1 qualification=unavailable report=%s", fixture.name, inline, len(decoded.Sockets), path)
			})
		}
	}
}
