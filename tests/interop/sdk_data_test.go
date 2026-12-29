// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build sdkinterop

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Transparent local datagram path, without route/firewall changes or packet
// reconstruction. Each side sends only to its fixed peer; the finite IP budget
// drops oversize real encrypted datagrams, modelling absent ICMP/PTB.
type sdkPath struct {
	socket                   *net.UDPConn
	peer                     *net.UDPAddr
	done                     chan struct{}
	mu                       sync.Mutex
	maxData, dropped, frames int
	budget, header           int
}

func newSDKPath(t *testing.T, outer, port, budget int) *sdkPath {
	t.Helper()
	family, ip, header := "udp4", net.IPv4(127, 0, 0, 1), 20
	if outer == 6 {
		family, ip, header = "udp6", net.IPv6loopback, 40
	}
	socket, err := net.ListenUDP(family, &net.UDPAddr{IP: ip})
	if err != nil {
		t.Fatal("local path proxy bind failed")
	}
	p := &sdkPath{socket: socket, peer: &net.UDPAddr{IP: ip, Port: port}, done: make(chan struct{}), budget: budget, header: header}
	go func() {
		defer close(p.done)
		buffer := make([]byte, 65535)
		var client *net.UDPAddr
		for {
			count, source, err := socket.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			fromPeer := source.Port == p.peer.Port && source.IP.Equal(p.peer.IP)
			if !fromPeer {
				if client == nil {
					client = source
				} else if source.Port != client.Port || !source.IP.Equal(client.IP) {
					continue
				}
			}
			p.mu.Lock()
			p.frames++
			if count >= 4 && binary.LittleEndian.Uint32(buffer[:4]) == 4 && count+p.header+8 > p.maxData {
				p.maxData = count + p.header + 8
			}
			drop := count+p.header+8 > p.budget
			if drop {
				p.dropped++
			}
			p.mu.Unlock()
			if drop {
				continue
			}
			if fromPeer {
				if client != nil {
					socket.WriteToUDP(buffer[:count], client)
				}
			} else {
				socket.WriteToUDP(buffer[:count], p.peer)
			}
		}
	}()
	t.Cleanup(func() { socket.Close(); <-p.done })
	return p
}

func sdkBytes(size, inner, mtu int) []byte {
	value := make([]byte, size)
	for i := range value {
		value[i] = byte(i*43 + inner + mtu)
	}
	return value
}

func sdkRun(t *testing.T, binary string, pair pipePair, port int, inline string, args ...string) []byte {
	return sdkRunResult(t, binary, pair, port, inline, 0, args...)
}

func sdkRunResult(t *testing.T, binary string, pair pipePair, port int, inline string, expectedExit int, args ...string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binary, args...)
	command.Env = append(os.Environ(), "WG_INLINE_CRYPTO="+inline)
	command.Stdin = strings.NewReader(fmt.Sprintf("%s\n%s\n%d\n", pair.Client.Private, pair.Client.Peer, port))
	output, _ := command.CombinedOutput()
	noSecretOutput(t, output, pair.Server, pair.Client)
	if ctx.Err() != nil || command.ProcessState == nil {
		t.Fatal("SDK consumer failed to start or exceeded its bounded deadline")
	}
	if command.ProcessState.ExitCode() != expectedExit {
		// Only SDK diagnostic lines are retained. The fixtures never print
		// credentials or payload, and the secret scan precedes this output.
		t.Logf("consumer diagnostic: %s", strings.TrimSpace(string(output)))
		t.Fatal("SDK consumer returned failure")
	}
	return output
}

func receipt(t *testing.T, output []byte, prefix, service string, value []byte) {
	t.Helper()
	expected := fmt.Sprintf("%s service=%s bytes=%d sha256=%x", prefix, service, len(value), sha256.Sum256(value))
	if !bytes.Contains(output, []byte(expected+"\n")) {
		t.Fatal("independent peer byte/hash receipt missing")
	}
}

func gracefulSDKPeer(t *testing.T, peer *pipePeer, pair pipePair, endpoint string) []byte {
	t.Helper()
	output := peer.stop(t, false, false)
	noSecretOutput(t, output, pair.Server, pair.Client)
	if peer.err != nil || peer.command.ProcessState.ExitCode() != 0 || bytes.Count(output, []byte("STOP forwarded_packets=")) != 1 {
		t.Fatal("SDK reference peer did not complete one successful graceful shutdown")
	}
	listenersRetired(t, endpoint)
	return output
}

func portableResult(t *testing.T, output []byte, c17 bool, result int) {
	t.Helper()
	expected := fmt.Sprintf("portable-c17 result=%d\n", result)
	if !c17 {
		names := map[int]string{0: "ok", 3: "denied", 5: "timeout", 9: "dns"}
		expected = fmt.Sprintf("portable-client result=%d name=%s\n", result, names[result])
	}
	if strings.ReplaceAll(string(output), "\r\n", "\n") != expected {
		t.Fatal("portable consumer exact result/name diagnostic mismatch")
	}
}

func TestSDKData(t *testing.T) {
	data, cpp, c17 := os.Getenv("WGC_SDK_DATA"), os.Getenv("WGC_SDK_CPP"), os.Getenv("WGC_SDK_C17")
	for _, path := range []string{data, cpp, c17} {
		if !filepath.IsAbs(path) {
			t.Fatal("absolute complete-SDK consumer paths required")
		}
		value, err := os.ReadFile(path)
		if err != nil {
			t.Fatal("complete-SDK consumer unavailable")
		}
		t.Logf("RESULT consumer-binary name=%s sha256=%x", filepath.Base(path), sha256.Sum256(value))
	}
	lab := buildCurrentLab(t)
	type testCase struct {
		name, mode              string
		inner, outer, mtu, path int
		only                    bool
	}
	cases := []testCase{
		{"v4-over-v4", "matrix", 4, 4, 1420, 1500, false},
		{"v4-over-v6", "matrix", 4, 6, 1420, 1504, false},
		{"v6-over-v4", "matrix", 6, 4, 1420, 1500, false},
		{"v6-over-v6", "matrix", 6, 6, 1420, 1504, false},
		{"v6-only-over-v4", "matrix", 6, 4, 1280, 1500, true},
		{"v6-only-over-v6", "matrix", 6, 6, 1280, 1500, true},
		{"v4-min-over-v4", "matrix", 4, 4, 576, 1500, false},
		{"v4-min-over-v6", "matrix", 4, 6, 576, 1500, false},
		{"v6-min-over-v4", "matrix", 6, 4, 1280, 1500, false},
		{"v6-min-over-v6", "matrix", 6, 6, 1280, 1500, false},
		{"aligned-v4", "matrix", 4, 4, 1408, 1500, false},
		{"aligned-v6", "matrix", 6, 6, 1408, 1500, false},
		{"dns-v4-resolver", "dns", 4, 4, 1420, 1500, false},
		{"dns-v6-resolver", "dns", 6, 6, 1420, 1504, false},
		{"datagrams-v4", "datagrams", 4, 4, 1420, 1500, false},
		{"datagrams-v6", "datagrams", 6, 6, 1420, 1504, false},
		{"pressure-v4", "pressure", 4, 4, 1420, 1500, false},
		{"pressure-v6", "pressure", 6, 6, 1420, 1504, false},
		{"interrupt-v4", "interrupt", 4, 4, 1420, 1500, false},
		{"interrupt-v6", "interrupt", 6, 6, 1420, 1504, false},
		{"padding-blackhole", "path-drop", 6, 6, 1420, 1500, false},
		{"v4-blackhole", "path-drop", 4, 4, 576, 512, false},
	}
	for _, inline := range []string{"1", "0"} {
		for _, fixture := range cases {
			t.Run(fixture.name+"-inline"+inline, func(t *testing.T) {
				pair := newPipePair(t, lab)
				ready := filepath.Join(t.TempDir(), "ready.json")
				peer := startPipePeer(t, lab, ready, pair.Server)
				info := peer.readiness(t, ready)
				_, text, _ := net.SplitHostPort(info.Endpoint)
				port, _ := strconv.Atoi(text)
				path := newSDKPath(t, fixture.outer, port, fixture.path)
				only := "dual"
				if fixture.only {
					only = "only"
				}
				output := sdkRun(t, data, pair, path.socket.LocalAddr().(*net.UDPAddr).Port, inline, fixture.mode, strconv.Itoa(fixture.inner), strconv.Itoa(fixture.outer), strconv.Itoa(fixture.mtu), only, "private-pipe")
				if !bytes.Contains(output, []byte("RESULT sdk-data passed=1 failed=0 skipped=0")) {
					t.Fatal("SDK case execution marker absent")
				}
				peerOutput := gracefulSDKPeer(t, peer, pair, info.Endpoint)
				service := tunnelIP
				if fixture.inner == 6 {
					service = tunnelIP6
				}
				evidence := "byte-and-hash-receipts"
				if fixture.mode == "matrix" {
					receipt(t, peerOutput, "TCP_FINAL", service, sdkBytes(65536, fixture.inner, fixture.mtu))
					receipt(t, peerOutput, "UDP_RECEIPT", service, nil)
					limit := fixture.mtu - 28
					if fixture.inner == 6 {
						limit = fixture.mtu - 48
					}
					receipt(t, peerOutput, "UDP_RECEIPT", service, sdkBytes(limit, fixture.inner, fixture.mtu))
					receipt(t, peerOutput, "UDP_RECEIPT", service, sdkBytes(101, fixture.inner, fixture.mtu))
					if bytes.Count(peerOutput, []byte("UDP_WRONG_SOURCE service="+service+" bytes=12\n")) < 3 {
						t.Fatal("independent wrong-source injection receipts missing")
					}
					path.mu.Lock()
					maximum, dropped := path.maxData, path.dropped
					path.mu.Unlock()
					expected := 32 + ((fixture.mtu+15)/16)*16 + 8 + path.header
					if maximum != expected || dropped != 0 {
						t.Fatal("actual encrypted MTU boundary or fitting-path drop mismatch")
					}
				} else if fixture.mode == "path-drop" {
					evidence = "encrypted-path-drops-and-deadlines"
					path.mu.Lock()
					dropped := path.dropped
					path.mu.Unlock()
					if dropped == 0 {
						t.Fatal("undersized path did not drop real encrypted data")
					}
					if bytes.Contains(peerOutput, []byte("RECEIPT service=")) {
						t.Fatal("blackholed application data reached a peer service")
					}
				} else if fixture.mode == "dns" {
					receipt(t, peerOutput, "RECEIPT", routedIP, sdkBytes(4096, 4, 1420))
					for _, kind := range []string{"good", "sender", "alias", "short", "nx", "cycle", "tc", "denied", "two"} {
						if bytes.Count(peerOutput, []byte("DNS_RECEIPT kind="+kind+"\n")) < 2 {
							t.Fatal("both A/AAAA independent DNS receipts missing")
						}
					}
				} else if fixture.mode == "datagrams" {
					receipt(t, peerOutput, "RECEIPT", service, sdkBytes(4096, fixture.inner, 1420))
					for _, marker := range []string{"UDP_CONTROL operation=loss sent=6 dropped=1 duplicated=1 reordered=1", "UDP_CONTROL operation=hold sent=2", "UDP_CONTROL operation=late sent=2"} {
						if !bytes.Contains(peerOutput, []byte(marker)) {
							t.Fatal("independent UDP control receipt missing")
						}
					}
				} else if fixture.mode == "pressure" || fixture.mode == "interrupt" {
					evidence = "independent-stall-accept"
					if !bytes.Contains(peerOutput, []byte("STALL_ACCEPT service="+service+"\n")) {
						t.Fatal("peer did not accept the independently stalled TCP flow")
					}
				}
				t.Logf("RESULT sdk-case name=%s inline=%s evidence=%s graceful-peer=1", fixture.name, inline, evidence)
			})
		}
		for _, consumer := range []struct {
			name, path string
			seed       int
		}{{"cpp", cpp, 16}, {"c17", c17, 17}} {
			t.Run("portable-"+consumer.name+"-inline"+inline, func(t *testing.T) {
				pair := newPipePair(t, lab)
				ready := filepath.Join(t.TempDir(), "ready.json")
				peer := startPipePeer(t, lab, ready, pair.Server)
				info := peer.readiness(t, ready)
				_, text, _ := net.SplitHostPort(info.Endpoint)
				port, _ := strconv.Atoi(text)
				output := sdkRun(t, consumer.path, pair, port, inline)
				portableResult(t, output, consumer.name == "c17", 0)
				peerOutput := gracefulSDKPeer(t, peer, pair, info.Endpoint)
				payload := make([]byte, 4096)
				for i := range payload {
					payload[i] = byte(i*37 + consumer.seed)
				}
				receipt(t, peerOutput, "RECEIPT", routedIP, payload)
				receipt(t, peerOutput, "UDP_RECEIPT", tunnelIP, payload[:32])
			})
		}
		for _, name := range []string{"cpp-no-resolver", "cpp-redirect-denied", "cpp-wrong-key", "c17-wrong-key"} {
			t.Run(name+"-inline"+inline, func(t *testing.T) {
				pair := newPipePair(t, lab)
				ready := filepath.Join(t.TempDir(), "ready.json")
				peer := startPipePeer(t, lab, ready, pair.Server)
				info := peer.readiness(t, ready)
				_, text, _ := net.SplitHostPort(info.Endpoint)
				port, _ := strconv.Atoi(text)
				consumer, expected, args := cpp, 5, []string{"--timeout-ms", "80"}
				if name == "cpp-no-resolver" {
					expected, args = 9, []string{"--no-resolver"}
				}
				if name == "cpp-redirect-denied" {
					expected, args = 3, []string{"--redirect", "203.0.113.8"}
				}
				if name == "c17-wrong-key" {
					consumer, args = c17, nil
				}
				if strings.Contains(name, "wrong-key") {
					pair.Client.Peer = newPipePair(t, lab).Client.Peer
				}
				output := sdkRunResult(t, consumer, pair, port, inline, 1, args...)
				portableResult(t, output, name == "c17-wrong-key", expected)
				peerOutput := gracefulSDKPeer(t, peer, pair, info.Endpoint)
				if name != "cpp-redirect-denied" && bytes.Contains(peerOutput, []byte("RECEIPT service=")) {
					t.Fatal("denied or unauthenticated consumer delivered application data")
				}
			})
		}
	}
}
