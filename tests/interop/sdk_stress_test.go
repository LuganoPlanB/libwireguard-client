// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build sdkinterop

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Keep the client's numeric UDP tuple continuously bound during the real peer
// stop. Pausing holds the same mutex as forwarding, so no send to the retiring
// peer remains in flight when the supervisor reaps it. This models silence,
// separately from native ICMP/socket-failure tests; it changes no host settings.
type stressRelay struct {
	socket                 *net.UDPConn
	mu                     sync.Mutex
	paused, stopping       bool
	client                 *net.UDPAddr
	clientDrops, peerDrops uint64
	err                    error
	done                   chan struct{}
}

func newStressRelay(t *testing.T, endpoint string) *stressRelay {
	t.Helper()
	peer, err := net.ResolveUDPAddr("udp4", endpoint)
	if err != nil || !peer.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatal("numeric loopback peer tuple required")
	}
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal("owned loopback relay bind")
	}
	p := &stressRelay{socket: socket, done: make(chan struct{})}
	go func() {
		defer close(p.done)
		buffer := make([]byte, 65535)
		for {
			count, source, err := socket.ReadFromUDP(buffer)
			p.mu.Lock()
			if err != nil {
				if !p.stopping {
					p.err = err
				}
				p.mu.Unlock()
				return
			}
			if !source.IP.Equal(net.IPv4(127, 0, 0, 1)) {
				p.err = fmt.Errorf("non-loopback relay sender")
				p.mu.Unlock()
				return
			}
			if p.paused {
				if source.Port == peer.Port {
					p.peerDrops++
				} else if p.client != nil && source.Port == p.client.Port && source.IP.Equal(p.client.IP) {
					p.clientDrops++
				} else {
					p.err = fmt.Errorf("unattributed sender during paused outage")
					p.mu.Unlock()
					return
				}
				p.mu.Unlock()
				continue
			}
			target := peer
			if source.Port == peer.Port {
				target = p.client
			} else {
				p.client = source
			}
			if target != nil {
				_, err = socket.WriteToUDP(buffer[:count], target)
			}
			if err != nil {
				p.err = err
				p.mu.Unlock()
				return
			}
			p.mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		p.mu.Lock()
		p.stopping = true
		p.mu.Unlock()
		socket.Close()
		select {
		case <-p.done:
		case <-time.After(5 * time.Second):
			t.Error("owned relay did not retire")
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.err != nil {
			t.Error("owned relay lost observation/forwarding")
		}
	})
	return p
}

func (p *stressRelay) pause(t *testing.T, value bool) {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	select {
	case <-p.done:
		t.Fatal("relay exited before transition")
	default:
	}
	p.paused = value
}

func stressRun(t *testing.T, binary string, pair pipePair, port int, inline, mode, family string, transition func(string)) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binary, mode, family)
	command.Env = append(os.Environ(), "WG_INLINE_CRYPTO="+inline)
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal("stress private input pipe")
	}
	output, err := command.StdoutPipe()
	if err != nil {
		input.Close()
		t.Fatal("stress observation pipe")
	}
	var diagnostic bytes.Buffer
	command.Stderr = &diagnostic
	if err = command.Start(); err != nil {
		input.Close()
		t.Fatal("stress consumer start")
	}
	lines := make(chan string, 64)
	done := make(chan error, 1)
	go func() {
		scanner := bufio.NewScanner(output)
		for scanner.Scan() {
			select {
			case lines <- scanner.Text():
			case <-ctx.Done():
			}
		}
		scanErr := scanner.Err()
		if scanErr != nil {
			command.Process.Kill()
		}
		waitErr := command.Wait()
		if scanErr != nil {
			done <- scanErr
		} else {
			done <- waitErr
		}
		close(lines)
	}()
	// This cleanup also runs on a transition assertion: settle this exact child
	// before returning to the peer's registered cleanup.
	defer func() {
		input.Close()
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("stress child did not retire")
		}
	}()
	if _, err = fmt.Fprintf(input, "%s\n%s\n%d\n", pair.Client.Private, pair.Client.Peer, port); err != nil {
		t.Fatal("stress private provisioning")
	}
	if mode != "recovery" {
		input.Close()
	}
	var result bytes.Buffer
	for line := range lines {
		result.WriteString(line + "\n")
		if strings.HasPrefix(line, "BARRIER ") {
			if transition == nil {
				t.Fatal("unexpected stress transition")
			}
			transition(strings.TrimPrefix(line, "BARRIER "))
			if _, err = input.Write([]byte("continue\n")); err != nil {
				t.Fatal("stress transition input")
			}
		}
	}
	waitErr := <-done
	// Keep the cleanup idempotent without calling Wait twice.
	done <- waitErr
	result.Write(diagnostic.Bytes())
	noSecretOutput(t, result.Bytes(), pair.Server, pair.Client)
	expected := 0
	if mode == "retained-handle" {
		expected = 1
	}
	if ctx.Err() != nil || command.ProcessState == nil || command.ProcessState.ExitCode() != expected {
		t.Logf("stress diagnostic: %s", result.String())
		t.Fatal("stress deadline or unexpected consumer exit")
	}
	if expected == 0 && waitErr != nil {
		t.Fatal("stress output or wait error")
	}
	return result.Bytes()
}

func TestSDKStress(t *testing.T) {
	binary := os.Getenv("WGC_SDK_STRESS")
	limits := os.Getenv("WGC_SDK_LIMITS")
	for _, artifact := range []struct{ path, label string }{{binary, "stress"}, {limits, "limits"}} {
		if !filepath.IsAbs(artifact.path) {
			t.Fatal("absolute complete SDK stress consumers required")
		}
		value, err := os.ReadFile(artifact.path)
		if err != nil {
			t.Fatal("stress consumer unavailable")
		}
		t.Logf("RESULT %s-binary sha256=%x", artifact.label, sha256.Sum256(value))
	}
	lab := buildCurrentLab(t)
	for _, inline := range []string{"1", "0"} {
		t.Run("limits-inline"+inline, func(t *testing.T) {
			pair := newPipePair(t, lab)
			silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal("owned loopback limit peer")
			}
			defer silent.Close()
			output := stressRun(t, limits, pair, silent.LocalAddr().(*net.UDPAddr).Port, inline, "limits", "4", nil)
			if !bytes.Contains(output, []byte("SUMMARY={\"executed\":1,\"passed\":1,\"failed\":0,\"skipped\":0,\"observedPendingCalls\":32}")) ||
				!bytes.Contains(output, []byte("\"packetSlotsEachDirection\":256")) || !bytes.Contains(output, []byte("\"engineElementsEachDirection\":1024")) {
				t.Fatal("native resource-limit execution evidence missing")
			}
			t.Log(strings.TrimSpace(string(output)))
		})
		t.Run("detector-inline"+inline, func(t *testing.T) {
			pair := newPipePair(t, lab)
			silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal("owned loopback control socket")
			}
			defer silent.Close()
			output := stressRun(t, binary, pair, silent.LocalAddr().(*net.UDPAddr).Port, inline, "retained-handle", "4", nil)
			if !bytes.Contains(output, []byte("DETECTED retained-handle resources-restored=1\n")) {
				t.Fatal("retained handle control not detected")
			}
			if !bytes.Contains(output, []byte("DETECTED retained-thread identities-restored=1\n")) {
				t.Fatal("retained thread control not detected")
			}
		})
		for _, family := range []string{"4", "6"} {
			t.Run("cycles-v"+family+"-inline"+inline, func(t *testing.T) {
				pair := newPipePair(t, lab)
				// These calls must remain pending. A bound, deliberately silent
				// owned peer avoids native ICMP errors without a long-lived child.
				silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal("owned loopback silent peer")
				}
				defer silent.Close()
				port := silent.LocalAddr().(*net.UDPAddr).Port
				output := stressRun(t, binary, pair, port, inline, "cycles", family, nil)
				if !bytes.Contains(output, []byte("RESULT cycles executed=1000 passed=1000 observedPending=3000")) ||
					!bytes.Contains(output, []byte("RESULT allocations attempts=")) ||
					!bytes.Contains(output, []byte("RESULT limits slots=32 plusOne=resource retained=resource recovered=1")) {
					t.Fatal("stress execution evidence incomplete")
				}
				// Preserve only counts and timing after the secret scan.
				t.Log(strings.TrimSpace(string(output)))
			})
			t.Run("recovery-v"+family+"-inline"+inline, func(t *testing.T) {
				pair := newPipePair(t, lab)
				ready := filepath.Join(t.TempDir(), "ready.json")
				peer := startPipePeer(t, lab, ready, pair.Server)
				info := peer.readiness(t, ready)
				_, text, _ := net.SplitHostPort(info.Endpoint)
				relay := newStressRelay(t, info.Endpoint)
				port := relay.socket.LocalAddr().(*net.UDPAddr).Port
				stage := 0
				var clientDropsAtStop, peerDropsAtStop uint64
				output := stressRun(t, binary, pair, port, inline, "recovery", family, func(barrier string) {
					switch {
					case stage == 0 && barrier == "outage":
						relay.pause(t, true)
						before := gracefulSDKPeer(t, peer, pair, info.Endpoint)
						service := tunnelIP
						if family == "6" {
							service = tunnelIP6
						}
						receipt(t, before, "RECEIPT", service, bytes.Repeat([]byte{0x41}, 4096))
						// The interval starts only after the actual peer is reaped.
						relay.mu.Lock()
						clientDropsAtStop = relay.clientDrops
						peerDropsAtStop = relay.peerDrops
						relay.mu.Unlock()
						stage++
					case stage == 1 && barrier == "restart":
						relay.mu.Lock()
						dropped := relay.clientDrops - clientDropsAtStop
						peerDropped := relay.peerDrops - peerDropsAtStop
						relay.mu.Unlock()
						if dropped == 0 {
							t.Fatal("silent outage did not drop datagrams from the known client tuple after peer reap")
						}
						ready = filepath.Join(t.TempDir(), "restarted.json")
						peer = startPipePeer(t, lab, ready, pair.Server, "-listen-port", text, "-advertise-endpoint", info.Endpoint)
						if peer.readiness(t, ready).Endpoint != info.Endpoint {
							t.Fatal("peer restart endpoint changed")
						}
						relay.pause(t, false)
						t.Logf("RESULT outage peer-reaped=1 client-datagrams-dropped=%d peer-datagrams-dropped=%d client-tuple-stable=1", dropped, peerDropped)
						stage++
					default:
						t.Fatal("invalid recovery barrier order")
					}
				})
				if stage != 2 || !bytes.Contains(output, []byte("after=1 closed=1\n")) ||
					!bytes.Contains(output, []byte("RESULT historical-flow before-transfer=closed after-transfer=closed outputs-cleared=1\n")) {
					t.Fatal("missing same-endpoint recovery")
				}
				relay.pause(t, true)
				after := gracefulSDKPeer(t, peer, pair, info.Endpoint)
				service := tunnelIP
				if family == "6" {
					service = tunnelIP6
				}
				receipt(t, after, "RECEIPT", service, bytes.Repeat([]byte{0x42}, 4096))
				t.Log(strings.TrimSpace(string(output)))
			})
		}
	}
}
