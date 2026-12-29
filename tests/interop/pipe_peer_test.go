// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

type pipePair struct {
	Server credentials `json:"server"`
	Client credentials `json:"client"`
}

func credentialLine(value credentials) []byte {
	line, _ := json.Marshal(value)
	return append(line, '\n')
}

func labCommand(t *testing.T, binary string, input []byte, args ...string) ([]byte, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binary, args...)
	command.Stdin = bytes.NewReader(input)
	output, err := command.CombinedOutput()
	if ctx.Err() != nil || command.ProcessState == nil {
		t.Fatal("lab child failed to start or exceeded its deadline")
	}
	if err != nil {
		if _, ok := err.(*exec.ExitError); !ok {
			t.Fatal("lab child execution failed")
		}
	}
	return output, command.ProcessState.ExitCode()
}

func newPipePair(t *testing.T, binary string) pipePair {
	t.Helper()
	output, code := labCommand(t, binary, nil, "-mode", "generate-pipe")
	var pair pipePair
	if code != 0 || json.Unmarshal(output, &pair) != nil || len(pair.Server.Private) != 64 || len(pair.Client.Private) != 64 {
		t.Fatal("private pipe generation failed")
	}
	return pair
}

func noSecretOutput(t *testing.T, output []byte, profiles ...credentials) {
	t.Helper()
	for _, profile := range profiles {
		for _, secret := range []string{profile.Private, profile.Peer, profile.PSK} {
			if secret != "" && bytes.Contains(output, []byte(secret)) {
				t.Fatal("secret appeared in lab output")
			}
		}
	}
}

type pipePeer struct {
	command *exec.Cmd
	input   io.WriteCloser
	output  bytes.Buffer
	done    chan struct{}
	err     error
	cancel  context.CancelFunc
}

func startPipePeer(t *testing.T, binary, ready string, profile credentials, extra ...string) *pipePeer {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	args := append([]string{"-mode", "server", "-input", "-", "-ready", ready, "-control-stdin"}, extra...)
	p := &pipePeer{command: exec.CommandContext(ctx, binary, args...), done: make(chan struct{}), cancel: cancel}
	p.command.Stdout, p.command.Stderr = &p.output, &p.output
	var err error
	p.input, err = p.command.StdinPipe()
	if err != nil {
		cancel()
		t.Fatal("peer input pipe creation failed")
	}
	if err = p.command.Start(); err != nil {
		p.input.Close()
		cancel()
		t.Fatal("peer process creation failed")
	}
	go func() { p.err = p.command.Wait(); close(p.done) }()
	// Cleanup is registered before provisioning. Even broken stdin must close,
	// kill if necessary, and reap this exact child before test storage retires.
	t.Cleanup(func() { p.stop(t, true, true) })
	if _, err = p.input.Write(credentialLine(profile)); err != nil {
		p.stop(t, true, true)
		t.Fatal("peer private provisioning failed")
	}
	return p
}

func (p *pipePeer) stop(t *testing.T, force, eof bool) []byte {
	t.Helper()
	select {
	case <-p.done:
	default:
		if force {
			p.command.Process.Kill()
		} else if !eof {
			// Write failure never bypasses close and wait.
			p.input.Write([]byte{'s'})
		}
	}
	p.input.Close()
	select {
	case <-p.done:
	case <-time.After(10 * time.Second):
		p.command.Process.Kill()
		select {
		case <-p.done:
		case <-time.After(5 * time.Second):
			t.Fatal("owned peer could not be reaped after forced cleanup")
		}
		p.cancel()
		t.Fatal("peer exceeded graceful cleanup deadline")
	}
	p.cancel()
	return p.output.Bytes()
}

func (p *pipePeer) readiness(t *testing.T, path string) readiness {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-p.done:
			t.Fatal("peer exited before readiness")
		default:
		}
		var info readiness
		if data, err := os.ReadFile(path); err == nil && json.Unmarshal(data, &info) == nil {
			if info.Implementation != identity || !strings.HasPrefix(info.Endpoint, "127.0.0.1:") {
				t.Fatal("unexpected readiness identity or non-loopback endpoint")
			}
			return info
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("peer readiness deadline")
	return readiness{}
}

func listenersRetired(t *testing.T, endpoint string) {
	t.Helper()
	_, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		t.Fatal("invalid retired endpoint")
	}
	// The default wireguard-go bind owns wildcard sockets even though every
	// test datagram targets loopback. Rebind that actual scope: a loopback-only
	// bind can coexist with a wildcard listener on Windows.
	for _, tuple := range [][2]string{{"udp4", "0.0.0.0"}, {"udp6", "::"}} {
		listener, err := net.ListenPacket(tuple[0], net.JoinHostPort(tuple[1], port))
		if err != nil {
			t.Fatal("reaped peer retained a native UDP listener")
		}
		listener.Close()
	}
}

func buildCurrentLab(t *testing.T) string {
	t.Helper()
	// Always build current source into owned scratch. A caller-supplied binary
	// cannot silently satisfy tests for another candidate.
	binary := filepath.Join(t.TempDir(), "pipe-lab")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if output, err := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-trimpath", "-o", binary, ".").CombinedOutput(); err != nil {
		_ = output // Compiler output has no provisioning; host build retains its own log.
		t.Fatal("current-source reference lab build failed")
	}
	data, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal("current-source lab binary unavailable")
	}
	t.Logf("RESULT peer-binary sha256=%x", sha256.Sum256(data))
	return binary
}

func TestPipePeerLifetime(t *testing.T) {
	binary := buildCurrentLab(t)
	for _, name := range []string{"good-1", "good-fixed-port", "good-advertised-port", "good-psk", "wrong-key", "psk-mismatch", "parent-eof", "forced-exit"} {
		t.Run(name, func(t *testing.T) {
			pair := newPipePair(t, binary)
			if name == "good-psk" || name == "psk-mismatch" {
				pair.Server.PSK, pair.Client.PSK = strings.Repeat("57", 32), strings.Repeat("57", 32)
				if name == "psk-mismatch" {
					pair.Client.PSK = strings.Repeat("58", 32)
				}
			}
			if name == "wrong-key" {
				pair.Client.Peer = newPipePair(t, binary).Client.Peer
			}
			ready := filepath.Join(t.TempDir(), "ready.json")
			var extra []string
			var requested string
			if name == "good-fixed-port" || name == "good-advertised-port" {
				reservation, err := net.ListenPacket("udp4", "0.0.0.0:0")
				if err != nil {
					t.Fatal("requested-port reservation failed")
				}
				requested = strconv.Itoa(reservation.LocalAddr().(*net.UDPAddr).Port)
				reservation.Close()
				extra = []string{"-listen-port", requested}
				if name == "good-advertised-port" {
					extra = append(extra, "-advertise-endpoint", net.JoinHostPort("127.0.0.1", requested))
				}
			}
			peer := startPipePeer(t, binary, ready, pair.Server, extra...)
			info := peer.readiness(t, ready)
			if requested != "" && info.Endpoint != net.JoinHostPort("127.0.0.1", requested) {
				t.Fatal("available requested port was not preserved")
			}
			if name != "parent-eof" && name != "forced-exit" {
				output, code := labCommand(t, binary, credentialLine(pair.Client), "-mode", "probe", "-input", "-", "-ready", ready)
				noSecretOutput(t, output, pair.Server, pair.Client)
				if name == "wrong-key" || name == "psk-mismatch" {
					if code != 1 || string(output) != "FAIL: TCP service unreachable\n" {
						t.Fatal("invalid credentials progressed or failed for an unrelated reason")
					}
				} else {
					for _, marker := range []string{"PASS peer-echo bytes=4096", "PASS off-subnet-echo bytes=4096", "PASS inner-dns A=198.18.0.9", "PASS authenticated-handshake tx-positive rx-positive"} {
						if code != 0 || !bytes.Contains(output, []byte(marker)) {
							t.Fatal("valid independent peer did not authenticate and exchange data")
						}
					}
				}
			}
			output := peer.stop(t, name == "forced-exit", name == "parent-eof")
			noSecretOutput(t, output, pair.Server, pair.Client)
			if name != "forced-exit" && (peer.err != nil || !bytes.Contains(output, []byte("STOP forwarded_packets="))) {
				t.Fatal("peer did not complete graceful cleanup")
			}
			if name == "forced-exit" && (peer.err == nil || peer.command.ProcessState.ExitCode() == 0 || bytes.Contains(output, []byte("STOP forwarded_packets="))) {
				t.Fatal("forced exit did not produce an abnormal reaped child")
			}
			listenersRetired(t, info.Endpoint)
			t.Log("RESULT peer reaped=1 listeners-retired=1 secret-output=0")
		})
	}
	t.Run("silent-peer", func(t *testing.T) {
		pair := newPipePair(t, binary)
		silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal("silent peer bind failed")
		}
		defer silent.Close()
		ready := filepath.Join(t.TempDir(), "ready.json")
		info := readiness{identity, silent.LocalAddr().String(), tunnelIP + ":7007", routedIP + ":7007", tunnelIP + ":53"}
		if writeExclusive(ready, info) != nil {
			t.Fatal("silent readiness creation failed")
		}
		output, code := labCommand(t, binary, credentialLine(pair.Client), "-mode", "probe", "-input", "-", "-ready", ready)
		noSecretOutput(t, output, pair.Client)
		if code != 1 || string(output) != "FAIL: TCP service unreachable\n" {
			t.Fatal("silent peer did not fail closed at the operation deadline")
		}
	})
	t.Run("early-exit", func(t *testing.T) {
		pair := newPipePair(t, binary)
		// Match the reference bind's actual wildcard scope. Windows permits
		// a loopback-only reservation to coexist at this port; neither fixture
		// sends any traffic through the reserved socket.
		occupied, err := net.ListenPacket("udp4", "0.0.0.0:0")
		if err != nil {
			t.Fatal("startup conflict bind failed")
		}
		defer occupied.Close()
		port := occupied.LocalAddr().(*net.UDPAddr).Port
		ready := filepath.Join(t.TempDir(), "absent.json")
		for _, advertised := range []bool{false, true} {
			args := []string{"-mode", "server", "-input", "-", "-control-stdin", "-ready", ready, "-listen-port", strconv.Itoa(port)}
			if advertised {
				args = append(args, "-advertise-endpoint", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
			}
			output, code := labCommand(t, binary, credentialLine(pair.Server), args...)
			noSecretOutput(t, output, pair.Server)
			// EventUp and explicit startup may observe the conflict at different
			// stages. All outcomes must fail before readiness, never silently
			// retry on an ephemeral port. No unrelated failure satisfies this.
			cause := string(output)
			bindFailure := cause == "FAIL: WireGuard UDP bind failed\n" ||
				cause == "FAIL: WireGuard peer configuration failed\n" ||
				cause == "FAIL: listening port does not match request\n"
			if _, err := os.Stat(ready); !os.IsNotExist(err) || code != 1 || !bindFailure {
				t.Fatal("early startup failure was not bounded before readiness")
			}
		}
	})
	t.Run("malformed-pipe-inputs", func(t *testing.T) {
		for _, fixture := range []struct{ input, failure string }{
			{"{}\n", "invalid key encoding"},
			{"{\"unknown\":1}\n", "invalid protected input"},
			{strings.Repeat(" ", 4097) + "\n", "invalid private pipe input"},
		} {
			output, code := labCommand(t, binary, []byte(fixture.input), "-mode", "probe", "-input", "-", "-ready", "absent")
			if code != 1 || string(output) != "FAIL: "+fixture.failure+"\n" {
				t.Fatal("malformed input was not rejected before readiness access")
			}
		}
	})
	t.Run("broken-provisioning", func(t *testing.T) {
		// Close input without a credential line: the child must terminate, and
		// the supervisor's cleanup must reap it despite a closed input pipe.
		output, code := labCommand(t, binary, nil, "-mode", "server", "-input", "-", "-control-stdin", "-ready", filepath.Join(t.TempDir(), "absent.json"))
		if code != 1 || string(output) != "FAIL: invalid private pipe input\n" {
			t.Fatal("broken private provisioning did not settle")
		}
	})
}
