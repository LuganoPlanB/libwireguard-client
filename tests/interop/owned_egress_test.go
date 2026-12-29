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
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

type ownedReceipt struct {
	Family      int    `json:"family"`
	Protocol    string `json:"protocol"`
	Marker      string `json:"marker"`
	Source      string `json:"source"`
	Port, Bytes int
	SHA256      string `json:"sha256"`
}
type ownedEvidence struct {
	Scenario, Marker, BinarySHA256, ObservedAt string
	Family, ObserverPID                        int
	Exit                                       int
	ElapsedSeconds                             float64
	Lines                                      []string
	Receipts                                   []ownedReceipt
	Complete                                   bool
	Qualification                              bool
	Gaps                                       []string
}

func ownedDNS(marker string, family int) []byte {
	query := []byte{0x6a, 0x31, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range []string{marker, "egress", "test"} {
		query = append(query, byte(len(label)))
		query = append(query, []byte(label)...)
	}
	kind := byte(1)
	if family == 6 {
		kind = 28
	}
	return append(query, 0, 0, kind, 0, 1)
}

func ownedSink(t *testing.T, mode, marker string, family int) (int, <-chan ownedReceipt) {
	return ownedSinkDeadline(t, mode, marker, family, 5*time.Second)
}
func ownedSinkDeadline(t *testing.T, mode, marker string, family int, startupBudget time.Duration) (int, <-chan ownedReceipt) {
	t.Helper()
	protocol := mode
	if mode == "child" {
		protocol = "udp"
	}
	if mode == "delegate" {
		protocol = "dns"
	}
	ip, network := "127.0.0.1", "4"
	if family == 6 {
		ip, network = "::1", "6"
	}
	receipts := make(chan ownedReceipt, 4)
	if mode == "refused" {
		listener, err := net.Listen("tcp"+network, net.JoinHostPort(ip, "0"))
		if err != nil {
			t.Fatal("owned refused-port reservation")
		}
		port := listener.Addr().(*net.TCPAddr).Port
		listener.Close()
		return port, receipts
	}
	record := func(data []byte, source string, port int) bool {
		expected := []byte(marker)
		if protocol == "dns" {
			expected = ownedDNS(marker, family)
		}
		if !bytes.Equal(data, expected) {
			t.Error("independent sink received an unexpected synthetic request")
			return false
		}
		receipts <- ownedReceipt{family, protocol, marker, source, port, len(data), fmt.Sprintf("%x", sha256.Sum256(data))}
		return true
	}
	done := make(chan struct{})
	if protocol == "tcp" {
		listener, err := net.ListenTCP("tcp"+network, &net.TCPAddr{IP: net.ParseIP(ip)})
		if err != nil {
			t.Fatal("owned TCP sink")
		}
		go func() {
			defer close(done)
			connection, err := listener.AcceptTCP()
			if err != nil {
				return
			}
			defer connection.Close()
			connection.SetDeadline(time.Now().Add(5 * time.Second))
			data := make([]byte, 32)
			if _, err = io.ReadFull(connection, data); err != nil {
				t.Error("independent TCP request incomplete")
				return
			}
			source := connection.RemoteAddr().(*net.TCPAddr)
			if record(data, source.IP.String(), source.Port) {
				if _, err = connection.Write(data); err != nil {
					t.Error("independent TCP response failed")
				}
			}
		}()
		t.Cleanup(func() {
			listener.Close()
			select {
			case <-done:
			case <-time.After(6 * time.Second):
				t.Error("TCP sink did not retire")
			}
		})
		return listener.Addr().(*net.TCPAddr).Port, receipts
	}
	socket, err := net.ListenUDP("udp"+network, &net.UDPAddr{IP: net.ParseIP(ip)})
	if err != nil {
		t.Fatal("owned UDP/DNS sink")
	}
	go func() {
		defer close(done)
		data := make([]byte, 512)
		socket.SetReadDeadline(time.Now().Add(startupBudget))
		count, source, err := socket.ReadFromUDP(data)
		if err != nil {
			return
		}
		if !record(data[:count], source.IP.String(), source.Port) {
			return
		}
		if protocol == "dns" {
			data[2] = 0x81
			data[3] = 0x83
		}
		if _, err = socket.WriteToUDP(data[:count], source); err != nil {
			t.Error("independent UDP/DNS response failed")
		}
	}()
	t.Cleanup(func() {
		socket.Close()
		select {
		case <-done:
		case <-time.After(6 * time.Second):
			t.Error("UDP/DNS sink did not retire")
		}
	})
	return socket.LocalAddr().(*net.UDPAddr).Port, receipts
}

func ownedFields(line string) (string, map[string]string, error) {
	words := strings.Fields(line)
	if len(words) == 0 {
		return "", nil, fmt.Errorf("empty observation")
	}
	fields := map[string]string{}
	for _, word := range words[1:] {
		pair := strings.SplitN(word, "=", 2)
		if len(pair) != 2 || fields[pair[0]] != "" {
			return "", nil, fmt.Errorf("malformed observation")
		}
		fields[pair[0]] = pair[1]
	}
	return words[0], fields, nil
}
func ownedValidate(value ownedEvidence) error {
	if !value.Complete || value.Exit != 0 || value.ObserverPID <= 0 || value.ElapsedSeconds <= 0 || value.ElapsedSeconds >= 30 || value.Marker == "" || value.BinarySHA256 == "" || value.Qualification || len(value.Gaps) == 0 {
		return fmt.Errorf("incomplete run/qualification boundary")
	}
	created, exited := map[int]bool{}, map[int]bool{}
	sends, ipc, summary, refused := 0, 0, 0, 0
	var sendPID, sourcePort, size int
	expectedChildren := 1
	if value.Scenario == "child" || value.Scenario == "delegate" {
		expectedChildren = 2
	}
	protocol := value.Scenario
	if protocol == "child" {
		protocol = "udp"
	}
	if protocol == "delegate" {
		protocol = "dns"
	}
	for _, line := range value.Lines {
		kind, fields, err := ownedFields(line)
		if err != nil {
			return err
		}
		pid, _ := strconv.Atoi(fields["pid"])
		switch kind {
		case "CREATE":
			if len(fields) != 2 || fields["image"] != "owned" || pid <= 0 || pid == value.ObserverPID || created[pid] {
				return fmt.Errorf("create coverage")
			}
			created[pid] = true
		case "EXIT":
			if len(fields) != 3 || fields["code"] != "0" || fields["retired"] != "1" || !created[pid] || exited[pid] {
				return fmt.Errorf("exit coverage")
			}
			exited[pid] = true
		case "SEND":
			if len(fields) != 6 || !created[pid] || (exited[pid] && value.Scenario != "delegate") || fields["marker"] != value.Marker || fields["family"] != strconv.Itoa(value.Family) || fields["proto"] != protocol {
				return fmt.Errorf("send attribution")
			}
			sendPID = pid
			sourcePort, _ = strconv.Atoi(fields["localport"])
			size, _ = strconv.Atoi(fields["bytes"])
			sends++
		case "IPC", "CHILD":
			parent, _ := strconv.Atoi(fields["parent"])
			worker, _ := strconv.Atoi(fields["worker"])
			expected := "CHILD"
			if value.Scenario == "delegate" {
				expected = "IPC"
			}
			if len(fields) != 3 || kind != expected || !created[parent] || exited[parent] || !created[worker] || parent == worker || fields["marker"] != value.Marker {
				return fmt.Errorf("owned child/IPC attribution")
			}
			ipc++
		case "REFUSED":
			if len(fields) != 3 || value.Scenario != "refused" || !created[pid] || exited[pid] || fields["family"] != strconv.Itoa(value.Family) || fields["marker"] != value.Marker {
				return fmt.Errorf("refused boundary evidence")
			}
			refused++
		case "OBSERVED":
			if len(fields) != 3 || fields["created"] != strconv.Itoa(expectedChildren) || fields["exited"] != strconv.Itoa(expectedChildren) || fields["complete"] != "1" || len(exited) != expectedChildren {
				return fmt.Errorf("observer completion")
			}
			summary++
		default:
			return fmt.Errorf("unknown observation")
		}
	}
	if len(created) != expectedChildren || len(exited) != expectedChildren || summary != 1 || ipc != expectedChildren-1 {
		return fmt.Errorf("lifecycle loss or child mismatch")
	}
	if value.Scenario == "refused" {
		if refused != 1 || sends != 0 || len(value.Receipts) != 0 {
			return fmt.Errorf("refused result mismatch")
		}
		return nil
	}
	if sends != 1 || sendPID <= 0 || refused != 0 || sourcePort <= 0 || sourcePort > 65535 || len(value.Receipts) != 1 {
		return fmt.Errorf("missing exact independent receipt")
	}
	receipt := value.Receipts[0]
	expected := []byte(value.Marker)
	if protocol == "dns" {
		expected = ownedDNS(value.Marker, value.Family)
	}
	address := net.ParseIP(receipt.Source)
	if address == nil || !address.IsLoopback() || (address.To4() != nil) != (value.Family == 4) || receipt.Marker != value.Marker || receipt.Family != value.Family || receipt.Protocol != protocol || receipt.Port != sourcePort || receipt.Bytes != size || size != len(expected) || receipt.SHA256 != fmt.Sprintf("%x", sha256.Sum256(expected)) {
		return fmt.Errorf("receipt tuple/marker/hash mismatch")
	}
	return nil
}

func TestOwnedEgressControls(t *testing.T) {
	binary := os.Getenv("WGC_OWNED_EGRESS")
	directory := os.Getenv("WGC_OWNED_EGRESS_REPORTS")
	if !filepath.IsAbs(binary) || !filepath.IsAbs(directory) {
		t.Fatal("absolute owned fixture/report paths required")
	}
	image, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal("native owned fixture unavailable")
	}
	hash := fmt.Sprintf("%x", sha256.Sum256(image))
	t.Logf("RESULT owned-egress-binary sha256=%s", hash)
	if err = os.MkdirAll(directory, 0700); err != nil {
		t.Fatal("owned report directory")
	}
	for _, family := range []int{4, 6} {
		for _, mode := range []string{"tcp", "udp", "dns", "child", "delegate", "refused"} {
			t.Run(fmt.Sprintf("%s-v%d", mode, family), func(t *testing.T) {
				var nonce [16]byte
				if _, err := rand.Read(nonce[:]); err != nil {
					t.Fatal("synthetic marker generation")
				}
				marker := hex.EncodeToString(nonce[:])
				port, receipts := ownedSink(t, mode, marker, family)
				ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
				defer cancel()
				command := exec.CommandContext(ctx, binary, "observe", mode, strconv.Itoa(family), strconv.Itoa(port), marker)
				command.Stdin = strings.NewReader("")
				command.WaitDelay = 5 * time.Second
				began := time.Now()
				output, runErr := command.CombinedOutput()
				if runErr != nil || ctx.Err() != nil || command.ProcessState == nil {
					t.Logf("native control diagnostic: %s", strings.TrimSpace(string(output)))
					t.Fatal("native owned control failed/deadline")
				}
				value := ownedEvidence{Scenario: mode, Marker: marker, BinarySHA256: hash, ObservedAt: began.UTC().Format(time.RFC3339Nano), Family: family, ObserverPID: command.Process.Pid, Exit: command.ProcessState.ExitCode(), ElapsedSeconds: time.Since(began).Seconds(), Lines: strings.Split(strings.TrimSpace(strings.ReplaceAll(string(output), "\r\n", "\n")), "\n"), Complete: true, Qualification: false, Gaps: []string{"No independent OS network observer; send PID/source data is fixture boundary evidence corroborated by sink receipts.", "Owned synthetic resolver IPC is not Windows shared DNS service attribution; no host resolver request executed.", "No complete attempt/packet/loss coverage for the ordinary protected client; full qualification remains open."}}
				if mode != "refused" {
					select {
					case receipt := <-receipts:
						value.Receipts = append(value.Receipts, receipt)
					case <-time.After(time.Second):
						t.Fatal("independent sink receipt missing")
					}
				}
				if err := ownedValidate(value); err != nil {
					t.Logf("native control observations: %s", string(output))
					t.Fatal(err)
				}
				mutations := 0
				reject := func(candidate ownedEvidence) {
					t.Helper()
					mutations++
					if ownedValidate(candidate) == nil {
						t.Fatal("incomplete/altered actual evidence accepted")
					}
				}
				candidate := value
				candidate.Complete = false
				reject(candidate)
				candidate = value
				candidate.Qualification = true
				reject(candidate)
				candidate = value
				candidate.Lines = append([]string(nil), value.Lines...)
				candidate.Lines = candidate.Lines[1:]
				reject(candidate)
				candidate = value
				candidate.Lines = append([]string(nil), value.Lines[:len(value.Lines)-1]...)
				reject(candidate)
				candidate = value
				candidate.Lines = nil
				removedExit := false
				for _, line := range value.Lines {
					if !removedExit && strings.HasPrefix(line, "EXIT ") {
						removedExit = true
						continue
					}
					candidate.Lines = append(candidate.Lines, line)
				}
				if !removedExit {
					t.Fatal("actual exit evidence absent before mutation")
				}
				reject(candidate)
				candidate = value
				candidate.Lines = append(append([]string(nil), value.Lines...), "CREATE pid=2147483647 image=owned")
				reject(candidate)
				if mode != "refused" {
					candidate = value
					candidate.Receipts = nil
					reject(candidate)
					candidate = value
					candidate.Receipts = append([]ownedReceipt(nil), value.Receipts...)
					candidate.Receipts[0].Port++
					reject(candidate)
					candidate = value
					candidate.Receipts = append([]ownedReceipt(nil), value.Receipts...)
					candidate.Receipts[0].SHA256 = strings.Repeat("0", 64)
					reject(candidate)
				}
				path := filepath.Join(directory, fmt.Sprintf("%s-v%d.json", mode, family))
				data, _ := json.MarshalIndent(struct {
					Evidence          ownedEvidence
					RejectedMutations int
				}{value, mutations}, "", "  ")
				if err := os.WriteFile(path, append(data, '\n'), 0600); err != nil {
					t.Fatal("sanitized evidence write")
				}
				t.Logf("RESULT owned-control scenario=%s family=%d receipts=%d rejected-mutations=%d full-qualification=unavailable report=%s", mode, family, len(value.Receipts), mutations, path)
			})
		}
	}
}
