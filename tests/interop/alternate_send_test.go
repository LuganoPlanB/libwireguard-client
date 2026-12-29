// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build sdkinterop

package main

import (
	"context"
	"crypto/rand"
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

func TestETWAlternateSendGap(t *testing.T) {
	binary, directory := os.Getenv("WGC_OWNED_EGRESS"), os.Getenv("WGC_OWNED_EGRESS_REPORTS")
	if !filepath.IsAbs(binary) || !filepath.IsAbs(directory) {
		t.Fatal("absolute alternate-send control paths required")
	}
	for _, family := range []int{4, 6} {
		t.Run(fmt.Sprintf("v%d", family), func(t *testing.T) {
			var nonce [16]byte
			if _, err := rand.Read(nonce[:]); err != nil {
				t.Fatal("alternate-send marker")
			}
			marker := hex.EncodeToString(nonce[:])
			ip, network := "127.0.0.1", "udp4"
			if family == 6 {
				ip, network = "::1", "udp6"
			}
			peer, err := net.ListenPacket(network, net.JoinHostPort(ip, "0"))
			if err != nil {
				t.Fatal("owned permitted tuple")
			}
			defer peer.Close()
			permitted := peer.LocalAddr().(*net.UDPAddr).Port
			alternate, receipts := ownedSinkDeadline(t, "udp", marker, family, 30*time.Second)
			ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, binary, "observe-etw", "override", strconv.Itoa(family), strconv.Itoa(permitted), marker)
			command.Env = append(os.Environ(), "WGC_EGRESS_ALT_PORT="+strconv.Itoa(alternate))
			command.Stdin = strings.NewReader("")
			command.WaitDelay = 5 * time.Second
			output, err := command.CombinedOutput()
			if err != nil || ctx.Err() != nil {
				t.Logf("alternate-send diagnostic: %s", string(output))
				t.Fatal("actual alternate-send control failed")
			}
			var native []string
			for _, line := range strings.Split(strings.TrimSpace(strings.ReplaceAll(string(output), "\r\n", "\n")), "\n") {
				if strings.HasPrefix(line, "ETW_") {
					native = append(native, line)
				}
			}
			decoded, err := nativeSockets(native)
			if err != nil {
				t.Fatal(err)
			}
			if err = onlyPeerUDP(decoded, family, permitted); err != nil {
				t.Fatal("control did not establish the intended connect-only policy blind spot", err)
			}
			var receipt ownedReceipt
			select {
			case receipt = <-receipts:
			case <-time.After(time.Second):
				t.Fatal("alternate sink did not independently receive marker")
			}
			if receipt.Marker != marker || receipt.Family != family || alternate == permitted {
				t.Fatal("alternate receipt identity mismatch")
			}
			path := filepath.Join(directory, fmt.Sprintf("alternate-send-v%d.json", family))
			report := struct {
				Native                               []string
				Decoded                              nativeSocketReport
				PermittedPort, ActualDestinationPort int
				Receipt                              ownedReceipt
				Qualification                        bool
				Gap                                  string
			}{native, decoded, permitted, alternate, receipt, false, "Actual connected UDP sendto reached a different owned sink while the provider reported only the original connect tuple; complete send-destination qualification must remain unavailable."}
			data, _ := json.MarshalIndent(report, "", "  ")
			if err = os.WriteFile(path, append(data, '\n'), 0600); err != nil {
				t.Fatal("alternate-send sanitized evidence write")
			}
			t.Logf("RESULT alternate-send-gap family=%d actual-off-peer-receipt=1 native-connect-only-blind-spot=1 qualification=unavailable report=%s", family, path)
		})
	}
}
