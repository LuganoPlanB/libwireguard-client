// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bufio"
	"encoding/binary"
	"os"
	"strings"
	"testing"
)

func TestPrivatePipeRejectsRegularFile(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "not-a-pipe")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if requirePipe(file) == nil {
		t.Fatal("regular credential input/output accepted as a private pipe")
	}
}

func TestPrivatePipeFraming(t *testing.T) {
	reader := bufio.NewReaderSize(strings.NewReader("{\"private_key\":\"one\",\"peer_public_key\":\"two\"}\nstop\n"), 4097)
	var c credentials
	if readPipeInput(reader, &c) != nil || c.Private != "one" || c.Peer != "two" {
		t.Fatal("private credential line not decoded")
	}
	if tail, _ := reader.ReadString('\n'); tail != "stop\n" {
		t.Fatal("credential decode consumed lifetime control")
	}
	for _, text := range []string{"{}", "{} {}\n", "{\"unknown\":1}\n", strings.Repeat(" ", 4096) + "{}\n"} {
		if readPipeInput(bufio.NewReaderSize(strings.NewReader(text), 4097), &c) == nil {
			t.Fatal("invalid private input accepted")
		}
	}
}

func TestRouterForwarding(t *testing.T) {
	packet := []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 6, 0, 0, 10, 77, 0, 2, 198, 18, 0, 9}
	if !forward(packet) || packet[8] != 63 {
		t.Fatal("router must decrement TTL")
	}
	var sum uint32
	for i := 0; i < len(packet); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(packet[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	if sum != 0xffff {
		t.Fatal("forwarded IPv4 checksum invalid")
	}
	packet[8] = 1
	if forward(packet) {
		t.Fatal("expired TTL forwarded")
	}
	if forward(packet[:19]) {
		t.Fatal("short header forwarded")
	}
	packet[0] = 0x4f
	packet[8] = 64
	if forward(packet) {
		t.Fatal("truncated IP options forwarded")
	}
}

func TestEndpointPermissions(t *testing.T) {
	cases := []struct {
		endpoint, permission string
		valid                bool
	}{
		{"127.0.0.1:51820", "", true},
		{"[::1]:51820", "", true},
		{"203.0.113.17:51820", "", false},
		{"203.0.113.17:51820", "203.0.113.17:51820", true},
		{"203.0.113.17:51820", "203.0.113.18:51820", false},
		{"203.0.113.17:51820", "203.0.113.17:51821", false},
		{"127.0.0.1:51820", "127.0.0.1:51821", false},
		{"[2001:db8::17]:51820", "[2001:db8::17]:51820", true},
		{"example.invalid:51820", "example.invalid:51820", false},
		{"0.0.0.0:51820", "0.0.0.0:51820", false},
		{"224.0.0.1:51820", "224.0.0.1:51820", false},
		{"[fe80::1%eth0]:51820", "[fe80::1%eth0]:51820", false},
		{"[::ffff:127.0.0.1]:51820", "", false},
	}
	for _, c := range cases {
		_, err := probeEndpoint(c.endpoint, c.permission)
		if (err == nil) != c.valid {
			t.Fatalf("endpoint permission validation failed for %q", c.endpoint)
		}
	}
}

func TestServerPort(t *testing.T) {
	cases := []struct {
		advertise string
		listen    uint
		want      uint16
		valid     bool
	}{
		{"", 0, 0, true},
		{"", 51820, 51820, true},
		{"203.0.113.17:51820", 0, 51820, true},
		{"203.0.113.17:51820", 51820, 51820, true},
		{"203.0.113.17:51820", 51821, 0, false},
		{"", 65536, 0, false},
		{"203.0.113.17:0", 0, 0, false},
	}
	for _, c := range cases {
		port, err := serverPort(c.advertise, c.listen)
		if (err == nil) != c.valid || (err == nil && port != c.want) {
			t.Fatalf("server port validation failed for %q", c.advertise)
		}
	}
}
