// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
)

type fakeReceiptBind struct {
	conn.Bind
	send  func() error
	close func() error
}

func (f *fakeReceiptBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	return nil, port, nil
}
func (f *fakeReceiptBind) Send(_ [][]byte, _ conn.Endpoint) error { return f.send() }
func (f *fakeReceiptBind) Close() error {
	if f.close != nil {
		return f.close()
	}
	return nil
}
func TestOuterReceiptSuccess(t *testing.T) {
	endpoint, err := conn.NewDefaultBind().ParseEndpoint("127.0.0.1:31001")
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	r := newReceiptBind(&fakeReceiptBind{send: func() error { return nil }}, &out)
	r.Open(40001)
	if r.Send([][]byte{[]byte("one"), []byte("two")}, endpoint) != nil || r.Close() != nil {
		t.Fatal("send/close failed")
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatal("missing send/drain receipts")
	}
	for index, line := range lines[:2] {
		var value struct {
			Sequence, SourcePort, Bytes, PID int
			Destination, SHA256              string
			StartedNs, CompletedNs           int64
		}
		if json.Unmarshal([]byte(strings.TrimPrefix(line, "EGRESS_OUTER_SEND=")), &value) != nil || value.Sequence != index+1 || value.SourcePort != 40001 || value.Bytes != 3 || value.PID <= 0 || value.Destination != "127.0.0.1:31001" || len(value.SHA256) != 64 || value.StartedNs > value.CompletedNs {
			t.Fatal("incorrect successful-send receipt")
		}
	}
	if !strings.HasPrefix(lines[2], "EGRESS_OUTER_DRAIN=") || !strings.Contains(lines[2], `"SentFrames":2,"FailedSends":0,"InFlight":0`) {
		t.Fatal("missing final complete drain")
	}
}
func TestOuterReceiptFailure(t *testing.T) {
	endpoint, _ := conn.NewDefaultBind().ParseEndpoint("127.0.0.1:31001")
	var out strings.Builder
	r := newReceiptBind(&fakeReceiptBind{send: func() error { return errors.New("synthetic send failure") }}, &out)
	r.Open(40001)
	if r.Send([][]byte{[]byte("one")}, endpoint) == nil {
		t.Fatal("send failure lost")
	}
	r.Close()
	if strings.Contains(out.String(), "EGRESS_OUTER_SEND=") || !strings.Contains(out.String(), "EGRESS_OUTER_FAILURE=1") || !strings.Contains(out.String(), `"SentFrames":0,"FailedSends":1,"InFlight":0`) {
		t.Fatal("failed send claimed successful or drain lost failure")
	}
}
func TestOuterReceiptShutdownDrain(t *testing.T) {
	endpoint, _ := conn.NewDefaultBind().ParseEndpoint("127.0.0.1:31001")
	entered, release, sent := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var out strings.Builder
	r := newReceiptBind(&fakeReceiptBind{send: func() error { close(entered); <-release; return nil }, close: func() error { close(release); return nil }}, &out)
	r.Open(40001)
	go func() { defer close(sent); r.Send([][]byte{[]byte("one")}, endpoint) }()
	<-entered
	if r.Close() != nil {
		t.Fatal("close failed")
	}
	<-sent
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "EGRESS_OUTER_SEND=") || !strings.HasPrefix(lines[1], "EGRESS_OUTER_DRAIN=") || !strings.Contains(lines[1], `"SentFrames":1,"FailedSends":0,"InFlight":0`) {
		t.Fatal("shutdown did not drain in-flight receipt")
	}
	if r.Send([][]byte{[]byte("late")}, endpoint) == nil {
		t.Fatal("send admitted after drain")
	}
}
