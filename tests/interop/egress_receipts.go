// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
)

// Test-only adapter: the standard bind performs every real UDP send unchanged.
// Receipts contain hashes/tuples, never packet bytes or provisioning material.
type receiptBind struct {
	conn.Bind
	output             io.Writer
	mu                 sync.Mutex
	idle               *sync.Cond
	closing, active    bool
	inflight, failures int
	port               uint16
	sent               int
}

func newReceiptBind(bind conn.Bind, output io.Writer) *receiptBind {
	r := &receiptBind{Bind: bind, output: output}
	r.idle = sync.NewCond(&r.mu)
	return r
}
func (r *receiptBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	functions, actual, err := r.Bind.Open(port)
	if err == nil {
		r.mu.Lock()
		r.port, r.closing, r.active = actual, false, true
		r.mu.Unlock()
	}
	return functions, actual, err
}
func (r *receiptBind) Send(buffers [][]byte, endpoint conn.Endpoint) error {
	r.mu.Lock()
	if r.closing {
		r.mu.Unlock()
		return net.ErrClosed
	}
	r.inflight++
	port := r.port
	r.mu.Unlock()
	started := time.Now().UnixNano()
	err := r.Bind.Send(buffers, endpoint)
	completed := time.Now().UnixNano()
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		r.failures++
		fmt.Fprintln(r.output, "EGRESS_OUTER_FAILURE=1")
	} else {
		for _, buffer := range buffers {
			r.sent++
			value, _ := json.Marshal(struct {
				Sequence, PID          int
				SourcePort             uint16
				Destination            string
				Bytes                  int
				SHA256                 string
				StartedNs, CompletedNs int64
			}{r.sent, os.Getpid(), port, endpoint.DstToString(), len(buffer), fmt.Sprintf("%x", sha256.Sum256(buffer)), started, completed})
			fmt.Fprintln(r.output, "EGRESS_OUTER_SEND="+string(value))
		}
	}
	r.inflight--
	r.idle.Broadcast()
	return err
}
func (r *receiptBind) Close() error {
	r.mu.Lock()
	r.closing = true
	r.mu.Unlock()
	err := r.Bind.Close() // Also releases any send blocked on a socket.
	r.mu.Lock()
	defer r.mu.Unlock()
	for r.inflight != 0 {
		r.idle.Wait()
	}
	if r.active {
		value, _ := json.Marshal(struct {
			PID                               int
			SourcePort                        uint16
			SentFrames, FailedSends, InFlight int
		}{os.Getpid(), r.port, r.sent, r.failures, r.inflight})
		fmt.Fprintln(r.output, "EGRESS_OUTER_DRAIN="+string(value))
		r.active = false
	}
	return err
}

// Observe the standard peer's completed handshake status without exporting UAPI.
func observeHandshakes(d *device.Device, output io.Writer) func() {
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		previous := ""
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				text, err := d.IpcGet()
				if err != nil {
					fmt.Fprintln(output, "EGRESS_HANDSHAKE_FAILURE=1")
					continue
				}
				fields := map[string]uint64{}
				for _, line := range strings.Split(text, "\n") {
					key, value, found := strings.Cut(line, "=")
					if found && (key == "last_handshake_time_sec" || key == "last_handshake_time_nsec" || key == "tx_bytes" || key == "rx_bytes") {
						number, parse := strconv.ParseUint(value, 10, 64)
						if parse == nil {
							fields[key] = number
						}
					}
				}
				token := fmt.Sprintf("%d:%d", fields["last_handshake_time_sec"], fields["last_handshake_time_nsec"])
				if fields["last_handshake_time_sec"] != 0 && token != previous {
					previous = token
					value, _ := json.Marshal(struct {
						PID                                         int
						Seconds, Nanoseconds, Transmitted, Received uint64
					}{os.Getpid(), fields["last_handshake_time_sec"], fields["last_handshake_time_nsec"], fields["tx_bytes"], fields["rx_bytes"]})
					fmt.Fprintln(output, "EGRESS_HANDSHAKE="+string(value))
				}
			}
		}
	}()
	return func() { close(stop); <-done }
}
