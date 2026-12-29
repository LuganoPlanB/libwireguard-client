// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"net"
	"net/netip"
	"sync"

	"golang.zx2c4.com/wireguard/tun/netstack"
)

// Test-only service for real peer receive-window pressure. It accepts TCP but
// never reads application bytes. No SDK internals, synthetic socket error or
// wireguard-go change creates the pressure. Close settles every accepted child.
type stallService struct {
	listener net.Listener
	stop     chan struct{}
	wg       sync.WaitGroup
}

func listenStall(n *netstack.Net, address string) (*stallService, error) {
	listener, err := n.ListenTCPAddrPort(netip.AddrPortFrom(netip.MustParseAddr(address), 7011))
	if err != nil {
		return nil, err
	}
	s := &stallService{listener: listener, stop: make(chan struct{})}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			s.wg.Add(1)
			go func(c net.Conn) {
				defer s.wg.Done()
				defer c.Close()
				fmt.Printf("STALL_ACCEPT service=%s\n", address)
				<-s.stop
			}(connection)
		}
	}()
	return s, nil
}

func (s *stallService) Close() error {
	s.listener.Close()
	close(s.stop)
	s.wg.Wait()
	return nil
}
