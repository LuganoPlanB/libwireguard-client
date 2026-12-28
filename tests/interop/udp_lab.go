// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"

	"golang.zx2c4.com/wireguard/tun/netstack"
)

// Test-only connected UDP contract service, separate from DNS. Inject a wrong
// source port before every real reply; a listener-style client would see it.
func serveUDP(n *netstack.Net, address string) ([]net.PacketConn, error) {
	c, err := n.ListenUDPAddrPort(netip.AddrPortFrom(netip.MustParseAddr(address), 7007))
	if err != nil {
		return nil, err
	}
	wrong, err := n.ListenUDPAddrPort(netip.AddrPortFrom(netip.MustParseAddr(address), 7008))
	if err != nil {
		c.Close()
		return nil, err
	}
	control, err := serveUDPControls(n, address)
	if err != nil {
		c.Close()
		wrong.Close()
		return nil, err
	}
	go func() {
		buffer := make([]byte, 65535)
		for {
			size, source, err := c.ReadFrom(buffer)
			if err != nil {
				return
			}
			fmt.Printf("UDP_RECEIPT service=%s bytes=%d sha256=%x\n", address, size, sha256.Sum256(buffer[:size]))
			if count, err := wrong.WriteTo([]byte("wrong-source"), source); err == nil && count == 12 {
				fmt.Printf("UDP_WRONG_SOURCE service=%s bytes=%d\n", address, count)
			}
			if _, err := c.WriteTo(buffer[:size], source); err != nil {
				return
			}
		}
	}()
	return []net.PacketConn{c, wrong, control}, nil
}

func serveUDPControls(n *netstack.Net, address string) (net.PacketConn, error) {
	c, err := n.ListenUDPAddrPort(netip.AddrPortFrom(netip.MustParseAddr(address), 7010))
	if err != nil {
		return nil, err
	}
	go func() {
		buffer := make([]byte, 1420)
		var held net.Addr
		for {
			size, source, err := c.ReadFrom(buffer)
			if err != nil {
				return
			}
			if size != 5 {
				continue
			}
			sent := 0
			write := func(payload []byte, target net.Addr) {
				if count, err := c.WriteTo(payload, target); err == nil && count == len(payload) {
					sent++
				}
			}
			switch buffer[0] {
			case 1:
				// Sequence4 is deliberately lost,1 duplicated,3 precedes2.
				for _, value := range []byte{0, 1, 1, 3, 2, 255} {
					write([]byte{value}, source)
				}
				fmt.Printf("UDP_CONTROL operation=loss sent=%d dropped=1 duplicated=1 reordered=1\n", sent)
			case 2:
				count, length := int(binary.BigEndian.Uint16(buffer[1:3])), int(binary.BigEndian.Uint16(buffer[3:5]))
				if count > 64 || length > 1392 {
					continue
				}
				payload := make([]byte, length)
				for i := 0; i < count; i++ {
					for j := range payload {
						payload[j] = byte(i)
					}
					write(payload, source)
				}
				fmt.Printf("UDP_CONTROL operation=burst sent=%d size=%d\n", sent, length)
			case 3:
				held = source
				write([]byte{0x30}, source)
				write([]byte{0x32}, source)
				fmt.Printf("UDP_CONTROL operation=hold sent=%d\n", sent)
			case 4:
				if held != nil {
					write([]byte{0x31}, held)
					held = nil
				}
				write([]byte{0x40}, source)
				fmt.Printf("UDP_CONTROL operation=late sent=%d\n", sent)
			}
		}
	}()
	return c, nil
}
