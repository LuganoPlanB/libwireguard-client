// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

var rebinding atomic.Uint32

func answer4(owner dnsmessage.Name, ip [4]byte) dnsmessage.Resource {
	return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: owner, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: ip}}
}
func answer6(owner dnsmessage.Name, ip [16]byte) dnsmessage.Resource {
	return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: owner, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AAAAResource{AAAA: ip}}
}

// Test-only controlled responses. Unique run labels precede the case label;
// diagnostics retain only the case, never the queried name or payload.
func resolverFixture(q dnsmessage.Message, alternative bool) ([]byte, string, bool) {
	question := q.Questions[0]
	parts := strings.Split(question.Name.String(), ".")
	if len(parts) != 6 || parts[2] != "dns" || parts[3] != "example" || parts[4] != "test" {
		return nil, "", false
	}
	kind := parts[1]
	r := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true}, Questions: q.Questions}
	a := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: [4]byte{198, 18, 0, 9}}}
	if question.Type == dnsmessage.TypeAAAA {
		a.Header.Type = dnsmessage.TypeAAAA
		a.Body = &dnsmessage.AAAAResource{AAAA: [16]byte{0xfd, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}}
	}
	r.Answers = []dnsmessage.Resource{a}
	switch kind {
	case "good", "sender":
	case "mixed":
		r.Answers = []dnsmessage.Resource{answer4(question.Name, [4]byte{203, 0, 113, 8}),
			answer4(question.Name, [4]byte{198, 18, 0, 9}), answer6(question.Name, [16]byte{0xfd, 0x88, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}),
			answer6(question.Name, [16]byte{0xfd, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})}
	case "denied":
		if question.Type == dnsmessage.TypeAAAA {
			r.Answers = []dnsmessage.Resource{answer6(question.Name, [16]byte{0xfd, 0x88, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})}
		} else {
			r.Answers = []dnsmessage.Resource{answer4(question.Name, [4]byte{203, 0, 113, 8})}
		}
	case "two":
		if question.Type == dnsmessage.TypeAAAA {
			r.Answers = []dnsmessage.Resource{a, answer6(question.Name, [16]byte{0xfd, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3})}
		} else {
			r.Answers = []dnsmessage.Resource{a, answer4(question.Name, [4]byte{10, 77, 0, 1})}
		}
	case "retry", "retrytimeout":
		r.Answers = []dnsmessage.Resource{answer4(question.Name, [4]byte{10, 77, 0, 4})}
		if kind == "retrytimeout" {
			time.Sleep(200 * time.Millisecond)
			fmt.Println("DNS_DELAY milliseconds=200")
			r.Answers = append(r.Answers, answer4(question.Name, [4]byte{10, 77, 0, 5}))
		}
		r.Answers = append(r.Answers, a)
	case "rebind":
		if rebinding.Add(1) > 1 {
			r.Answers = []dnsmessage.Resource{answer4(question.Name, [4]byte{203, 0, 113, 8})}
		}
	case "changed":
		if alternative {
			r.Answers = []dnsmessage.Resource{answer4(question.Name, [4]byte{10, 77, 0, 1})}
		}
	case "timeout":
		return nil, kind, true
	case "nx":
		r.RCode, r.Answers = dnsmessage.RCodeNameError, nil
	case "tc":
		r.Truncated = true
	case "id":
		r.ID++
	case "question":
		r.Questions = append([]dnsmessage.Question(nil), q.Questions...)
		r.Questions[0].Name, _ = dnsmessage.NewName("other.example.")
	case "cycle", "alias":
		alias, _ := dnsmessage.NewName("target.dns.example.test.")
		r.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET}, Body: &dnsmessage.CNAMEResource{CNAME: alias}}}
		if kind == "cycle" {
			r.Answers = append(r.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: alias, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET}, Body: &dnsmessage.CNAMEResource{CNAME: question.Name}})
		} else {
			a.Header.Name = alias
			r.Answers = append(r.Answers, a)
		}
	case "short":
		return []byte{0}, kind, true
	default:
		r.RCode, r.Answers = dnsmessage.RCodeNameError, nil
	}
	wire, err := r.Pack()
	if err != nil {
		return nil, kind, true
	}
	return wire, kind, true
}

func serveAlternativeDNS(n *netstack.Net) (net.PacketConn, error) {
	c, err := n.ListenUDPAddrPort(netip.MustParseAddrPort(tunnelIP + ":55"))
	if err != nil {
		return nil, err
	}
	go func() {
		b := make([]byte, 512)
		for {
			size, src, err := c.ReadFrom(b)
			if err != nil {
				return
			}
			fmt.Println("DNS_ALT_PACKET received=1")
			var q dnsmessage.Message
			if q.Unpack(b[:size]) != nil || len(q.Questions) != 1 {
				continue
			}
			wire, kind, handled := resolverFixture(q, true)
			if !handled {
				continue
			}
			fmt.Printf("DNS_ALT_RECEIPT kind=%s\n", kind)
			if len(wire) != 0 {
				c.WriteTo(wire, src)
			}
		}
	}()
	return c, nil
}
