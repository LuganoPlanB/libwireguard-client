// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"
)

// Test-only trust material. Signers stay in memory; only public certificates
// enter the harness's protected, disposable directory.
func tlsFixtures(directory string) (tls.Certificate, tls.Certificate, error) {
	st, err := os.Lstat(directory)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return tls.Certificate{}, tls.Certificate{}, errors.New("protected TLS directory required")
	}
	now := time.Now()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, tls.Certificate{}, err
	}
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "local disposable application test CA"},
		NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey)
	if err != nil {
		return tls.Certificate{}, tls.Certificate{}, err
	}
	write := func(name string, der []byte) error {
		f, err := os.OpenFile(filepath.Join(directory, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		err = pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: der})
		closeErr := f.Close()
		if err != nil {
			return err
		}
		return closeErr
	}
	if err = write("root.pem", rootDER); err != nil {
		return tls.Certificate{}, tls.Certificate{}, err
	}
	leaf := func(serial int64, from, until time.Time, name string) (tls.Certificate, error) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return tls.Certificate{}, err
		}
		cert := &x509.Certificate{SerialNumber: big.NewInt(serial), DNSNames: []string{"lab.example", "*.good.dns.example.test"},
			NotBefore: from, NotAfter: until, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, cert, root, &key.PublicKey, rootKey)
		if err != nil {
			return tls.Certificate{}, err
		}
		if err = write(name, der); err != nil {
			return tls.Certificate{}, err
		}
		return tls.Certificate{Certificate: [][]byte{der, rootDER}, PrivateKey: key}, nil
	}
	valid, err := leaf(2, now.Add(-time.Hour), now.Add(time.Hour), "valid.pem")
	if err != nil {
		return tls.Certificate{}, tls.Certificate{}, err
	}
	expired, err := leaf(3, now.Add(-3*time.Hour), now.Add(-2*time.Hour), "expired.pem")
	return valid, expired, err
}

type tlsFragmentConn struct {
	net.Conn
	writes atomic.Uint64
}

func (c *tlsFragmentConn) Write(bytes []byte) (int, error) {
	total := 0
	for len(bytes) > 0 {
		limit := min(13, len(bytes))
		n, err := c.Conn.Write(bytes[:limit])
		c.writes.Add(1)
		total += n
		bytes = bytes[n:]
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrNoProgress
		}
	}
	return total, nil
}

type tlsFixtureServer struct {
	listeners   []net.Listener
	mu          sync.Mutex
	connections map[net.Conn]struct{}
	workers     sync.WaitGroup
	stopping    bool
}

func (s *tlsFixtureServer) Close() {
	s.mu.Lock()
	if s.stopping {
		s.mu.Unlock()
		return
	}
	s.stopping = true
	for _, listener := range s.listeners {
		listener.Close()
	}
	for connection := range s.connections {
		connection.Close()
	}
	s.mu.Unlock()
	s.workers.Wait()
}

func serveExampleTLS(n, n6 *netstack.Net, directory string) (*tlsFixtureServer, error) {
	valid, expired, err := tlsFixtures(directory)
	if err != nil {
		return nil, err
	}
	server := &tlsFixtureServer{connections: make(map[net.Conn]struct{})}
	for _, entry := range []struct {
		port    uint16
		cert    tls.Certificate
		net     *netstack.Net
		address string
	}{{7009, valid, n, routedIP}, {7012, expired, n, routedIP}, {7010, valid, n, routedIP},
		{7009, valid, n6, tunnelIP6}, {7012, expired, n6, tunnelIP6}, {7010, valid, n6, tunnelIP6}} {
		listener, err := entry.net.ListenTCPAddrPort(netip.AddrPortFrom(netip.MustParseAddr(entry.address), entry.port))
		if err != nil {
			server.Close()
			return nil, err
		}
		server.listeners = append(server.listeners, listener)
		authority := fmt.Sprintf("lab.example:%d", entry.port)
		config := &tls.Config{Certificates: []tls.Certificate{entry.cert}, MinVersion: tls.VersionTLS12,
			GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				fmt.Printf("TLS_SNI matched=%t\n", hello.ServerName == "lab.example" || (strings.HasPrefix(hello.ServerName, "egress-") && strings.HasSuffix(hello.ServerName, ".good.dns.example.test")))
				return nil, nil
			}}
		server.workers.Add(1)
		go func(l net.Listener, config *tls.Config) {
			defer server.workers.Done()
			for {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				server.mu.Lock()
				if server.stopping {
					server.mu.Unlock()
					conn.Close()
					return
				}
				server.connections[conn] = struct{}{}
				server.workers.Add(1)
				server.mu.Unlock()
				go func(raw net.Conn) {
					defer func() {
						raw.Close()
						server.mu.Lock()
						delete(server.connections, raw)
						server.mu.Unlock()
						server.workers.Done()
					}()
					raw.SetDeadline(time.Now().Add(10 * time.Second))
					fragment := &tlsFragmentConn{Conn: raw}
					secure := tls.Server(fragment, config)
					if secure.Handshake() != nil {
						fmt.Println("TLS_HANDSHAKE completed=0")
						return
					}
					fmt.Println("TLS_HANDSHAKE completed=1")
					reader := bufio.NewReader(io.LimitReader(secure, 4097))
					line, err := reader.ReadString('\n')
					if err != nil {
						return
					}
					parts := strings.Split(strings.TrimSpace(line), " ")
					if len(parts) != 3 || parts[0] != "GET" || parts[2] != "HTTP/1.1" {
						return
					}
					requestLine := line
					host, hostCount := "", 0
					for {
						line, err = reader.ReadString('\n')
						if err != nil {
							return
						}
						if line == "\r\n" {
							break
						}
						name, value, found := strings.Cut(strings.TrimSuffix(line, "\r\n"), ":")
						if found && strings.EqualFold(name, "Host") {
							host = strings.TrimSpace(value)
							hostCount++
						}
					}
					expectedAuthority := authority
					serverName := secure.ConnectionState().ServerName
					if strings.HasPrefix(serverName, "egress-") && strings.HasSuffix(serverName, ".good.dns.example.test") {
						expectedAuthority = fmt.Sprintf("%s:%d", serverName, entry.port)
					}
					if expectedAuthority != authority {
						fmt.Printf("EGRESS_TLS_HOST valid=%t name_sha256=%x\n", hostCount == 1 && host == expectedAuthority, sha256.Sum256([]byte(serverName)))
					} else {
						fmt.Printf("TLS_HOST valid=%t authority=%s\n", hostCount == 1 && host == expectedAuthority, expectedAuthority)
					}
					kind := parts[1]
					if strings.HasPrefix(kind, "/egress/") && len(strings.TrimPrefix(kind, "/egress/")) == 32 && hostCount == 1 && host == expectedAuthority {
						family := 4
						if entry.address == tunnelIP6 {
							family = 6
						}
						fmt.Printf("EGRESS_TLS family=%d name_sha256=%x request_sha256=%x\n", family, sha256.Sum256([]byte(serverName)), sha256.Sum256([]byte(requestLine)))
						kind = "/ok"
					}
					switch kind {
					case "/ok":
						fmt.Println("TLS_REQUEST kind=ok")
						io.WriteString(secure, "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nverified\n")
					case "/redirect":
						fmt.Println("TLS_REQUEST kind=redirect")
						io.WriteString(secure, "HTTP/1.1 302 Found\r\nLocation: https://203.0.113.8:7009/ok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
					case "/allowed":
						fmt.Println("TLS_REQUEST kind=allowed")
						io.WriteString(secure, "HTTP/1.1 302 Found\r\nLocation: https://lab.example:7010/ok\r\nContent-Length: 0\r\n\r\n")
					case "/wrong":
						fmt.Println("TLS_REQUEST kind=wrong")
						io.WriteString(secure, "HTTP/1.1 302 Found\r\nLocation: https://wrong.example:7010/ok\r\nContent-Length: 0\r\n\r\n")
					case "/dup-length":
						fmt.Println("TLS_REQUEST kind=dup-length")
						io.WriteString(secure, "HTTP/1.1 200 OK\r\nContent-Length: 9\r\ncOnTeNt-LeNgTh: 2\r\n\r\nverified\n")
					case "/same-length":
						fmt.Println("TLS_REQUEST kind=same-length")
						io.WriteString(secure, "HTTP/1.1 200 OK\r\nContent-Length: 9\r\ncontent-length: 9\r\n\r\nverified\n")
					case "/transfer":
						fmt.Println("TLS_REQUEST kind=transfer")
						io.WriteString(secure, "HTTP/1.1 200 OK\r\nContent-Length: 9\r\ntRaNsFeR-EnCoDiNg: chunked\r\n\r\nverified\n")
					case "/dup-location":
						fmt.Println("TLS_REQUEST kind=dup-location")
						io.WriteString(secure, "HTTP/1.1 302 Found\r\nLocation: https://lab.example:7010/ok\r\nlOcAtIoN: https://203.0.113.8:7009/ok\r\nContent-Length: 0\r\n\r\n")
					case "/lowercase":
						fmt.Println("TLS_REQUEST kind=lowercase")
						io.WriteString(secure, "HTTP/1.1 200 OK\r\ncontent-length: 9\r\nconnection: close\r\n\r\nverified\n")
					case "/loss":
						fmt.Println("TLS_REQUEST kind=loss")
						io.WriteString(secure, "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nver")
						fmt.Printf("TLS_FRAGMENT writes=%d\n", fragment.writes.Load())
						return // Deliberate abrupt close without close_notify.
					case "/stall":
						fmt.Println("TLS_REQUEST kind=stall")
						var one [1]byte
						secure.Read(one[:])
						return
					default:
						return
					}
					// Keep the raw stream alive while the client emits its fragmented
					// close_notify. Closing TCP first can reset its remaining alert
					// bytes, which a strict client correctly reports as an error.
					if secure.CloseWrite() != nil {
						return
					}
					var closing [1]byte
					secure.Read(closing[:]) // Existing read deadline also bounds cleanup.
					fmt.Printf("TLS_FRAGMENT writes=%d\n", fragment.writes.Load())
				}(conn)
			}
		}(listener, config)
	}
	return server, nil
}
