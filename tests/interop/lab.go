// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

// Standalone, test-only independent peer. No noisetun or client library linkage.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const identity = "wireguard-go f333402bd9cbe0f3eeb02507bd14e23d7d639280"
const tunnelIP = "10.77.0.1"
const clientIP = "10.77.0.2"
const tunnelIP6 = "fd77::1"
const clientIP6 = "fd77::2"
const routedIP = "198.18.0.9"
const refusedIP = "10.77.0.4" // Assigned test address with no TCP echo listener.
const echoPort = 7007

type credentials struct {
	Private string `json:"private_key"`
	Peer    string `json:"peer_public_key"`
	PSK     string `json:"preshared_key,omitempty"`
}
type readiness struct {
	Implementation string `json:"implementation"`
	Endpoint       string `json:"endpoint"`
	Echo           string `json:"echo"`
	RoutedEcho     string `json:"routed_echo"`
	DNS            string `json:"dns"`
}

func decodeInput(reader io.Reader, value any) error {
	dec := json.NewDecoder(io.LimitReader(reader, 4097))
	dec.DisallowUnknownFields()
	if err := dec.Decode(value); err != nil {
		return errors.New("invalid protected input")
	}
	if dec.Decode(new(any)) != io.EOF {
		return errors.New("trailing protected input")
	}
	return nil
}

// One bounded credential line precedes the lifetime control bytes on the same
// anonymous pipe. The retained reader prevents JSON read-ahead losing stop/EOF.
var privateInput = bufio.NewReaderSize(os.Stdin, 4097)

func requirePipe(file *os.File) error {
	st, err := file.Stat()
	if err != nil || st.Mode()&os.ModeNamedPipe == 0 {
		return errors.New("private anonymous pipe required")
	}
	return nil
}

func readPipeInput(reader *bufio.Reader, value any) error {
	line, err := reader.ReadSlice('\n')
	if err != nil || len(line) > 4096 {
		return errors.New("invalid private pipe input")
	}
	return decodeInput(bytes.NewReader(line), value)
}

func generatePipe() error {
	if err := requirePipe(os.Stdout); err != nil {
		return err
	}
	a, ap, err := keypair()
	if err != nil {
		return errors.New("credential generation failed")
	}
	b, bp, err := keypair()
	if err != nil {
		return errors.New("credential generation failed")
	}
	return json.NewEncoder(os.Stdout).Encode(struct {
		Server credentials `json:"server"`
		Client credentials `json:"client"`
	}{credentials{Private: a, Peer: bp}, credentials{Private: b, Peer: ap}})
}
func writeExclusive(path string, value any) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	err = json.NewEncoder(f).Encode(value)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}
func keypair() (string, string, error) {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return "", "", err
	}
	public, err := curve25519.X25519(key[:], curve25519.Basepoint)
	return hex.EncodeToString(key[:]), hex.EncodeToString(public), err
}
func generate(dir string) error {
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return errors.New("input directory must already exist with mode 0700")
	}
	a, ap, err := keypair()
	if err != nil {
		return err
	}
	b, bp, err := keypair()
	if err != nil {
		return err
	}
	if err = writeExclusive(dir+"/server.json", credentials{Private: a, Peer: bp}); err != nil {
		return err
	}
	return writeExclusive(dir+"/client.json", credentials{Private: b, Peer: ap})
}
func load(path string) (credentials, error) {
	var c credentials
	var err error
	if path == "-" {
		if err = requirePipe(os.Stdin); err == nil {
			err = readPipeInput(privateInput, &c)
		}
	} else {
		err = protectedRead(path, &c)
	}
	if err != nil {
		return c, err
	}
	if c.PSK != "" {
		b, err := hex.DecodeString(c.PSK)
		if err != nil || len(b) != 32 {
			return credentials{}, errors.New("invalid key encoding")
		}
	}
	for _, key := range []string{c.Private, c.Peer} {
		b, err := hex.DecodeString(key)
		if err != nil || len(b) != 32 {
			return credentials{}, errors.New("invalid key encoding")
		}
	}
	return c, nil
}

// Test-only IPv4 router: two distinct gVisor stacks represent the directly
// attached peer service and a routed service network. Forwarded packets have
// their TTL decremented and IPv4 checksum updated, in both directions. No host
// interface, socket or route is involved on either inner network.
type router struct {
	tun.Device
	routed    tun.Device
	packets   chan []byte
	done      chan struct{}
	wg        sync.WaitGroup
	once      sync.Once
	forwarded atomic.Uint64
}

func newRouter(direct, routed tun.Device) *router {
	r := &router{Device: direct, routed: routed, packets: make(chan []byte, 64), done: make(chan struct{})}
	for _, source := range []tun.Device{direct, routed} {
		r.wg.Add(1)
		go func(d tun.Device) {
			defer r.wg.Done()
			buf := make([]byte, 2048)
			for {
				sizes := []int{0}
				_, err := d.Read([][]byte{buf}, sizes, 0)
				if err != nil {
					return
				}
				packet := append([]byte(nil), buf[:sizes[0]]...)
				if d == routed && !forward(packet) {
					continue
				}
				select {
				case r.packets <- packet:
				case <-r.done:
					return
				}
			}
		}(source)
	}
	return r
}
func forward(p []byte) bool {
	if len(p) < 20 || p[0]>>4 != 4 || p[8] <= 1 {
		return false
	}
	n := int(p[0]&15) * 4
	if n < 20 || n > len(p) {
		return false
	}
	p[8]--
	p[10] = 0
	p[11] = 0
	var sum uint32
	for i := 0; i < n; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(p[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(p[10:12], ^uint16(sum))
	return true
}
func (r *router) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case p := <-r.packets:
		if len(p) > len(bufs[0])-offset {
			return 0, io.ErrShortBuffer
		}
		sizes[0] = copy(bufs[0][offset:], p)
		return 1, nil
	case <-r.done:
		return 0, os.ErrClosed
	}
}
func (r *router) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		p := append([]byte(nil), b[offset:]...)
		if len(p) >= 40 && p[0]>>4 == 6 {
			if netip.AddrFrom16([16]byte(p[24:40])).String() == tunnelIP6 {
				if _, err := r.Device.Write([][]byte{p}, 0); err != nil {
					return 0, err
				}
			}
			continue
		}
		if len(p) < 20 || p[0]>>4 != 4 {
			continue
		}
		switch netip.AddrFrom4([4]byte(p[16:20])).String() {
		case tunnelIP, refusedIP:
			if netip.AddrFrom4([4]byte(p[16:20])).String() == refusedIP && len(p) >= 40 && p[9] == 6 && p[33]&2 != 0 {
				fmt.Println("DNS_REFUSED_SYN received=1")
			}
			if _, err := r.Device.Write([][]byte{p}, 0); err != nil {
				return 0, err
			}
		case routedIP:
			if !forward(p) {
				continue
			}
			r.forwarded.Add(1)
			if _, err := r.routed.Write([][]byte{p}, 0); err != nil {
				return 0, err
			}
		}
	}
	return len(bufs), nil
}
func (r *router) Close() error {
	r.once.Do(func() { close(r.done); r.Device.Close(); r.routed.Close(); r.wg.Wait() })
	return nil
}

func setup(t tun.Device, c credentials, deviceOptions, peerOptions string) (*device.Device, error) {
	return setupBind(t, c, deviceOptions, peerOptions, conn.NewDefaultBind())
}
func setupBind(t tun.Device, c credentials, deviceOptions, peerOptions string, bind conn.Bind) (*device.Device, error) {
	d := device.NewDevice(t, bind, device.NewLogger(device.LogLevelSilent, ""))
	if c.PSK != "" {
		peerOptions += "preshared_key=" + c.PSK + "\n"
	}
	// Errors are deliberately sanitized: upstream diagnostics may include UAPI text.
	if err := d.IpcSet("private_key=" + c.Private + "\n" + deviceOptions + "public_key=" + c.Peer + "\n" + peerOptions); err != nil {
		d.Close()
		return nil, errors.New("WireGuard peer configuration failed")
	}
	if err := d.Up(); err != nil {
		d.Close()
		return nil, errors.New("WireGuard UDP bind failed")
	}
	return d, nil
}
func listenEcho(n *netstack.Net, addr string) (net.Listener, error) {
	l, err := n.ListenTCPAddrPort(netip.AddrPortFrom(netip.MustParseAddr(addr), echoPort))
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(10 * time.Second))
				digest := sha256.New()
				var received int64
				buffer := make([]byte, 4096)
				for {
					count, readErr := c.Read(buffer)
					if count > 0 {
						digest.Write(buffer[:count])
						received += int64(count)
						// Record actual test-byte receipt independently of FIN/RST
						// delivery and subsequent peer-process shutdown.
						if received == 4096 {
							fmt.Printf("RECEIPT service=%s bytes=%d sha256=%x\n", addr, received, digest.Sum(nil))
						}
						if _, err := io.Copy(c, bytes.NewReader(buffer[:count])); err != nil {
							return
						}
					}
					if readErr != nil {
						fmt.Printf("TCP_FINAL service=%s bytes=%d sha256=%x\n", addr, received, digest.Sum(nil))
						return
					}
				}
			}()
		}
	}()
	return l, nil
}
func serveDNS(n *netstack.Net, address string) (net.PacketConn, error) {
	c, err := n.ListenUDPAddrPort(netip.AddrPortFrom(netip.MustParseAddr(address), 53))
	if err != nil {
		return nil, err
	}
	wrong, err := n.ListenUDPAddrPort(netip.AddrPortFrom(netip.MustParseAddr(address), 54))
	if err != nil {
		c.Close()
		return nil, err
	}
	go func() {
		defer wrong.Close()
		b := make([]byte, 512)
		for {
			size, src, err := c.ReadFrom(b)
			if err != nil {
				return
			}
			// Count every packet before parsing/classification without logging it.
			fmt.Println("DNS_PACKET received=1")
			var q dnsmessage.Message
			if q.Unpack(b[:size]) != nil || len(q.Questions) != 1 {
				continue
			}
			if strings.HasPrefix(q.Questions[0].Name.String(), "egress-") {
				fmt.Printf("EGRESS_DNS name_sha256=%x type=%d service=%s\n", sha256.Sum256([]byte(strings.TrimSuffix(q.Questions[0].Name.String(), "."))), q.Questions[0].Type, address)
			}
			if wire, kind, handled := resolverFixture(q, false); handled {
				fmt.Printf("DNS_RECEIPT kind=%s\n", kind)
				if kind == "sender" {
					bad := append([]byte(nil), wire...)
					bad[len(bad)-1] = 99
					if _, err := wrong.WriteTo(bad, src); err == nil {
						fmt.Println("DNS_WRONG_SOURCE sent=1")
					}
				}
				if len(wire) != 0 {
					c.WriteTo(wire, src)
				}
				continue
			}
			response := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, Authoritative: true}, Questions: q.Questions}
			if (q.Questions[0].Name.String() == "lab.example." || q.Questions[0].Name.String() == "wrong.example.") && q.Questions[0].Class == dnsmessage.ClassINET {
				if q.Questions[0].Type == dnsmessage.TypeA {
					response.Answers = []dnsmessage.Resource{answer4(q.Questions[0].Name, [4]byte{198, 18, 0, 9})}
				} else if q.Questions[0].Type == dnsmessage.TypeAAAA {
					response.Answers = []dnsmessage.Resource{answer6(q.Questions[0].Name, netip.MustParseAddr(tunnelIP6).As16())}
				} else {
					response.RCode = dnsmessage.RCodeNameError
				}
			} else {
				response.RCode = dnsmessage.RCodeNameError
			}
			wire, err := response.Pack()
			if err == nil {
				c.WriteTo(wire, src)
			}
		}
	}()
	return c, nil
}
func numericEndpoint(text string) (netip.AddrPort, error) {
	ep, err := netip.ParseAddrPort(text)
	if err != nil || ep.Port() == 0 || ep.Addr().Zone() != "" || ep.Addr().Is4In6() ||
		(!ep.Addr().IsLoopback() && !ep.Addr().IsGlobalUnicast()) || ep.Addr().IsLinkLocalUnicast() {
		return netip.AddrPort{}, errors.New("endpoint must be numeric unicast with a nonzero port and no zone")
	}
	return ep, nil
}

func serverPort(advertise string, listenPort uint) (uint16, error) {
	if listenPort > 65535 {
		return 0, errors.New("invalid listen port")
	}
	if advertise != "" {
		ep, err := numericEndpoint(advertise)
		if err != nil {
			return 0, err
		}
		if listenPort != 0 && uint16(listenPort) != ep.Port() {
			return 0, errors.New("advertised port must match listen port")
		}
		return ep.Port(), nil
	}
	return uint16(listenPort), nil
}

func probeEndpoint(endpoint, allowed string) (netip.AddrPort, error) {
	ep, err := numericEndpoint(endpoint)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if allowed != "" {
		permission, err := numericEndpoint(allowed)
		if err != nil || permission != ep {
			return netip.AddrPort{}, errors.New("explicit endpoint permission does not match readiness")
		}
	} else if !ep.Addr().IsLoopback() {
		return netip.AddrPort{}, errors.New("non-loopback endpoint requires exact -allow-endpoint opt-in")
	}
	return ep, nil
}

func server(input, ready, advertise string, listenPort uint, tlsDirectory string, receipts, controlStdin bool) error {
	requestedPort, err := serverPort(advertise, listenPort)
	if err != nil {
		return err
	}
	c, err := load(input)
	if err != nil {
		return err
	}
	t, direct, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(tunnelIP), netip.MustParseAddr(tunnelIP6), netip.MustParseAddr(refusedIP)}, nil, 1420)
	if err != nil {
		return err
	}
	rt, routed, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(routedIP)}, nil, 1420)
	if err != nil {
		t.Close()
		return err
	}
	r := newRouter(t, rt)
	var bind conn.Bind = conn.NewDefaultBind()
	if receipts {
		bind = newReceiptBind(bind, os.Stdout)
	}
	d, err := setupBind(r, c, fmt.Sprintf("listen_port=%d\n", requestedPort), "allowed_ip="+clientIP+"/32\nallowed_ip="+clientIP6+"/128\n", bind)
	if err != nil {
		return err
	}
	defer d.Close()
	if receipts {
		defer observeHandshakes(d, os.Stdout)()
	}
	l, err := listenEcho(direct, tunnelIP)
	if err != nil {
		return err
	}
	defer l.Close()
	l6, err := listenEcho(direct, tunnelIP6)
	if err != nil {
		return err
	}
	defer l6.Close()
	for _, address := range []string{tunnelIP, tunnelIP6} {
		stall, err := listenStall(direct, address)
		if err != nil {
			return err
		}
		defer stall.Close()
	}
	rl, err := listenEcho(routed, routedIP)
	if err != nil {
		return err
	}
	defer rl.Close()
	if tlsDirectory != "" {
		tlsServer, err := serveExampleTLS(routed, direct, tlsDirectory)
		if err != nil {
			return err
		}
		defer tlsServer.Close()
	}
	for _, service := range []struct {
		net     *netstack.Net
		address string
	}{{direct, tunnelIP}, {direct, tunnelIP6}, {routed, routedIP}} {
		flows, err := serveUDP(service.net, service.address)
		if err != nil {
			return err
		}
		for _, flow := range flows {
			defer flow.Close()
		}
	}
	dns, err := serveDNS(direct, tunnelIP)
	if err != nil {
		return err
	}
	defer dns.Close()
	dns6, err := serveDNS(direct, tunnelIP6)
	if err != nil {
		return err
	}
	defer dns6.Close()
	alternativeDNS, err := serveAlternativeDNS(direct)
	if err != nil {
		return err
	}
	defer alternativeDNS.Close()
	state, err := d.IpcGet()
	if err != nil {
		return errors.New("peer status unavailable")
	}
	var port string
	for _, line := range strings.Split(state, "\n") {
		if strings.HasPrefix(line, "listen_port=") {
			port = strings.TrimPrefix(line, "listen_port=")
		}
	}
	if port == "" || port == "0" {
		return errors.New("no listening UDP endpoint")
	}
	// The netstack's queued EventUp can race explicit startup. At this pin a
	// failed BindUpdate clears the requested port; a subsequent Up may succeed
	// on an ephemeral port. Never publish that fallback for a fixed-port lab.
	if requestedPort != 0 && strconv.Itoa(int(requestedPort)) != port {
		return errors.New("listening port does not match request")
	}
	info := readiness{identity, "127.0.0.1:" + port, fmt.Sprintf("%s:%d", tunnelIP, echoPort), fmt.Sprintf("%s:%d", routedIP, echoPort), tunnelIP + ":53"}
	if advertise != "" {
		ep, _ := numericEndpoint(advertise) // validated before any resource acquisition
		if strconv.Itoa(int(ep.Port())) != port {
			return errors.New("listening port does not match advertisement")
		}
		info.Endpoint = ep.String()
	}
	if err = writeExclusive(ready, info); err != nil {
		return err
	}
	fmt.Println("READY implementation=" + identity)
	if controlStdin {
		// EOF is deliberate parent-loss cleanup too; no Unix signal is needed.
		_, err := privateInput.ReadByte()
		if err != nil && err != io.EOF {
			return errors.New("lifetime pipe failed")
		}
	} else {
		stop := make(chan os.Signal, 1)
		signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
		defer signal.Stop(stop)
		<-stop
	}
	fmt.Printf("STOP forwarded_packets=%d\n", r.forwarded.Load())
	return nil
}
func echo(n *netstack.Net, addr string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	c, err := n.DialContext(ctx, "tcp", addr)
	if err != nil {
		return errors.New("TCP service unreachable")
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	payload := make([]byte, 4096)
	if _, err = rand.Read(payload); err != nil {
		return err
	}
	if _, err = io.Copy(c, bytes.NewReader(payload)); err != nil {
		return errors.New("TCP send failed")
	}
	got := make([]byte, len(payload))
	if _, err = io.ReadFull(c, got); err != nil {
		return errors.New("TCP echo incomplete")
	}
	if !bytes.Equal(payload, got) {
		return errors.New("TCP echo mismatch")
	}
	return nil
}
func probe(input, ready, allowed string) error {
	c, err := load(input)
	if err != nil {
		return err
	}
	var info readiness
	if err = readReadiness(ready, &info); err != nil {
		return err
	}
	if info.Implementation != identity || info.Echo != tunnelIP+":7007" || info.RoutedEcho != routedIP+":7007" || info.DNS != tunnelIP+":53" {
		return errors.New("unexpected fixture identity or service map")
	}
	ep, err := probeEndpoint(info.Endpoint, allowed)
	if err != nil {
		return err
	}
	t, n, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(clientIP)}, nil, 1420)
	if err != nil {
		return err
	}
	d, err := setup(t, c, "", "endpoint="+ep.String()+"\nallowed_ip=10.77.0.1/32\nallowed_ip=198.18.0.0/24\n")
	if err != nil {
		return err
	}
	defer d.Close()
	if err = echo(n, info.Echo); err != nil {
		return err
	}
	fmt.Println("PASS peer-echo bytes=4096")
	if err = echo(n, info.RoutedEcho); err != nil {
		return err
	}
	fmt.Println("PASS off-subnet-echo bytes=4096")
	udp, err := n.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort(info.DNS))
	if err != nil {
		return err
	}
	defer udp.Close()
	udp.SetDeadline(time.Now().Add(4 * time.Second))
	name, _ := dnsmessage.NewName("lab.example.")
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 1978}, Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	wire, _ := q.Pack()
	if _, err = udp.Write(wire); err != nil {
		return err
	}
	b := make([]byte, 512)
	size, err := udp.Read(b)
	if err != nil {
		return errors.New("inner DNS service unreachable")
	}
	var reply dnsmessage.Message
	if reply.Unpack(b[:size]) != nil || reply.ID != 1978 || !reply.Response || reply.RCode != dnsmessage.RCodeSuccess || len(reply.Answers) != 1 {
		return errors.New("inner DNS response invalid")
	}
	a, ok := reply.Answers[0].Body.(*dnsmessage.AResource)
	if !ok || a.A != [4]byte{198, 18, 0, 9} {
		return errors.New("inner DNS answer mismatch")
	}
	fmt.Println("PASS inner-dns A=198.18.0.9")
	state, err := d.IpcGet()
	if err != nil {
		return errors.New("reference peer status unavailable")
	}
	fields := map[string]uint64{}
	for _, line := range strings.Split(state, "\n") {
		parts := strings.SplitN(line, "=", 2)
		if len(parts) == 2 && (parts[0] == "last_handshake_time_sec" || parts[0] == "tx_bytes" || parts[0] == "rx_bytes") {
			fields[parts[0]], _ = strconv.ParseUint(parts[1], 10, 64)
		}
	}
	if fields["last_handshake_time_sec"] == 0 || fields["tx_bytes"] == 0 || fields["rx_bytes"] == 0 {
		return errors.New("reference peer has no authenticated handshake or byte counters")
	}
	fmt.Println("PASS authenticated-handshake tx-positive rx-positive")
	return nil
}
func main() {
	mode := flag.String("mode", "", "generate, generate-pipe, server, or probe")
	input := flag.String("input", "", "protected input path, or - for private pipe (keys never arguments)")
	ready := flag.String("ready", "", "protected readiness path")
	dir := flag.String("directory", "", "existing protected credentials directory")
	advertise := flag.String("advertise-endpoint", "", "server-only explicit numeric advertised endpoint, including non-loopback")
	listenPort := flag.Uint("listen-port", 0, "server UDP port; zero chooses advertised port or an ephemeral port")
	allowed := flag.String("allow-endpoint", "", "probe-only exact endpoint permission; required for non-loopback")
	tlsDirectory := flag.String("tls-directory", "", "server-only protected local TLS public-fixture directory")
	receipts := flag.Bool("egress-receipts", false, "server-only test outer send receipts and shutdown drain")
	controlStdin := flag.Bool("control-stdin", false, "server lifetime follows private stdin; first byte or EOF stops")
	flag.Parse()
	var err error
	if (*mode != "server" && (*advertise != "" || *listenPort != 0 || *tlsDirectory != "" || *receipts || *controlStdin)) || (*mode != "probe" && *allowed != "") || (*controlStdin && *input != "-") {
		fmt.Fprintln(os.Stderr, "FAIL: endpoint options do not match mode")
		os.Exit(1)
	}
	switch *mode {
	case "generate-pipe":
		err = generatePipe()
	case "generate":
		err = generate(*dir)
	case "server":
		err = server(*input, *ready, *advertise, *listenPort, *tlsDirectory, *receipts, *controlStdin)
	case "probe":
		err = probe(*input, *ready, *allowed)
	default:
		err = errors.New("invalid mode")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL:", err)
		os.Exit(1)
	}
}
