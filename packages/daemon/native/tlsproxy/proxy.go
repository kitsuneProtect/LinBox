package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/sys/unix"
)

const (
	maxBodyBytes     = 512 << 20
	maxHeaderBytes   = 1 << 20
	handshakeTimeout = 15 * time.Second
	ioTimeout        = 60 * time.Second
)

type headerPair struct {
	Name  string
	Value string
}

type upstreamPool struct {
	mu     sync.Mutex
	conn   net.Conn
	proto  string
	used   bool
	closed bool
}

func (u *upstreamPool) take() (net.Conn, string, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.used || u.conn == nil {
		return nil, "", false
	}
	u.used = true
	return u.conn, u.proto, true
}

func (u *upstreamPool) close() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return
	}
	u.closed = true
	if u.conn != nil {
		_ = u.conn.Close()
		u.conn = nil
	}
}

type proxyServer struct {
	cfg       *HelperConfig
	ca        *boxCA
	profile   *RuntimeProfile
	resolver  *net.Resolver
	roots     *x509.CertPool
	listeners []net.Listener
	closed    chan struct{}
	closeOnce sync.Once
	connMu    sync.Mutex
	conns     map[net.Conn]struct{}
	rules     []netRule
}

func newProxy(cfg *HelperConfig, ca *boxCA) (*proxyServer, error) {
	p := &proxyServer{
		cfg:     cfg,
		ca:      ca,
		profile: &cfg.Profile,
		roots:   x509.NewCertPool(),
		closed:  make(chan struct{}),
		conns:   make(map[net.Conn]struct{}),
		rules:   parseNetRules(cfg.Rules),
	}
	if sys, err := x509.SystemCertPool(); err == nil && sys != nil {
		p.roots = sys
	}
	if cfg.ExtraRootCAFile != "" {
		if pem, err := os.ReadFile(cfg.ExtraRootCAFile); err == nil {
			p.roots.AppendCertsFromPEM(pem)
		} else {
			log.Printf("extra root CA %s: %v", cfg.ExtraRootCAFile, err)
		}
	}
	if cfg.DNSServer != "" {
		dnsAddr := cfg.DNSServer
		p.resolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				d := net.Dialer{Timeout: 5 * time.Second}
				if strings.HasPrefix(dnsAddr, "/") {
					return d.DialContext(ctx, "unix", dnsAddr)
				}
				return d.DialContext(ctx, "udp", dnsAddr)
			},
		}
	} else {
		p.resolver = net.DefaultResolver
	}
	return p, nil
}

func (p *proxyServer) start() error {
	type listenSpec struct {
		addr        string
		transparent bool
	}
	specs := []listenSpec{}
	if p.cfg.ProxyListen != "" {
		specs = append(specs, listenSpec{p.cfg.ProxyListen, false})
	}
	if p.cfg.TransparentListen != "" {
		specs = append(specs, listenSpec{p.cfg.TransparentListen, true})
	}
	if p.cfg.TransparentListen6 != "" {
		specs = append(specs, listenSpec{p.cfg.TransparentListen6, true})
	}
	if len(specs) == 0 {
		return fmt.Errorf("no listeners configured")
	}
	for _, spec := range specs {
		ln, err := net.Listen("tcp", spec.addr)
		if err != nil {
			p.close()
			return fmt.Errorf("listen %s: %w", spec.addr, err)
		}
		p.listeners = append(p.listeners, ln)
		go p.acceptLoop(ln, spec.transparent)
	}
	return nil
}

func (p *proxyServer) close() {
	p.closeOnce.Do(func() {
		close(p.closed)
		for _, ln := range p.listeners {
			_ = ln.Close()
		}
		p.connMu.Lock()
		for c := range p.conns {
			_ = c.Close()
		}
		p.connMu.Unlock()
	})
}

func (p *proxyServer) track(c net.Conn) func() {
	p.connMu.Lock()
	p.conns[c] = struct{}{}
	p.connMu.Unlock()
	return func() {
		p.connMu.Lock()
		delete(p.conns, c)
		p.connMu.Unlock()
	}
}

func (p *proxyServer) acceptLoop(ln net.Listener, transparent bool) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-p.closed:
				return
			default:
				if ne, ok := err.(net.Error); ok && ne.Temporary() {
					time.Sleep(20 * time.Millisecond)
					continue
				}
				log.Printf("accept: %v", err)
				return
			}
		}
		go func() {
			untrack := p.track(conn)
			defer untrack()
			defer conn.Close()
			if transparent {
				p.handleTransparent(conn)
			} else {
				p.handleEnvProxy(conn)
			}
		}()
	}
}

func (p *proxyServer) handleTransparent(conn net.Conn) {
	cr := &resetCountReader{r: conn}
	br := bufio.NewReaderSize(cr, 32*1024)
	origIP, origPort, err := originalDst(conn)
	if err != nil {
		log.Printf("transparent: original dst: %v", err)
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(handshakeTimeout))
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	if first[0] == 0x16 {
		p.handleTLSStream(conn, br, nil, origIP, origPort, false)
		return
	}
	if looksLikeHTTP(br) {
		p.handleTransparentHTTP(conn, br, cr, origIP, origPort)
		return
	}
	p.rawRelay(conn, br, nil, origIP, origPort)
}

func looksLikeHTTP(br *bufio.Reader) bool {
	b, err := br.Peek(8)
	if err != nil {
		return false
	}
	s := string(b)
	for _, m := range []string{"GET ", "POST ", "HEAD", "PUT ", "DELE", "OPTI", "PATC", "CONN", "TRAC"} {
		if strings.HasPrefix(s, m) {
			return true
		}
	}
	return false
}

func originalDst(conn net.Conn) (string, int, error) {
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return "", 0, errors.New("not a TCP connection")
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return "", 0, err
	}
	var addr net.IP
	var port int
	var sockErr error
	err = raw.Control(func(fd uintptr) {
		if la, ok := tc.LocalAddr().(*net.TCPAddr); ok && la.IP.To4() == nil {
			if ip, pt, e2 := getsockoptOriginalDst6(int(fd)); e2 == nil {
				addr, port, sockErr = ip, pt, nil
				return
			}
		}
		if ip, pt, e2 := getsockoptOriginalDst4(int(fd)); e2 == nil {
			addr, port, sockErr = ip, pt, nil
			return
		}
		sockErr = fmt.Errorf("SO_ORIGINAL_DST failed")
	})
	if err != nil {
		return "", 0, err
	}
	if sockErr != nil {
		return "", 0, sockErr
	}
	if addr == nil {
		return "", 0, errors.New("empty original dst")
	}
	return addr.String(), port, nil
}

func getsockoptOriginalDst4(fd int) (net.IP, int, error) {
	// struct sockaddr_in: family(2), port(2 BE), addr(4), padding(8)
	buf := make([]byte, 16)
	slen := uint32(len(buf))
	_, _, errno := unix.Syscall6(unix.SYS_GETSOCKOPT, uintptr(fd), uintptr(unix.IPPROTO_IP), uintptr(80), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&slen)), 0)
	if errno != 0 {
		return nil, 0, errno
	}
	port := int(binary.BigEndian.Uint16(buf[2:4]))
	ip := net.IPv4(buf[4], buf[5], buf[6], buf[7])
	return ip, port, nil
}

func getsockoptOriginalDst6(fd int) (net.IP, int, error) {
	// struct sockaddr_in6: family(2), port(2 BE), flowinfo(4), addr(16), scope(4) = 28
	buf := make([]byte, 28)
	slen := uint32(len(buf))
	_, _, errno := unix.Syscall6(unix.SYS_GETSOCKOPT, uintptr(fd), uintptr(unix.IPPROTO_IPV6), uintptr(80), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&slen)), 0)
	if errno != 0 {
		return nil, 0, errno
	}
	port := int(binary.BigEndian.Uint16(buf[2:4]))
	ip := make(net.IP, 16)
	copy(ip, buf[8:24])
	return ip, port, nil
}

func (p *proxyServer) handleEnvProxy(conn net.Conn) {
	cr := &resetCountReader{r: conn}
	br := bufio.NewReaderSize(cr, 32*1024)
	_ = conn.SetReadDeadline(time.Now().Add(handshakeTimeout))
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if cr.n > maxHeaderBytes {
		writeSimpleResponse(conn, 431, "Request Header Fields Too Large", "headers too large")
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	if p.cfg.AuthUser != "" || p.cfg.AuthPass != "" {
		if !p.checkProxyAuth(req.Header.Get("Proxy-Authorization")) {
			if debugH2 {
				log.Printf("proxy auth failed: method=%s host=%s auth=%q", req.Method, req.Host, req.Header.Get("Proxy-Authorization"))
			}
			_, _ = io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Sandbox\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
	}
	if req.Method == http.MethodConnect {
		host, portStr, err := net.SplitHostPort(req.Host)
		if err != nil {
			host = req.Host
			portStr = "443"
		}
		port, _ := strconv.Atoi(portStr)
		if port <= 0 {
			port = 443
		}
		// Preflight the upstream before replying 200 so a fail-closed
		// upstream failure surfaces as 502/504 instead of a bare close.
		up, proto, upErr := p.dialUpstreamTLS(context.Background(), host, port)
		if upErr != nil {
			if p.profile.FailMode == "fail-open" {
				log.Printf("upstream TLS preflight failed for %s:%d (%v): fail-open raw relay", host, port, upErr)
				if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
					return
				}
				p.rawRelay(conn, br, nil, host, port)
				return
			}
			log.Printf("upstream TLS preflight failed for %s:%d: %v", host, port, upErr)
			code, reason := gatewayError(upErr)
			writeSimpleResponse(conn, code, reason, upErr.Error())
			return
		}
		if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			_ = up.Close()
			return
		}
		p.handleTLSStreamWithUpstream(conn, br, nil, host, port, up, proto)
		return
	}
	p.handlePlainProxyRequest(conn, br, req)
}

func (p *proxyServer) checkProxyAuth(header string) bool {
	if header == "" {
		return false
	}
	const prefix = "Basic "
	if !strings.HasPrefix(header, prefix) {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(header[len(prefix):]))
	if err != nil {
		return false
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	if !ok {
		return false
	}
	return user == p.cfg.AuthUser && pass == p.cfg.AuthPass
}

// readClientHello reads one or more TLS records until a full ClientHello handshake
// message is available. It returns the raw bytes read plus parsed SNI/ECH info.
func readClientHello(br *bufio.Reader) (raw []byte, sni string, ech bool, err error) {
	var hs []byte
	for len(hs) < 4 || len(hs) < 4+int(hs[1])<<16+int(hs[2])<<8+int(hs[3]) {
		hdr := make([]byte, 5)
		if _, err = io.ReadFull(br, hdr); err != nil {
			return raw, "", false, err
		}
		raw = append(raw, hdr...)
		if hdr[0] != 0x16 {
			return raw, "", false, fmt.Errorf("not a TLS handshake record (type 0x%02x)", hdr[0])
		}
		n := int(binary.BigEndian.Uint16(hdr[3:5]))
		if n <= 0 || n > 65535 {
			return raw, "", false, fmt.Errorf("invalid TLS record length %d", n)
		}
		body := make([]byte, n)
		if _, err = io.ReadFull(br, body); err != nil {
			return raw, "", false, err
		}
		raw = append(raw, body...)
		if len(hs) == 0 {
			if len(body) < 1 || body[0] != 1 {
				return raw, "", false, fmt.Errorf("not a ClientHello")
			}
			hs = append(hs, body...)
		} else {
			hs = append(hs, body...)
		}
		if len(hs) > 4*1024*1024 {
			return raw, "", false, fmt.Errorf("ClientHello too large")
		}
	}
	need := 4 + int(hs[1])<<16 + int(hs[2])<<8 + int(hs[3])
	if len(hs) < need {
		return raw, "", false, fmt.Errorf("truncated ClientHello")
	}
	sni, ech, err = parseClientHello(hs[:need])
	return raw, sni, ech, err
}

func parseClientHello(data []byte) (string, bool, error) {
	if len(data) < 4 || data[0] != 1 {
		return "", false, errors.New("not a ClientHello")
	}
	n := 4 + int(data[1])<<16 + int(data[2])<<8 + int(data[3])
	if len(data) < n {
		return "", false, errors.New("truncated ClientHello")
	}
	b := data[4:n]
	pos := 0
	skip := func(k int) bool {
		if pos+k > len(b) {
			return false
		}
		pos += k
		return true
	}
	if !skip(2 + 32) {
		return "", false, errors.New("short ClientHello random")
	}
	if pos >= len(b) {
		return "", false, errors.New("short ClientHello session")
	}
	sidLen := int(b[pos])
	pos++
	if !skip(sidLen) || pos+2 > len(b) {
		return "", false, errors.New("short ClientHello session id")
	}
	csLen := int(binary.BigEndian.Uint16(b[pos : pos+2]))
	pos += 2
	if !skip(csLen) || pos >= len(b) {
		return "", false, errors.New("short ClientHello ciphers")
	}
	compLen := int(b[pos])
	pos++
	if !skip(compLen) || pos+2 > len(b) {
		return "", false, errors.New("short ClientHello compression")
	}
	extTotal := int(binary.BigEndian.Uint16(b[pos : pos+2]))
	pos += 2
	end := pos + extTotal
	if end > len(b) {
		end = len(b)
	}
	sni := ""
	ech := false
	for pos+4 <= end {
		typ := binary.BigEndian.Uint16(b[pos : pos+2])
		l := int(binary.BigEndian.Uint16(b[pos+2 : pos+4]))
		pos += 4
		if pos+l > end {
			break
		}
		ext := b[pos : pos+l]
		pos += l
		switch typ {
		case 0x0000: // server_name
			if len(ext) >= 5 {
				listLen := int(binary.BigEndian.Uint16(ext[0:2]))
				p := 2
				limit := 2 + listLen
				if limit > len(ext) {
					limit = len(ext)
				}
				for p+3 <= limit {
					nameType := ext[p]
					nameLen := int(binary.BigEndian.Uint16(ext[p+1 : p+3]))
					p += 3
					if p+nameLen > limit {
						break
					}
					if nameType == 0 && sni == "" {
						sni = strings.ToLower(string(ext[p : p+nameLen]))
					}
					p += nameLen
				}
			}
		case 0xfe0d: // encrypted_client_hello (ECH)
			ech = true
			if debugH2 {
				log.Printf("ECH extension len=%d hex=%x", len(ext), ext)
			}
		}
	}
	return sni, ech, nil
}

type prefixConn struct {
	net.Conn
	r io.Reader
}

func (c *prefixConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

// resetCountReader counts bytes pulled from the underlying reader so request
// header blocks can be bounded (reset the counter before each request).
type resetCountReader struct {
	r io.Reader
	n int64
}

func (c *resetCountReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func (p *proxyServer) isBypassed(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimSuffix(h, ".")
	if hostOnly, _, err := net.SplitHostPort(h); err == nil {
		h = strings.Trim(hostOnly, "[]")
	}
	for _, raw := range p.profile.Bypass {
		pat := strings.ToLower(strings.TrimSpace(raw))
		if pat == "" {
			continue
		}
		if hostOnly, _, err := net.SplitHostPort(pat); err == nil {
			pat = strings.Trim(hostOnly, "[]")
		}
		if pat == h {
			return true
		}
		if strings.HasPrefix(pat, "*.") {
			suffix := pat[1:] // ".example.com"
			if strings.HasSuffix(h, suffix) || h == pat[2:] {
				return true
			}
		}
	}
	return false
}

// relayMITM terminates the client TLS handshake and relays HTTP/2 or
// HTTP/1.1 with rewritten headers over the established upstream connection.
func (p *proxyServer) relayMITM(conn net.Conn, clientReader io.Reader, host string, port int, up net.Conn, proto string) {
	leaf, err := p.ca.leafFor(host)
	if err != nil {
		_ = up.Close()
		log.Printf("leaf cert for %s: %v", host, err)
		return
	}
	tlsConn := tls.Server(&prefixConn{Conn: conn, r: clientReader}, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "http/1.1"},
		Certificates: []tls.Certificate{*leaf},
	})
	_ = tlsConn.SetDeadline(time.Now().Add(handshakeTimeout))
	if err := tlsConn.Handshake(); err != nil {
		_ = up.Close()
		log.Printf("client TLS handshake %s: %v", host, err)
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})
	pool := &upstreamPool{conn: up, proto: proto}
	defer pool.close()
	negotiated := tlsConn.ConnectionState().NegotiatedProtocol
	log.Printf("MITM %s:%d client=%s upstream=%s", host, port, negotiated, proto)
	switch negotiated {
	case "h2":
		p.serveH2ClientConn(tlsConn, host, port, pool)
	default:
		p.serveH1ClientConn(tlsConn, host, port, pool)
	}
}

// handleTLSStreamWithUpstream inspects the client TLS stream and relays it
// over a preflighted upstream connection (CONNECT path).
func (p *proxyServer) handleTLSStreamWithUpstream(conn net.Conn, br *bufio.Reader, already []byte, fallbackHost string, port int, up net.Conn, proto string) {
	_ = conn.SetReadDeadline(time.Now().Add(handshakeTimeout))
	prefix, sni, ech, err := readClientHello(br)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		_ = up.Close()
		log.Printf("client hello (%s:%d): %v", fallbackHost, port, err)
		return
	}
	if len(already) > 0 {
		prefix = append(append([]byte{}, already...), prefix...)
	}
	host := sni
	if host == "" {
		host = strings.Trim(fallbackHost, "[]")
	}
	clientReader := func() io.Reader {
		return io.MultiReader(bytes.NewReader(prefix), br)
	}
	if p.isBypassed(host) {
		_ = up.Close()
		p.rawRelay(conn, clientReader(), nil, host, port)
		return
	}
	_ = ech
	p.relayMITM(conn, clientReader(), host, port, up, proto)
}

// handleTLSStream inspects the client TLS stream, applies bypass/fail policy,
// preflights an upstream uTLS connection, then terminates client TLS and relays
// HTTP/2 or HTTP/1.1 with rewritten headers.
func (p *proxyServer) handleTLSStream(conn net.Conn, br *bufio.Reader, already []byte, fallbackHost string, port int, replied200 bool) {
	_ = conn.SetReadDeadline(time.Now().Add(handshakeTimeout))
	prefix, sni, ech, err := readClientHello(br)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		log.Printf("client hello (%s:%d): %v", fallbackHost, port, err)
		return
	}
	if len(already) > 0 {
		prefix = append(append([]byte{}, already...), prefix...)
	}
	host := sni
	if host == "" {
		host = strings.Trim(fallbackHost, "[]")
	}
	clientReader := func() io.Reader {
		return io.MultiReader(bytes.NewReader(prefix), br)
	}
	// Bypass / ECH policy: raw tunnel the original bytes.
	if p.isBypassed(host) {
		p.rawRelay(conn, clientReader(), nil, host, port)
		return
	}
	// Note: Chromium/Helium sends an ECH extension (GREASE/outer) even for normal
	// connections, so its presence alone must not bypass interception. Real ECH
	// public-name hosts should be listed in browser.bypass.
	_ = ech
	up, proto, err := p.dialUpstreamTLS(context.Background(), host, port)
	if err != nil {
		if p.profile.FailMode == "fail-open" {
			log.Printf("upstream TLS preflight failed for %s:%d (%v): fail-open raw relay", host, port, err)
			p.rawRelay(conn, clientReader(), nil, host, port)
			return
		}
		log.Printf("upstream TLS preflight failed for %s:%d: %v", host, port, err)
		return
	}
	p.relayMITM(conn, clientReader(), host, port, up, proto)
}

func (p *proxyServer) handleTransparentHTTP(conn net.Conn, br *bufio.Reader, cr *resetCountReader, origIP string, origPort int) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if cr.n > maxHeaderBytes {
		writeSimpleResponse(conn, 431, "Request Header Fields Too Large", "headers too large")
		return
	}
	if req.Host == "" {
		req.Host = net.JoinHostPort(origIP, strconv.Itoa(origPort))
	}
	p.forwardPlainHTTP(conn, req, origIP, origPort)
}

func (p *proxyServer) handlePlainProxyRequest(conn net.Conn, br *bufio.Reader, req *http.Request) {
	// Absolute-URI proxy request (http://host/path).
	host := req.URL.Host
	if host == "" {
		host = req.Host
	}
	hostOnly, portStr, err := net.SplitHostPort(host)
	if err != nil {
		hostOnly = host
		portStr = "80"
	}
	port, _ := strconv.Atoi(portStr)
	if port <= 0 {
		port = 80
	}
	if strings.EqualFold(req.URL.Scheme, "https") {
		// Rare: https absolute-URI request. Reply 400; browsers use CONNECT.
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	req.RequestURI = ""
	req.URL.Scheme = ""
	req.URL.Host = ""
	body, err := readRequestBody(req)
	if err != nil {
		if strings.Contains(err.Error(), "too large") {
			writeSimpleResponse(conn, 413, "Payload Too Large", err.Error())
		} else {
			writeSimpleResponse(conn, 400, "Bad Request", err.Error())
		}
		return
	}
	headers := requestHeadersFromHTTP(req)
	newHeaders := p.rewriteRequestHeaders(req.Method, "http", host, req.URL.RequestURI(), headers)
	up, err := p.dialViaProxy(context.Background(), hostOnly, port)
	if err != nil {
		code, reason := gatewayError(err)
		writeSimpleResponse(conn, code, reason, err.Error())
		return
	}
	defer up.Close()
	resp, err := p.doH1Upstream(up, req.Method, req.URL.RequestURI(), host, newHeaders, body, "http")
	if err != nil {
		code, reason := gatewayError(err)
		writeSimpleResponse(conn, code, reason, err.Error())
		return
	}
	_ = writeH1Response(conn, resp, req.Method == http.MethodHead)
}

func (p *proxyServer) forwardPlainHTTP(conn net.Conn, req *http.Request, origIP string, origPort int) {
	host := req.Host
	hostOnly, portStr, err := net.SplitHostPort(host)
	if err != nil {
		hostOnly = host
		portStr = strconv.Itoa(origPort)
	}
	port, _ := strconv.Atoi(portStr)
	if port <= 0 {
		port = origPort
	}
	body, err := readRequestBody(req)
	if err != nil {
		if strings.Contains(err.Error(), "too large") {
			writeSimpleResponse(conn, 413, "Payload Too Large", err.Error())
		} else {
			writeSimpleResponse(conn, 400, "Bad Request", err.Error())
		}
		return
	}
	headers := requestHeadersFromHTTP(req)
	newHeaders := p.rewriteRequestHeaders(req.Method, "http", host, req.URL.RequestURI(), headers)
	up, err := p.dialViaProxy(context.Background(), hostOnly, port)
	if err != nil {
		code, reason := gatewayError(err)
		writeSimpleResponse(conn, code, reason, err.Error())
		return
	}
	defer up.Close()
	resp, err := p.doH1Upstream(up, req.Method, req.URL.RequestURI(), host, newHeaders, body, "http")
	if err != nil {
		code, reason := gatewayError(err)
		writeSimpleResponse(conn, code, reason, err.Error())
		return
	}
	_ = writeH1Response(conn, resp, req.Method == http.MethodHead)
}

func readRequestBody(req *http.Request) ([]byte, error) {
	if req.Body == nil {
		return nil, nil
	}
	defer req.Body.Close()
	limited := io.LimitReader(req.Body, maxBodyBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if len(data) > maxBodyBytes {
		return nil, fmt.Errorf("request body too large")
	}
	return data, nil
}

func requestHeadersFromHTTP(req *http.Request) []headerPair {
	out := make([]headerPair, 0, len(req.Header)+2)
	for k, vals := range req.Header {
		for _, v := range vals {
			out = append(out, headerPair{Name: strings.ToLower(k), Value: v})
		}
	}
	return out
}

func writeSimpleResponse(w io.Writer, code int, reason, body string) {
	fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", code, reason, len(body), body)
}

func (p *proxyServer) rawRelay(client net.Conn, clientReader io.Reader, prefix []byte, host string, port int) {
	_ = client.SetDeadline(time.Time{})
	up, err := p.dialViaProxy(context.Background(), host, port)
	if err != nil {
		log.Printf("raw relay %s:%d: %v", host, port, err)
		return
	}
	defer up.Close()
	if len(prefix) > 0 {
		if _, err := up.Write(prefix); err != nil {
			return
		}
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(up, clientReader)
		if tc, ok := up.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, up)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}

func (p *proxyServer) dialTCP(ctx context.Context, host, port string) (net.Conn, error) {
	d := net.Dialer{Timeout: 10 * time.Second, Resolver: p.resolver}
	if p.cfg.Mark != 0 || p.cfg.SpoofTCP != nil {
		mark := p.cfg.Mark
		spoof := p.cfg.SpoofTCP
		d.Control = func(network, address string, c syscall.RawConn) error {
			var setErr error
			if err := c.Control(func(fd uintptr) {
				if mark != 0 {
					if e := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark); e != nil {
						setErr = e
					}
				}
				// TCP fingerprint reshaping: the remote server sees the
				// relay's kernel stack, so reshape TTL/MSS/receive window
				// to the spoofing profile before the handshake starts.
				if spoof != nil {
					if spoof.RcvBuf > 0 {
						if e := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, spoof.RcvBuf); e != nil {
							setErr = e
						}
					}
					if spoof.MSS > 0 {
						if e := unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG, spoof.MSS); e != nil {
							setErr = e
						}
					}
					if spoof.TTL > 0 {
						if network == "tcp6" {
							if e := unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, spoof.TTL); e != nil {
								setErr = e
							}
						} else if e := unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, spoof.TTL); e != nil {
							setErr = e
						}
					}
				}
			}); err != nil {
				return err
			}
			return setErr
		}
	}
	return d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
}

type netRule struct {
	allow    bool
	prefix   netip.Prefix
	hasCIDR  bool
	portLo   int
	portHi   int
	hasPort  bool
	protocol string
}

func parseNetRules(rules []NetworkRule) []netRule {
	out := make([]netRule, 0, len(rules))
	for _, r := range rules {
		nr := netRule{allow: r.Action == "allow", portLo: 0, portHi: 0, protocol: strings.ToLower(strings.TrimSpace(r.Protocol))}
		if nr.protocol == "" {
			nr.protocol = "any"
		}
		if strings.TrimSpace(r.CIDR) != "" && strings.TrimSpace(r.CIDR) != "*" && strings.ToLower(strings.TrimSpace(r.CIDR)) != "any" {
			if pref, err := netip.ParsePrefix(strings.TrimSpace(r.CIDR)); err == nil {
				nr.prefix = pref
				nr.hasCIDR = true
			}
		}
		if ps := strings.TrimSpace(r.Port); ps != "" && ps != "*" {
			if lo, hi, ok := parsePortRange(ps); ok {
				nr.portLo, nr.portHi, nr.hasPort = lo, hi, true
			}
		}
		out = append(out, nr)
	}
	return out
}

func parsePortRange(s string) (int, int, bool) {
	parts := strings.SplitN(s, "-", 2)
	lo, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil || lo < 1 || lo > 65535 {
		return 0, 0, false
	}
	hi := lo
	if len(parts) == 2 {
		hi, err = strconv.Atoi(strings.TrimSpace(parts[1]))
		if err != nil || hi < lo || hi > 65535 {
			return 0, 0, false
		}
	}
	return lo, hi, true
}

func (r netRule) matches(ip netip.Addr, port int, proto string) bool {
	if r.protocol != "any" && r.protocol != proto {
		return false
	}
	if r.hasCIDR && !r.prefix.Contains(ip) {
		return false
	}
	if r.hasPort && (port < r.portLo || port > r.portHi) {
		return false
	}
	return true
}

func (p *proxyServer) rulesList() []netRule {
	return p.rules
}

// gatewayError classifies an upstream failure for the client response.
func gatewayError(err error) (int, string) {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return 504, "Gateway Timeout"
	}
	return 502, "Bad Gateway"
}

func (p *proxyServer) allowedTargets(ctx context.Context, host string, port int) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	addrs, err := p.resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.IP)
	}
	return out, nil
}

func (p *proxyServer) checkDestination(ctx context.Context, host string, port int) (string, error) {
	if !p.cfg.EnforceRules {
		return host, nil
	}
	ips, err := p.allowedTargets(ctx, host, port)
	if err != nil {
		return "", fmt.Errorf("resolve %s: %w", host, err)
	}
	rules := p.rulesList()
	anyAllow := false
	for _, r := range rules {
		if r.allow {
			anyAllow = true
		}
	}
	var chosen net.IP
	for _, ip := range ips {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		allowed := !anyAllow
		for _, r := range rules {
			if r.matches(addr, port, "tcp") {
				allowed = r.allow
				break
			}
		}
		if allowed && chosen == nil {
			chosen = ip
		}
	}
	if chosen == nil {
		return "", fmt.Errorf("destination %s:%d blocked by network rules", host, port)
	}
	return chosen.String(), nil
}

func (p *proxyServer) dialViaProxy(ctx context.Context, host string, port int) (net.Conn, error) {
	dialHost, err := p.checkDestination(ctx, host, port)
	if err != nil {
		return nil, err
	}
	pr := p.cfg.UpstreamProxy
	if pr == nil {
		return p.dialTCP(ctx, dialHost, strconv.Itoa(port))
	}
	proxyAddr := net.JoinHostPort(pr.Host, strconv.Itoa(pr.Port))
	conn, err := p.dialTCP(ctx, pr.Host, strconv.Itoa(pr.Port))
	if err != nil {
		return nil, fmt.Errorf("connect upstream proxy %s: %w", proxyAddr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))
	if pr.Kind == "socks5" {
		if err := socks5Connect(conn, host, strconv.Itoa(port), pr.Username, pr.Password); err != nil {
			_ = conn.Close()
			return nil, err
		}
	} else {
		target := net.JoinHostPort(host, strconv.Itoa(port))
		var req strings.Builder
		fmt.Fprintf(&req, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
		if pr.Username != "" {
			auth := base64.StdEncoding.EncodeToString([]byte(pr.Username + ":" + pr.Password))
			fmt.Fprintf(&req, "Proxy-Authorization: Basic %s\r\n", auth)
		}
		req.WriteString("\r\n")
		if _, err := io.WriteString(conn, req.String()); err != nil {
			_ = conn.Close()
			return nil, err
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("upstream proxy CONNECT: %w", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != 200 {
			_ = conn.Close()
			return nil, fmt.Errorf("upstream proxy CONNECT status %d", resp.StatusCode)
		}
		if br.Buffered() > 0 {
			// Should not happen for CONNECT, but preserve any buffered bytes.
			buf := make([]byte, br.Buffered())
			_, _ = io.ReadFull(br, buf)
			conn = &prefixConn{Conn: conn, r: io.MultiReader(bytes.NewReader(buf), conn)}
		}
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func socks5Connect(conn net.Conn, host, port, user, pass string) error {
	methods := []byte{0x00}
	if user != "" {
		methods = []byte{0x00, 0x02}
	}
	greet := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := conn.Write(greet); err != nil {
		return err
	}
	rep := make([]byte, 2)
	if _, err := io.ReadFull(conn, rep); err != nil {
		return err
	}
	if rep[0] != 0x05 {
		return errors.New("invalid SOCKS5 greeting")
	}
	switch rep[1] {
	case 0x00:
	case 0x02:
		if user == "" {
			return errors.New("SOCKS5 proxy requires auth")
		}
		if len(user) > 255 || len(pass) > 255 {
			return errors.New("SOCKS5 credentials too long")
		}
		msg := []byte{0x01, byte(len(user))}
		msg = append(msg, user...)
		msg = append(msg, byte(len(pass)))
		msg = append(msg, pass...)
		if _, err := conn.Write(msg); err != nil {
			return err
		}
		ar := make([]byte, 2)
		if _, err := io.ReadFull(conn, ar); err != nil {
			return err
		}
		if ar[1] != 0x00 {
			return errors.New("SOCKS5 auth failed")
		}
	default:
		return errors.New("SOCKS5 no acceptable auth method")
	}
	pnum, _ := strconv.Atoi(port)
	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return errors.New("SOCKS5 host too long")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(pnum>>8), byte(pnum))
	if _, err := conn.Write(req); err != nil {
		return err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return err
	}
	if head[0] != 0x05 || head[1] != 0x00 {
		return fmt.Errorf("SOCKS5 connect failed (rep=%d)", head[1])
	}
	var addrLen int
	switch head[3] {
	case 0x01:
		addrLen = 4
	case 0x04:
		addrLen = 16
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			return err
		}
		addrLen = int(l[0])
	default:
		return errors.New("invalid SOCKS5 address type")
	}
	rest := make([]byte, addrLen+2)
	if _, err := io.ReadFull(conn, rest); err != nil {
		return err
	}
	return nil
}

func clientHelloID(name string) (utls.ClientHelloID, error) {
	switch name {
	case "HelloChrome_131":
		return utls.HelloChrome_131, nil
	case "HelloChrome_133":
		return utls.HelloChrome_133, nil
	case "HelloChrome_120":
		return utls.HelloChrome_120, nil
	case "HelloChrome_Auto":
		return utls.HelloChrome_Auto, nil
	case "HelloFirefox_120":
		return utls.HelloFirefox_120, nil
	case "HelloFirefox_Auto":
		return utls.HelloFirefox_Auto, nil
	case "HelloEdge_106":
		return utls.HelloEdge_106, nil
	case "HelloEdge_85":
		return utls.HelloEdge_85, nil
	case "HelloAndroid_11_OkHttp":
		return utls.HelloAndroid_11_OkHttp, nil
	case "HelloGolang":
		return utls.HelloGolang, nil
	default:
		return utls.ClientHelloID{}, fmt.Errorf("unsupported utls ClientHello preset %q", name)
	}
}

func tlsVersion(name string) uint16 {
	switch name {
	case "1.3":
		return tls.VersionTLS13
	case "1.2":
		return tls.VersionTLS12
	default:
		return 0
	}
}

func (p *proxyServer) dialUpstreamTLS(ctx context.Context, host string, port int) (net.Conn, string, error) {
	raw, err := p.dialViaProxy(ctx, host, port)
	if err != nil {
		return nil, "", err
	}
	id, err := clientHelloID(p.profile.TLS.UtlsClientHello)
	if err != nil {
		_ = raw.Close()
		return nil, "", err
	}
	cfg := &utls.Config{
		ServerName: host,
		RootCAs:    p.roots,
		NextProtos: p.profile.TLS.ALPN,
		MinVersion: tlsVersion(p.profile.TLS.MinVersion),
		MaxVersion: tlsVersion(p.profile.TLS.MaxVersion),
	}
	uconn := utls.UClient(raw, cfg, id)
	_ = raw.SetDeadline(time.Now().Add(handshakeTimeout))
	if err := uconn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, "", err
	}
	_ = raw.SetDeadline(time.Time{})
	proto := uconn.ConnectionState().NegotiatedProtocol
	if proto == "" {
		proto = "http/1.1"
	}
	return uconn, proto, nil
}

func (p *proxyServer) serveH1ClientConn(conn net.Conn, host string, port int, pool *upstreamPool) {
	cr := &resetCountReader{r: conn}
	br := bufio.NewReaderSize(cr, 64*1024)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(ioTimeout))
		cr.n = 0
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		if cr.n > maxHeaderBytes {
			writeSimpleResponse(conn, 431, "Request Header Fields Too Large", "headers too large")
			return
		}
		_ = conn.SetReadDeadline(time.Time{})
		if req.Host == "" {
			req.Host = host
		}
		authority := req.Host
		if !strings.Contains(authority, ":") && port != 443 && port != 80 {
			authority = net.JoinHostPort(authority, strconv.Itoa(port))
		}
		body, err := readRequestBody(req)
		if err != nil {
			writeSimpleResponse(conn, 413, "Payload Too Large", err.Error())
			return
		}
		headers := requestHeadersFromHTTP(req)
		newHeaders := p.rewriteRequestHeaders(req.Method, "https", authority, req.URL.RequestURI(), headers)
		if pool != nil && pool.proto != "h2" {
			if up, _, ok := pool.take(); ok {
				wrote, err := p.streamH1Upstream(conn, up, req.Method, req.URL.RequestURI(), authority, newHeaders, body)
				if err != nil && !wrote {
					code, reason := gatewayError(err)
					writeSimpleResponse(conn, code, reason, err.Error())
				}
				return
			}
		}
		resp, err := p.forwardRequest(host, port, req.Method, req.URL.RequestURI(), authority, newHeaders, body, pool, false)
		if err != nil {
			code, reason := gatewayError(err)
			writeSimpleResponse(conn, code, reason, err.Error())
			return
		}
		if err := writeH1Response(conn, resp, req.Method == http.MethodHead); err != nil {
			return
		}
		if req.Close {
			return
		}
	}
}

// streamH1Upstream forwards one request over an HTTP/1.1 upstream connection
// and streams the response body to the client instead of buffering it.
func (p *proxyServer) streamH1Upstream(client net.Conn, up net.Conn, method, path, authority string, headers []headerPair, body []byte) (bool, error) {
	if path == "" {
		path = "/"
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", method, path)
	fmt.Fprintf(&b, "Host: %s\r\n", authority)
	for _, h := range headers {
		if h.Name == "host" || strings.HasPrefix(h.Name, ":") || h.Name == "content-length" {
			continue
		}
		fmt.Fprintf(&b, "%s: %s\r\n", http.CanonicalHeaderKey(h.Name), h.Value)
	}
	// The body is always forwarded framed by length; the client's
	// content-length/transfer-encoding (chunked) must never be reused.
	fmt.Fprintf(&b, "Content-Length: %d\r\n", len(body))
	fmt.Fprintf(&b, "Connection: close\r\n\r\n")
	if _, err := up.Write(b.Bytes()); err != nil {
		return false, err
	}
	if len(body) > 0 {
		if _, err := up.Write(body); err != nil {
			return false, err
		}
	}
	_ = up.SetReadDeadline(time.Now().Add(ioTimeout))
	req := &http.Request{Method: method, URL: &url.URL{Scheme: "https", Host: authority, Path: path}}
	resp, err := http.ReadResponse(bufio.NewReaderSize(up, 64*1024), req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	_ = up.SetReadDeadline(time.Time{})
	reason := strings.TrimSpace(strings.TrimPrefix(resp.Status, strconv.Itoa(resp.StatusCode)))
	if reason == "" {
		reason = http.StatusText(resp.StatusCode)
	}
	noBody := method == http.MethodHead || resp.StatusCode == 204 || resp.StatusCode == 304 || (resp.StatusCode >= 100 && resp.StatusCode < 200)
	hasCL := resp.ContentLength >= 0
	var out bytes.Buffer
	fmt.Fprintf(&out, "HTTP/1.1 %d %s\r\n", resp.StatusCode, reason)
	for k, vals := range resp.Header {
		lk := strings.ToLower(k)
		if hopByHop(lk) || lk == "alt-svc" || lk == "content-length" || lk == "transfer-encoding" {
			continue
		}
		for _, v := range vals {
			fmt.Fprintf(&out, "%s: %s\r\n", http.CanonicalHeaderKey(k), v)
		}
	}
	if hasCL {
		fmt.Fprintf(&out, "Content-Length: %d\r\n", resp.ContentLength)
	} else if !noBody {
		out.WriteString("Transfer-Encoding: chunked\r\n")
	}
	out.WriteString("Connection: close\r\n\r\n")
	if _, err := client.Write(out.Bytes()); err != nil {
		return true, err
	}
	if noBody {
		return true, nil
	}
	if hasCL {
		if resp.ContentLength == 0 {
			return true, nil
		}
		_, err := io.CopyN(client, resp.Body, resp.ContentLength)
		return true, err
	}
	buf := make([]byte, 64*1024)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := fmt.Fprintf(client, "%x\r\n", n); werr != nil {
				return true, werr
			}
			if _, werr := client.Write(buf[:n]); werr != nil {
				return true, werr
			}
			if _, werr := client.Write([]byte("\r\n")); werr != nil {
				return true, werr
			}
		}
		if rerr == io.EOF {
			_, werr := client.Write([]byte("0\r\n\r\n"))
			return true, werr
		}
		if rerr != nil {
			return true, rerr
		}
	}
}

type upstreamResponse struct {
	Status  int
	Reason  string
	Headers []headerPair
	Body    []byte
	Proto   string
}

func (p *proxyServer) forwardRequest(host string, port int, method, path, authority string, headers []headerPair, body []byte, pool *upstreamPool, forceH1 bool) (*upstreamResponse, error) {
	if pool != nil {
		if up, proto, ok := pool.take(); ok {
			if proto == "h2" && !forceH1 {
				return p.doH2Upstream(up, method, path, authority, headers, body)
			}
			return p.doH1Upstream(up, method, path, authority, headers, body, "https")
		}
	}
	up, proto, err := p.dialUpstreamTLS(context.Background(), host, port)
	if err != nil {
		return nil, err
	}
	if proto == "h2" && !forceH1 {
		resp, err := p.doH2Upstream(up, method, path, authority, headers, body)
		_ = up.Close()
		return resp, err
	}
	resp, err := p.doH1Upstream(up, method, path, authority, headers, body, "https")
	_ = up.Close()
	return resp, err
}

func (p *proxyServer) doH1Upstream(conn net.Conn, method, path, authority string, headers []headerPair, body []byte, scheme string) (*upstreamResponse, error) {
	if path == "" {
		path = "/"
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", method, path)
	fmt.Fprintf(&b, "Host: %s\r\n", authority)
	for _, h := range headers {
		if h.Name == "host" || strings.HasPrefix(h.Name, ":") || h.Name == "content-length" {
			continue
		}
		fmt.Fprintf(&b, "%s: %s\r\n", http.CanonicalHeaderKey(h.Name), h.Value)
	}
	// The body is always forwarded framed by length; the client's
	// content-length/transfer-encoding (chunked) must never be reused.
	fmt.Fprintf(&b, "Content-Length: %d\r\n", len(body))
	fmt.Fprintf(&b, "Connection: close\r\n\r\n")
	if _, err := conn.Write(b.Bytes()); err != nil {
		return nil, err
	}
	if len(body) > 0 {
		if _, err := conn.Write(body); err != nil {
			return nil, err
		}
	}
	_ = conn.SetReadDeadline(time.Now().Add(ioTimeout))
	req := &http.Request{Method: method, URL: &url.URL{Scheme: scheme, Host: authority, Path: path}}
	resp, err := http.ReadResponse(bufio.NewReaderSize(conn, 64*1024), req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBodyBytes {
		return nil, fmt.Errorf("response body too large")
	}
	out := &upstreamResponse{Status: resp.StatusCode, Reason: strings.TrimSpace(strings.TrimPrefix(resp.Status, strconv.Itoa(resp.StatusCode))), Body: data, Proto: "HTTP/1.1"}
	for k, vals := range resp.Header {
		lk := strings.ToLower(k)
		if hopByHop(lk) {
			continue
		}
		if lk == "alt-svc" {
			continue
		}
		if lk == "content-length" || lk == "transfer-encoding" {
			continue
		}
		for _, v := range vals {
			out.Headers = append(out.Headers, headerPair{Name: lk, Value: v})
		}
	}
	return out, nil
}

func writeH1Response(w io.Writer, resp *upstreamResponse, head bool) error {
	var b bytes.Buffer
	reason := resp.Reason
	if reason == "" {
		reason = http.StatusText(resp.Status)
	}
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", resp.Status, reason)
	for _, h := range resp.Headers {
		if h.Name == "content-length" || h.Name == "transfer-encoding" || h.Name == "connection" {
			continue
		}
		fmt.Fprintf(&b, "%s: %s\r\n", http.CanonicalHeaderKey(h.Name), h.Value)
	}
	fmt.Fprintf(&b, "Content-Length: %d\r\nConnection: keep-alive\r\n\r\n", len(resp.Body))
	if _, err := w.Write(b.Bytes()); err != nil {
		return err
	}
	if !head && len(resp.Body) > 0 {
		_, err := w.Write(resp.Body)
		return err
	}
	return nil
}

func hopByHop(name string) bool {
	switch name {
	case "connection", "proxy-connection", "keep-alive", "transfer-encoding", "upgrade", "proxy-authorization", "proxy-authenticate":
		return true
	}
	return false
}

func (p *proxyServer) rewriteRequestHeaders(method, scheme, authority, path string, in []headerPair) []headerPair {
	// Collect original headers (excluding rewritten/hop-by-hop).
	orig := make([]headerPair, 0, len(in)+8)
	origNames := make(map[string]bool)
	accept := ""
	for _, h := range in {
		name := strings.ToLower(h.Name)
		if strings.HasPrefix(name, ":") {
			continue
		}
		if hopByHop(name) {
			continue
		}
		if name == "accept" {
			if accept == "" {
				accept = h.Value
			}
			orig = append(orig, headerPair{Name: name, Value: h.Value})
			origNames[name] = true
			continue
		}
		if name == "user-agent" || name == "accept-language" || strings.HasPrefix(name, "sec-ch-ua") || name == "host" {
			continue
		}
		orig = append(orig, headerPair{Name: name, Value: h.Value})
		origNames[name] = true
	}
	// Build canonical rewritten set.
	set := map[string]string{}
	order := []string{}
	add := func(name, value string) {
		if value == "" {
			return
		}
		name = strings.ToLower(name)
		if _, ok := set[name]; !ok {
			order = append(order, name)
		}
		set[name] = value
	}
	add("user-agent", p.profile.Headers.UserAgent)
	if p.profile.Headers.AcceptLanguage != "" {
		add("accept-language", p.profile.Headers.AcceptLanguage)
	}
	if accept == "" {
		accept = p.profile.Headers.Accept
	}
	if accept != "" {
		add("accept", accept)
	}
	if p.profile.isChromium() {
		add("sec-ch-ua", p.profile.Headers.SecChUa)
		add("sec-ch-ua-mobile", p.profile.Headers.SecChUaMobile)
		add("sec-ch-ua-platform", p.profile.Headers.SecChUaPlatform)
		// High-entropy hints: only rewrite if the client sent the header and the profile has a value.
		for _, h := range in {
			name := strings.ToLower(h.Name)
			if !strings.HasPrefix(name, "sec-ch-ua-") {
				continue
			}
			var v string
			switch name {
			case "sec-ch-ua-platform-version":
				v = p.profile.Headers.SecChUaPlatformVersion
			case "sec-ch-ua-arch":
				v = p.profile.Headers.SecChUaArch
			case "sec-ch-ua-bitness":
				v = p.profile.Headers.SecChUaBitness
			case "sec-ch-ua-model":
				v = p.profile.Headers.SecChUaModel
			case "sec-ch-ua-full-version-list":
				v = p.profile.Headers.SecChUaFullVersionList
			case "sec-ch-ua-full-version":
				v = p.profile.Headers.SecChUaFullVersion
			}
			if v != "" {
				add(name, v)
			}
		}
	}
	// Build pseudo headers first in profile order.
	pseudoValues := map[string]string{
		":method":    method,
		":scheme":    scheme,
		":authority": authority,
		":path":      path,
	}
	out := make([]headerPair, 0, len(set)+len(orig)+4)
	seenPseudo := map[string]bool{}
	for _, name := range p.profile.HTTP2.PseudoHeaderOrder {
		if v, ok := pseudoValues[name]; ok {
			out = append(out, headerPair{Name: name, Value: v})
			seenPseudo[name] = true
		}
	}
	for _, name := range []string{":method", ":authority", ":scheme", ":path"} {
		if !seenPseudo[name] {
			out = append(out, headerPair{Name: name, Value: pseudoValues[name]})
		}
	}
	// Order regular headers by profile headerOrder, then remaining rewritten, then original leftovers.
	emitted := map[string]bool{}
	emit := func(name string) {
		if emitted[name] {
			return
		}
		if v, ok := set[name]; ok {
			out = append(out, headerPair{Name: name, Value: v})
			emitted[name] = true
		}
	}
	for _, name := range p.profile.HTTP2.HeaderOrder {
		emit(strings.ToLower(name))
	}
	for _, name := range order {
		emit(name)
	}
	// Remaining originals (preserve order and duplicates), skipping names we rewrote.
	for _, h := range orig {
		if _, rewritten := set[h.Name]; rewritten {
			continue
		}
		out = append(out, h)
	}
	return out
}
