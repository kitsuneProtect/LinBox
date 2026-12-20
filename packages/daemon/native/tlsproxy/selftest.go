package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

type recordConn struct {
	net.Conn
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *recordConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		c.buf.Write(p[:n])
		c.mu.Unlock()
	}
	return n, err
}

func (c *recordConn) snapshot() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.buf.Bytes()...)
}

type selfTestCapture struct {
	rawHello []byte
	plainH2  []byte
	headers  map[string][]string
	status   int
	body     string
}

func runSelfTest(profilePath string) error {
	profile, err := loadRuntimeProfile(profilePath)
	if err != nil {
		return err
	}
	log.SetOutput(io.Discard)
	tmpDir, err := os.MkdirTemp("", "sandbox-tls-selftest-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)
	ca, err := ensureCA(tmpDir, "selftest")
	if err != nil {
		return err
	}
	serverCert, err := makeSelfTestServerCert(ca)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	serverPort := ln.Addr().(*net.TCPAddr).Port
	captureCh := make(chan *selfTestCapture, 1)
	responseCh := make(chan struct{}, 1)
	var once sync.Once
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				defer raw.Close()
				rawRec := &recordConn{Conn: raw}
				tlsConn := tls.Server(rawRec, &tls.Config{
					Certificates: []tls.Certificate{serverCert},
					NextProtos:   []string{"h2", "http/1.1"},
					MinVersion:   tls.VersionTLS12,
				})
				if err := tlsConn.Handshake(); err != nil {
					return
				}
				rawHello := rawRec.snapshot()
				plainRec := &recordConn{Conn: tlsConn}
				var mu sync.Mutex
				var headers map[string][]string
				status := 0
				body := ""
				handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					headers = make(map[string][]string, len(r.Header))
					for k, v := range r.Header {
						headers[strings.ToLower(k)] = append([]string(nil), v...)
					}
					mu.Unlock()
					w.Header().Set("Content-Type", "text/plain")
					w.WriteHeader(200)
					_, _ = w.Write([]byte("SELFTEST_OK"))
					status = 200
					body = "SELFTEST_OK"
					select {
					case responseCh <- struct{}{}:
					default:
					}
				})
				http2Server := &http2.Server{}
				http2Server.ServeConn(plainRec, &http2.ServeConnOpts{Handler: handler})
				mu.Lock()
				cap := &selfTestCapture{rawHello: rawHello, plainH2: plainRec.snapshot(), headers: headers, status: status, body: body}
				mu.Unlock()
				once.Do(func() { captureCh <- cap })
			}(raw)
		}
	}()

	proxyPort, err := freeTCPPort()
	if err != nil {
		return err
	}
	cfg := &HelperConfig{
		CAFile:          filepath.Join(tmpDir, "ca.crt"),
		KeyFile:         filepath.Join(tmpDir, "ca.key"),
		Profile:         profile,
		ProxyListen:     fmt.Sprintf("127.0.0.1:%d", proxyPort),
		Mark:            0,
		ExtraRootCAFile: filepath.Join(tmpDir, "ca.crt"),
	}
	proxy, err := newProxy(cfg, ca)
	if err != nil {
		return err
	}
	if err := proxy.start(); err != nil {
		return err
	}
	defer proxy.close()

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.certPEM)
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", proxyPort))
	tr := &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		TLSClientConfig:   &tls.Config{RootCAs: pool, ServerName: "localhost"},
		ForceAttemptHTTP2: true,
	}
	client := &http.Client{Transport: tr, Timeout: 15 * time.Second}
	resp, err := client.Get(fmt.Sprintf("https://localhost:%d/selftest", serverPort))
	if err != nil {
		return fmt.Errorf("selftest request: %w", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	tr.CloseIdleConnections()
	select {
	case <-responseCh:
	case <-time.After(3 * time.Second):
	}
	proxy.close()
	var cap *selfTestCapture
	select {
	case cap = <-captureCh:
	case <-time.After(3 * time.Second):
		return fmt.Errorf("selftest: no capture received")
	}
	hello, err := parseClientHelloFull(cap.rawHello)
	if err != nil {
		return fmt.Errorf("parse ClientHello: %w", err)
	}
	ja3, ja3Hash, ja4 := computeJA3JA4(hello)
	h2 := parseCapturedH2(cap.plainH2)
	out := map[string]any{
		"ok":     resp.StatusCode == 200 && string(bodyBytes) == "SELFTEST_OK",
		"status": resp.StatusCode,
		"body":   string(bodyBytes),
		"clientHello": map[string]any{
			"ja3":        ja3,
			"ja3Hash":    ja3Hash,
			"ja4":        ja4,
			"ciphers":    hello.ciphers,
			"extensions": hello.extensionIDs,
			"groups":     hello.groups,
			"alpn":       hello.alpn,
			"sigalgs":    hello.sigalgs,
		},
		"http2":          h2,
		"requestHeaders": cap.headers,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

func freeTCPPort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

func makeSelfTestServerCert(ca *boxCA) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(0, 0, 30),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return tls.X509KeyPair(certPEM, keyPEM)
}

type parsedHello struct {
	legacyVersion uint16
	ciphers       []uint16
	extensionIDs  []uint16
	groups        []uint16
	ecpf          []uint8
	sigalgs       []uint16
	alpn          []string
	sni           string
	supportedVers []uint16
	ech           bool
}

func isGrease(v uint16) bool {
	return v&0x0f0f == 0x0a0a
}

func parseClientHelloFull(raw []byte) (*parsedHello, error) {
	var hs []byte
	p := 0
	for p+5 <= len(raw) {
		typ := raw[p]
		n := int(binary.BigEndian.Uint16(raw[p+3 : p+5]))
		if p+5+n > len(raw) {
			break
		}
		if typ == 0x16 {
			hs = append(hs, raw[p+5:p+5+n]...)
		}
		p += 5 + n
		if len(hs) >= 4 {
			need := 4 + int(hs[1])<<16 + int(hs[2])<<8 + int(hs[3])
			if len(hs) >= need {
				hs = hs[:need]
				break
			}
		}
	}
	if len(hs) < 4 || hs[0] != 1 {
		return nil, fmt.Errorf("not a ClientHello")
	}
	b := hs[4:]
	h := &parsedHello{}
	if len(b) < 34 {
		return nil, fmt.Errorf("short ClientHello")
	}
	h.legacyVersion = binary.BigEndian.Uint16(b[0:2])
	pos := 34
	if pos >= len(b) {
		return nil, fmt.Errorf("short session id")
	}
	pos += 1 + int(b[pos])
	if pos+2 > len(b) {
		return nil, fmt.Errorf("short ciphers")
	}
	csLen := int(binary.BigEndian.Uint16(b[pos : pos+2]))
	pos += 2
	if pos+csLen > len(b) {
		return nil, fmt.Errorf("short cipher list")
	}
	for i := 0; i < csLen; i += 2 {
		h.ciphers = append(h.ciphers, binary.BigEndian.Uint16(b[pos+i:pos+i+2]))
	}
	pos += csLen
	if pos >= len(b) {
		return nil, fmt.Errorf("short compression")
	}
	pos += 1 + int(b[pos])
	if pos+2 > len(b) {
		return h, nil
	}
	extLen := int(binary.BigEndian.Uint16(b[pos : pos+2]))
	pos += 2
	end := pos + extLen
	if end > len(b) {
		end = len(b)
	}
	for pos+4 <= end {
		typ := binary.BigEndian.Uint16(b[pos : pos+2])
		l := int(binary.BigEndian.Uint16(b[pos+2 : pos+4]))
		pos += 4
		if pos+l > end {
			break
		}
		ext := b[pos : pos+l]
		pos += l
		h.extensionIDs = append(h.extensionIDs, typ)
		switch typ {
		case 0:
			if len(ext) >= 5 {
				listLen := int(binary.BigEndian.Uint16(ext[0:2]))
				p2 := 2
				limit := 2 + listLen
				if limit > len(ext) {
					limit = len(ext)
				}
				for p2+3 <= limit {
					nt := ext[p2]
					nl := int(binary.BigEndian.Uint16(ext[p2+1 : p2+3]))
					p2 += 3
					if p2+nl > limit {
						break
					}
					if nt == 0 && h.sni == "" {
						h.sni = string(ext[p2 : p2+nl])
					}
					p2 += nl
				}
			}
		case 10:
			if len(ext) >= 2 {
				n := int(binary.BigEndian.Uint16(ext[0:2]))
				for i := 0; i+2 <= n && 2+i+2 <= len(ext); i += 2 {
					h.groups = append(h.groups, binary.BigEndian.Uint16(ext[2+i:4+i]))
				}
			}
		case 11:
			if len(ext) >= 1 {
				n := int(ext[0])
				if 1+n <= len(ext) {
					h.ecpf = append(h.ecpf, ext[1:1+n]...)
				}
			}
		case 13:
			if len(ext) >= 2 {
				n := int(binary.BigEndian.Uint16(ext[0:2]))
				for i := 0; i+2 <= n && 2+i+2 <= len(ext); i += 2 {
					h.sigalgs = append(h.sigalgs, binary.BigEndian.Uint16(ext[2+i:4+i]))
				}
			}
		case 16:
			p2 := 2
			for p2 < len(ext) {
				l2 := int(ext[p2])
				if p2+1+l2 > len(ext) {
					break
				}
				h.alpn = append(h.alpn, string(ext[p2+1:p2+1+l2]))
				p2 += 1 + l2
			}
		case 43:
			if len(ext) >= 1 {
				n := int(ext[0])
				for i := 1; i+2 <= 1+n && i+2 <= len(ext); i += 2 {
					h.supportedVers = append(h.supportedVers, binary.BigEndian.Uint16(ext[i:i+2]))
				}
			}
		case 0xfe0d:
			h.ech = true
		}
	}
	return h, nil
}

func computeJA3JA4(h *parsedHello) (string, string, string) {
	var ciphers []uint16
	for _, c := range h.ciphers {
		if !isGrease(c) {
			ciphers = append(ciphers, c)
		}
	}
	var exts []uint16
	for _, e := range h.extensionIDs {
		if !isGrease(e) {
			exts = append(exts, e)
		}
	}
	var groups []uint16
	for _, g := range h.groups {
		if !isGrease(g) {
			groups = append(groups, g)
		}
	}
	joinU16 := func(v []uint16) string {
		parts := make([]string, len(v))
		for i, x := range v {
			parts[i] = strconv.Itoa(int(x))
		}
		return strings.Join(parts, "-")
	}
	joinECPF := func(v []uint8) string {
		parts := make([]string, len(v))
		for i, x := range v {
			parts[i] = strconv.Itoa(int(x))
		}
		return strings.Join(parts, "-")
	}
	ja3 := fmt.Sprintf("%d,%s,%s,%s,%s", h.legacyVersion, joinU16(ciphers), joinU16(exts), joinU16(groups), joinECPF(h.ecpf))
	ja3Hash := md5Hex(ja3)
	// JA4
	version := "12"
	for _, v := range h.supportedVers {
		if v == 0x0304 {
			version = "13"
			break
		}
	}
	sni := "i"
	if h.sni != "" {
		sni = "d"
	}
	alpn := "00"
	if len(h.alpn) > 0 && len(h.alpn[0]) > 0 {
		s := h.alpn[0]
		if len(s) == 1 {
			alpn = s + s
		} else {
			alpn = string(s[0]) + string(s[len(s)-1])
		}
	}
	ja4a := fmt.Sprintf("t%s%s%02d%02d%s", version, sni, len(ciphers), len(exts), alpn)
	csSorted := append([]uint16(nil), ciphers...)
	sort.Slice(csSorted, func(i, j int) bool { return csSorted[i] < csSorted[j] })
	csParts := make([]string, len(csSorted))
	for i, c := range csSorted {
		csParts[i] = fmt.Sprintf("%04x", c)
	}
	bSum := sha256.Sum256([]byte(strings.Join(csParts, ",")))
	ja4b := hex.EncodeToString(bSum[:])[:12]
	var extFiltered []uint16
	for _, e := range exts {
		if e == 0 || e == 16 {
			continue
		}
		extFiltered = append(extFiltered, e)
	}
	sort.Slice(extFiltered, func(i, j int) bool { return extFiltered[i] < extFiltered[j] })
	extParts := make([]string, len(extFiltered))
	for i, e := range extFiltered {
		extParts[i] = fmt.Sprintf("%04x", e)
	}
	sigParts := make([]string, len(h.sigalgs))
	for i, s := range h.sigalgs {
		sigParts[i] = fmt.Sprintf("%04x", s)
	}
	cSum := sha256.Sum256([]byte(strings.Join(extParts, ",") + "_" + strings.Join(sigParts, ",")))
	ja4c := hex.EncodeToString(cSum[:])[:12]
	return ja3, ja3Hash, ja4a + "_" + ja4b + "_" + ja4c
}

func md5Hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

func parseCapturedH2(raw []byte) map[string]any {
	out := map[string]any{}
	if bytes.HasPrefix(raw, []byte(h2ClientPreface)) {
		raw = raw[len(h2ClientPreface):]
	}
	var settings []map[string]any
	var priorities []map[string]any
	var headers []map[string]string
	windowUpdate := uint32(0)
	dec := hpack.NewDecoder(65536, nil)
	var pendingBlock []byte
	var pendingStream uint32
	var pendingEndStream bool
	for len(raw) >= 9 {
		length := int(raw[0])<<16 | int(raw[1])<<8 | int(raw[2])
		if len(raw) < 9+length {
			break
		}
		typ := raw[3]
		flags := raw[4]
		stream := binary.BigEndian.Uint32(raw[5:9]) & 0x7fffffff
		payload := raw[9 : 9+length]
		raw = raw[9+length:]
		switch typ {
		case h2FrameSettings:
			if flags&h2FlagAck == 0 {
				for i := 0; i+6 <= len(payload); i += 6 {
					settings = append(settings, map[string]any{
						"id":    binary.BigEndian.Uint16(payload[i : i+2]),
						"value": binary.BigEndian.Uint32(payload[i+2 : i+6]),
					})
				}
			}
		case h2FrameWindowUpdate:
			if stream == 0 && len(payload) >= 4 && windowUpdate == 0 {
				windowUpdate = binary.BigEndian.Uint32(payload[:4]) & 0x7fffffff
			}
		case h2FramePriority:
			if len(payload) >= 5 {
				d := binary.BigEndian.Uint32(payload[:4])
				priorities = append(priorities, map[string]any{
					"stream":     stream,
					"dependency": d & 0x7fffffff,
					"exclusive":  d&0x80000000 != 0,
					"weight":     payload[4],
				})
			}
		case h2FrameHeaders:
			if stream != 1 {
				continue
			}
			data := payload
			if flags&h2FlagPadded != 0 && len(data) > 0 {
				pad := int(data[0])
				if 1+pad <= len(data) {
					data = data[1 : len(data)-pad]
				}
			}
			if flags&h2FlagPriority != 0 && len(data) >= 5 {
				data = data[5:]
			}
			pendingBlock = append(pendingBlock[:0], data...)
			pendingStream = stream
			pendingEndStream = flags&h2FlagEndStream != 0
			if flags&h2FlagEndHeaders != 0 {
				if fields, err := dec.DecodeFull(pendingBlock); err == nil {
					for _, f := range fields {
						headers = append(headers, map[string]string{"name": f.Name, "value": f.Value})
					}
				}
				pendingBlock = nil
			}
		case h2FrameContinuation:
			if stream == pendingStream && len(pendingBlock) > 0 {
				pendingBlock = append(pendingBlock, payload...)
				if flags&h2FlagEndHeaders != 0 {
					if fields, err := dec.DecodeFull(pendingBlock); err == nil {
						for _, f := range fields {
							headers = append(headers, map[string]string{"name": f.Name, "value": f.Value})
						}
					}
					pendingBlock = nil
				}
			}
		}
		_ = pendingEndStream
	}
	if settings == nil {
		settings = []map[string]any{}
	}
	if priorities == nil {
		priorities = []map[string]any{}
	}
	if headers == nil {
		headers = []map[string]string{}
	}
	out["settings"] = settings
	out["windowUpdate"] = windowUpdate
	out["priorities"] = priorities
	out["headers"] = headers
	return out
}
