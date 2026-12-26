package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2/hpack"
)

var debugH2 = os.Getenv("SANDBOX_TLS_DEBUG_H2") != ""

const (
	h2FrameData         = 0x0
	h2FrameHeaders      = 0x1
	h2FramePriority     = 0x2
	h2FrameRSTStream    = 0x3
	h2FrameSettings     = 0x4
	h2FramePushPromise  = 0x5
	h2FramePing         = 0x6
	h2FrameGoAway       = 0x7
	h2FrameWindowUpdate = 0x8
	h2FrameContinuation = 0x9
	h2FlagEndStream     = 0x1
	h2FlagAck           = 0x1
	h2FlagEndHeaders    = 0x4
	h2FlagPadded        = 0x8
	h2FlagPriority      = 0x20
	h2ClientPreface     = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
)

type h2Frame struct {
	typ    uint8
	flags  uint8
	stream uint32
	data   []byte
}

func readH2Frame(r io.Reader) (*h2Frame, error) {
	var hdr [9]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	length := int(hdr[0])<<16 | int(hdr[1])<<8 | int(hdr[2])
	if debugH2 {
		log.Printf("raw frame hdr type=%d flags=%d stream=%d len=%d", hdr[3], hdr[4], binary.BigEndian.Uint32(hdr[5:9])&0x7fffffff, length)
	}
	if length > 16*1024*1024 {
		return nil, fmt.Errorf("frame too large: %d", length)
	}
	f := &h2Frame{
		typ:    hdr[3],
		flags:  hdr[4],
		stream: binary.BigEndian.Uint32(hdr[5:9]) & 0x7fffffff,
	}
	if length > 0 {
		f.data = make([]byte, length)
		if _, err := io.ReadFull(r, f.data); err != nil {
			return nil, err
		}
	}
	return f, nil
}

func encodeH2Frame(typ, flags uint8, stream uint32, payload []byte) []byte {
	out := make([]byte, 9+len(payload))
	n := len(payload)
	out[0] = byte(n >> 16)
	out[1] = byte(n >> 8)
	out[2] = byte(n)
	out[3] = typ
	out[4] = flags
	binary.BigEndian.PutUint32(out[5:9], stream&0x7fffffff)
	copy(out[9:], payload)
	return out
}

func writeH2Frame(w io.Writer, typ, flags uint8, stream uint32, payload []byte) error {
	frame := encodeH2Frame(typ, flags, stream, payload)
	if debugH2 && typ != h2FrameData {
		log.Printf("write frame type=%d flags=%d stream=%d len=%d hex=%x", typ, flags, stream, len(payload), payload)
	}
	_, err := w.Write(frame)
	return err
}

func settingsPayload(settings []RuntimeHTTP2Setting) []byte {
	buf := make([]byte, 0, len(settings)*6)
	for _, s := range settings {
		var b [6]byte
		binary.BigEndian.PutUint16(b[0:2], s.ID)
		binary.BigEndian.PutUint32(b[2:6], s.Value)
		buf = append(buf, b[:]...)
	}
	return buf
}

func windowUpdatePayload(inc uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], inc&0x7fffffff)
	return b[:]
}

func priorityPayload(dep uint32, weight uint8, exclusive bool) []byte {
	var b [5]byte
	d := dep & 0x7fffffff
	if exclusive {
		d |= 0x80000000
	}
	binary.BigEndian.PutUint32(b[0:4], d)
	b[4] = weight
	return b[:]
}

func stripH2Padding(f *h2Frame) []byte {
	data := f.data
	if f.flags&h2FlagPadded != 0 && len(data) > 0 {
		pad := int(data[0])
		if 1+pad <= len(data) {
			data = data[1 : len(data)-pad]
		}
	}
	return data
}

func h2HeaderBlock(f *h2Frame) ([]byte, error) {
	data := f.data
	if f.flags&h2FlagPadded != 0 && len(data) > 0 {
		pad := int(data[0])
		if 1+pad > len(data) {
			return nil, errors.New("invalid padded HEADERS")
		}
		data = data[1 : len(data)-pad]
	}
	if f.flags&h2FlagPriority != 0 {
		if len(data) < 5 {
			return nil, errors.New("short HEADERS priority")
		}
		data = data[5:]
	}
	return data, nil
}

func writeH2Settings(w io.Writer, settings []RuntimeHTTP2Setting) error {
	return writeH2Frame(w, h2FrameSettings, 0, 0, settingsPayload(settings))
}

func writeH2Ack(w io.Writer) error {
	return writeH2Frame(w, h2FrameSettings, h2FlagAck, 0, nil)
}

func writeH2Priority(w io.Writer, pr RuntimeHTTP2Priority) error {
	return writeH2Frame(w, h2FramePriority, 0, pr.Stream, priorityPayload(pr.Dependency, pr.Weight, pr.Exclusive))
}

func encodeH2Headers(fields []headerPair, tableSize uint32) ([]byte, error) {
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	if tableSize > 0 && tableSize != 4096 {
		enc.SetMaxDynamicTableSize(tableSize)
	}
	for _, h := range fields {
		if err := enc.WriteField(hpack.HeaderField{Name: strings.ToLower(h.Name), Value: h.Value}); err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}

func decodeH2Headers(dec *hpack.Decoder, block []byte) ([]headerPair, error) {
	fields, err := dec.DecodeFull(block)
	if err != nil {
		return nil, err
	}
	out := make([]headerPair, 0, len(fields))
	for _, f := range fields {
		out = append(out, headerPair{Name: strings.ToLower(f.Name), Value: f.Value})
	}
	return out, nil
}

// ---------------- upstream h2 client ----------------

func (p *proxyServer) doH2Upstream(conn net.Conn, method, path, authority string, headers []headerPair, body []byte) (*upstreamResponse, error) {
	_ = conn.SetDeadline(time.Now().Add(ioTimeout))
	// Request headers are already ordered by rewriteRequestHeaders (pseudo first).
	block, err := encodeH2Headers(headers, 4096)
	if err != nil {
		return nil, err
	}
	flags := uint8(h2FlagEndHeaders)
	if len(body) == 0 {
		flags |= h2FlagEndStream
	}
	var initBuf bytes.Buffer
	initBuf.WriteString(h2ClientPreface)
	initBuf.Write(encodeH2Frame(h2FrameSettings, 0, 0, settingsPayload(p.profile.HTTP2.Settings)))
	if p.profile.HTTP2.WindowUpdate > 0 {
		initBuf.Write(encodeH2Frame(h2FrameWindowUpdate, 0, 0, windowUpdatePayload(p.profile.HTTP2.WindowUpdate)))
	} else {
		// Enlarge the connection receive window so a slow-window profile
		// cannot stall responses larger than the default 64 KiB.
		initBuf.Write(encodeH2Frame(h2FrameWindowUpdate, 0, 0, windowUpdatePayload(1 << 20)))
	}
	for _, pr := range p.profile.HTTP2.Priorities {
		initBuf.Write(encodeH2Frame(h2FramePriority, 0, pr.Stream, priorityPayload(pr.Dependency, pr.Weight, pr.Exclusive)))
	}
	initBuf.Write(encodeH2Frame(h2FrameHeaders, flags, 1, block))
	if _, err := conn.Write(initBuf.Bytes()); err != nil {
		return nil, err
	}
	if debugH2 {
		log.Printf("h2 upstream sent HEADERS stream=1 flags=%d len=%d headers=%v", flags, len(block), headers)
	}
	dec := hpack.NewDecoder(65536, nil)
	reader := bufio.NewReaderSize(conn, 64*1024)
	// Frames received while the request body is being sent (early responses,
	// GOAWAY, ...) are deferred and processed by the response loop below.
	var deferred []*h2Frame
	if len(body) > 0 {
		df, err := p.sendH2RequestBody(conn, reader, body)
		deferred = df
		if err != nil {
			return nil, err
		}
	}
	resp := &upstreamResponse{Status: 200, Proto: "HTTP/2"}
	var respBody bytes.Buffer
	headersDone := false
	sawEndStream := false
	done := false
	var pendingHeaderBlock []byte
	windowBatch := 1 << 20
	hasInitialWindow := false
	for _, st := range p.profile.HTTP2.Settings {
		if st.ID == 4 && st.Value > 0 {
			hasInitialWindow = true
			if int(st.Value/2) < windowBatch {
				windowBatch = int(st.Value / 2)
			}
		}
	}
	if !hasInitialWindow {
		windowBatch = 32 * 1024
	}
	if windowBatch < 16*1024 {
		windowBatch = 16 * 1024
	}
	pendingWindow := 0
	headerBlockOpen := false
	headerStream := uint32(0)
	headerEndStream := false
	headerPriority := false
	headerPadded := false
	for !done {
		var f *h2Frame
		if len(deferred) > 0 {
			f = deferred[0]
			deferred = deferred[1:]
		} else {
			var err error
			f, err = readH2Frame(reader)
			if err != nil {
				if errors.Is(err, io.EOF) && headersDone && sawEndStream {
					break
				}
				return nil, err
			}
		}
		if f == nil {
			continue
		}
		if debugH2 {
			log.Printf("h2 upstream recv type=%d flags=%d stream=%d len=%d", f.typ, f.flags, f.stream, len(f.data))
		}
		switch f.typ {
		case h2FrameSettings:
			if f.flags&h2FlagAck == 0 {
				if err := writeH2Ack(conn); err != nil {
					if debugH2 {
						log.Printf("h2 ack write err: %v", err)
					}
					return nil, err
				}
				if debugH2 {
					log.Printf("h2 upstream sent SETTINGS ACK")
				}
			}
		case h2FramePing:
			if f.flags&h2FlagAck == 0 {
				_ = writeH2Frame(conn, h2FramePing, h2FlagAck, 0, f.data)
			}
		case h2FrameWindowUpdate:
			// Response body is buffered; we do not need to enforce flow control on receive.
		case h2FrameHeaders:
			if f.stream != 1 {
				continue
			}
			part, err := h2HeaderBlock(f)
			if err != nil {
				return nil, err
			}
			pendingHeaderBlock = append(pendingHeaderBlock[:0], part...)
			headerBlockOpen = f.flags&h2FlagEndHeaders == 0
			headerEndStream = f.flags&h2FlagEndStream != 0
			headerStream = f.stream
			headerPriority = f.flags&h2FlagPriority != 0
			headerPadded = f.flags&h2FlagPadded != 0
			_ = headerPriority
			_ = headerPadded
			if !headerBlockOpen {
				fields, err := decodeH2Headers(dec, pendingHeaderBlock)
				if err != nil {
					return nil, err
				}
				status := 0
				info := false
				var hdrs []headerPair
				for _, h := range fields {
					if h.Name == ":status" {
						status, _ = strconv.Atoi(h.Value)
						continue
					}
					if strings.HasPrefix(h.Name, ":") {
						continue
					}
					if hopByHop(h.Name) || h.Name == "alt-svc" {
						continue
					}
					hdrs = append(hdrs, h)
				}
				if status >= 100 && status < 200 {
					info = true
				}
				if debugH2 {
					log.Printf("h2 upstream response status=%d info=%v endStream=%v headers=%v", status, info, headerEndStream, hdrs)
				}
				if !info {
					resp.Status = status
					resp.Headers = hdrs
					headersDone = true
				}
				if headerEndStream {
					sawEndStream = true
					done = true
				}
			}
		case h2FrameContinuation:
			if headerBlockOpen && f.stream == headerStream {
				pendingHeaderBlock = append(pendingHeaderBlock, f.data...)
				if f.flags&h2FlagEndHeaders != 0 {
					headerBlockOpen = false
					fields, err := decodeH2Headers(dec, pendingHeaderBlock)
					if err != nil {
						return nil, err
					}
					status := 0
					var hdrs []headerPair
					for _, h := range fields {
						if h.Name == ":status" {
							status, _ = strconv.Atoi(h.Value)
							continue
						}
						if strings.HasPrefix(h.Name, ":") || hopByHop(h.Name) || h.Name == "alt-svc" {
							continue
						}
						hdrs = append(hdrs, h)
					}
					if status >= 100 && status < 200 {
						if headerEndStream {
							sawEndStream = true
							done = true
						}
					} else {
						resp.Status = status
						resp.Headers = hdrs
						headersDone = true
						if headerEndStream {
							sawEndStream = true
							done = true
						}
					}
				}
			}
		case h2FrameData:
			if f.stream != 1 {
				continue
			}
			payload := stripH2Padding(f)
			if len(payload) > 0 {
				if respBody.Len()+len(payload) > maxBodyBytes {
					return nil, errors.New("upstream response body too large")
				}
				respBody.Write(payload)
				// Replenish both stream and connection receive windows.
				pendingWindow += len(payload)
				if pendingWindow >= windowBatch {
					inc := uint32(pendingWindow)
					if e := writeH2Frame(conn, h2FrameWindowUpdate, 0, 0, windowUpdatePayload(inc)); e != nil && debugH2 {
						log.Printf("h2 wu conn err: %v", e)
					}
					if e := writeH2Frame(conn, h2FrameWindowUpdate, 0, 1, windowUpdatePayload(inc)); e != nil && debugH2 {
						log.Printf("h2 wu stream err: %v", e)
					}
					if debugH2 {
						log.Printf("h2 upstream sent WINDOW_UPDATE %d", inc)
					}
					pendingWindow = 0
				}
			}
			if f.flags&h2FlagEndStream != 0 {
				sawEndStream = true
				done = true
			}
		case h2FrameRSTStream:
			if f.stream == 1 {
				code := uint32(0)
				if len(f.data) >= 4 {
					code = binary.BigEndian.Uint32(f.data[:4])
				}
				if debugH2 {
					log.Printf("upstream RST_STREAM code=%d payload=%x", code, f.data)
				}
				return nil, fmt.Errorf("upstream RST_STREAM (code %d)", code)
			}
		case h2FrameGoAway:
			if debugH2 {
				log.Printf("upstream GOAWAY payload=%x", f.data)
			}
			if !sawEndStream {
				return nil, errors.New("upstream GOAWAY before response completed")
			}
			done = true
		case h2FramePushPromise:
			// We disable push, but reject any promised stream defensively.
			if len(f.data) >= 4 {
				promised := binary.BigEndian.Uint32(f.data[:4]) & 0x7fffffff
				_ = writeH2Frame(conn, h2FrameRSTStream, 0, promised, []byte{0, 0, 0, 0x8})
			}
		}
	}
	if !headersDone {
		return nil, errors.New("upstream response missing HEADERS")
	}
	if resp.Status == 0 {
		resp.Status = 200
	}
	resp.Body = respBody.Bytes()
	_ = conn.SetDeadline(time.Time{})
	return resp, nil
}

// sendH2RequestBody writes the request body while respecting the peer's
// stream/connection flow-control windows. It drains SETTINGS/WINDOW_UPDATE/
// PING frames as needed; response frames (HEADERS/DATA/GOAWAY/...) that arrive
// in the meantime are returned so the caller can process them afterwards.
func (p *proxyServer) sendH2RequestBody(conn net.Conn, reader *bufio.Reader, body []byte) ([]*h2Frame, error) {
	var deferred []*h2Frame
	peerInitial := int64(65535)
	streamWindow := int64(65535)
	connWindow := int64(65535)
	maxFrame := int64(16384)
	off := 0
	trySend := func() (bool, error) {
		for off < len(body) {
			n := len(body) - off
			if int64(n) > maxFrame {
				n = int(maxFrame)
			}
			avail := streamWindow
			if connWindow < avail {
				avail = connWindow
			}
			if avail <= 0 {
				return false, nil
			}
			if int64(n) > avail {
				n = int(avail)
			}
			flags := uint8(0)
			if off+n >= len(body) {
				flags = h2FlagEndStream
			}
			if err := writeH2Frame(conn, h2FrameData, flags, 1, body[off:off+n]); err != nil {
				return false, err
			}
			streamWindow -= int64(n)
			connWindow -= int64(n)
			off += n
		}
		return true, nil
	}
	for {
		sent, err := trySend()
		if err != nil {
			return deferred, err
		}
		if sent {
			return deferred, nil
		}
		f, err := readH2Frame(reader)
		if err != nil {
			return deferred, err
		}
		switch f.typ {
		case h2FrameSettings:
			if f.flags&h2FlagAck == 0 {
				if err := writeH2Ack(conn); err != nil {
					return deferred, err
				}
				for i := 0; i+6 <= len(f.data); i += 6 {
					id := binary.BigEndian.Uint16(f.data[i : i+2])
					val := int64(binary.BigEndian.Uint32(f.data[i+2 : i+6]))
					switch id {
					case 4:
						// SETTINGS_INITIAL_WINDOW_SIZE replaces the stream
						// initial window (delta applies to stream 1).
						streamWindow += val - peerInitial
						peerInitial = val
					case 5:
						if val >= 16384 && val <= 16777215 {
							maxFrame = val
						}
					}
				}
			}
		case h2FramePing:
			if f.flags&h2FlagAck == 0 {
				_ = writeH2Frame(conn, h2FramePing, h2FlagAck, 0, f.data)
			}
		case h2FrameWindowUpdate:
			if len(f.data) >= 4 {
				inc := int64(binary.BigEndian.Uint32(f.data[:4]) & 0x7fffffff)
				if inc > 0 {
					if f.stream == 0 {
						connWindow += inc
					} else if f.stream == 1 {
						streamWindow += inc
					}
				}
			}
		case h2FrameHeaders, h2FrameContinuation, h2FrameData, h2FrameRSTStream, h2FrameGoAway, h2FramePushPromise:
			deferred = append(deferred, f)
			if f.typ == h2FrameGoAway {
				return deferred, nil
			}
			if f.typ == h2FrameHeaders && f.stream == 1 && f.flags&h2FlagEndStream != 0 {
				// Upstream answered before consuming the whole body (e.g. 413).
				return deferred, nil
			}
		default:
			// Unknown frame types are ignored (we advertised no extensions).
		}
	}
}

// ---------------- server h2 (browser -> helper) ----------------

type flowWindow struct {
	mu     sync.Mutex
	cond   *sync.Cond
	n      int64
	closed bool
}

func newFlowWindow(n int64) *flowWindow {
	w := &flowWindow{n: n}
	w.cond = sync.NewCond(&w.mu)
	return w
}

func (w *flowWindow) add(n int64) {
	w.mu.Lock()
	w.n += n
	w.cond.Broadcast()
	w.mu.Unlock()
}

func (w *flowWindow) consume(n int64) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	for w.n < n {
		if w.closed {
			return false
		}
		w.cond.Wait()
	}
	w.n -= n
	return true
}

func (w *flowWindow) close() {
	w.mu.Lock()
	w.closed = true
	w.cond.Broadcast()
	w.mu.Unlock()
}

type h2Stream struct {
	id         uint32
	headers    []headerPair
	body       bytes.Buffer
	endStream  bool
	processed  bool
	reset      bool
	mu         sync.Mutex
	sendWindow *flowWindow
}

type h2ServerConn struct {
	proxy        *proxyServer
	conn         net.Conn
	host         string
	port         int
	pool         *upstreamPool
	writeMu      sync.Mutex
	decoder      *hpack.Decoder
	mu           sync.Mutex
	streams      map[uint32]*h2Stream
	connWindow   *flowWindow
	peerInitial  int64
	peerMaxFrame int
	closed       bool
}

func (p *proxyServer) serveH2ClientConn(conn net.Conn, host string, port int, pool *upstreamPool) {
	_ = conn.SetReadDeadline(time.Now().Add(handshakeTimeout))
	preface := make([]byte, len(h2ClientPreface))
	if _, err := io.ReadFull(conn, preface); err != nil || string(preface) != h2ClientPreface {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	sc := &h2ServerConn{
		proxy:        p,
		conn:         conn,
		host:         host,
		port:         port,
		pool:         pool,
		decoder:      hpack.NewDecoder(65536, nil),
		streams:      make(map[uint32]*h2Stream),
		connWindow:   newFlowWindow(65535),
		peerInitial:  65535,
		peerMaxFrame: 16384,
	}
	// Advertise generous receive windows; client->server uploads are buffered in memory.
	serverSettings := []RuntimeHTTP2Setting{
		{ID: 1, Value: 4096},
		{ID: 3, Value: 128},
		{ID: 4, Value: 16 * 1024 * 1024},
		{ID: 5, Value: 16384},
		{ID: 6, Value: 262144},
	}
	sc.writeMu.Lock()
	err := writeH2Settings(conn, serverSettings)
	sc.writeMu.Unlock()
	if err != nil {
		return
	}
	defer func() {
		sc.mu.Lock()
		sc.closed = true
		sc.mu.Unlock()
		sc.connWindow.close()
		for _, st := range sc.streams {
			st.sendWindow.close()
		}
	}()
	var pendingBlock []byte
	var pendingStream uint32
	var pendingEndStream bool
	var pendingOpen bool
	for {
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Minute))
		f, err := readH2Frame(conn)
		if err != nil {
			return
		}
		switch f.typ {
		case h2FrameSettings:
			if f.flags&h2FlagAck == 0 {
				sc.writeMu.Lock()
				_ = writeH2Ack(conn)
				sc.writeMu.Unlock()
				sc.applySettings(f.data)
			}
		case h2FramePing:
			if f.flags&h2FlagAck == 0 {
				sc.writeMu.Lock()
				_ = writeH2Frame(conn, h2FramePing, h2FlagAck, 0, f.data)
				sc.writeMu.Unlock()
			}
		case h2FrameWindowUpdate:
			if len(f.data) >= 4 {
				inc := int64(binary.BigEndian.Uint32(f.data[:4]) & 0x7fffffff)
				if inc > 0 {
					if f.stream == 0 {
						sc.connWindow.add(inc)
					} else {
						sc.mu.Lock()
						st := sc.streams[f.stream]
						sc.mu.Unlock()
						if st != nil {
							st.sendWindow.add(inc)
						}
					}
				}
			}
		case h2FramePriority:
			// ignore
		case h2FrameHeaders:
			part, err := h2HeaderBlock(f)
			if err != nil {
				return
			}
			pendingBlock = append(pendingBlock[:0], part...)
			pendingStream = f.stream
			pendingEndStream = f.flags&h2FlagEndStream != 0
			pendingOpen = f.flags&h2FlagEndHeaders == 0
			if !pendingOpen {
				sc.handleHeaderBlock(pendingStream, pendingBlock, pendingEndStream)
			}
		case h2FrameContinuation:
			if pendingOpen && f.stream == pendingStream {
				pendingBlock = append(pendingBlock, f.data...)
				if f.flags&h2FlagEndHeaders != 0 {
					pendingOpen = false
					sc.handleHeaderBlock(pendingStream, pendingBlock, pendingEndStream)
				}
			}
		case h2FrameData:
			payload := stripH2Padding(f)
			if len(payload) > 0 {
				// The connection-level receive window must be replenished for
				// every DATA frame, even for unknown/reset streams (RFC 7540 §6.9).
				sc.writeMu.Lock()
				_ = writeH2Frame(conn, h2FrameWindowUpdate, 0, 0, windowUpdatePayload(uint32(len(payload))))
				sc.writeMu.Unlock()
			}
			sc.mu.Lock()
			st := sc.streams[f.stream]
			sc.mu.Unlock()
			if st == nil {
				continue
			}
			if len(payload) > 0 {
				st.mu.Lock()
				if st.body.Len()+len(payload) > maxBodyBytes {
					st.mu.Unlock()
					sc.resetStream(st.id, 0xd) // ENHANCE_YOUR_CALM
					continue
				}
				st.body.Write(payload)
				st.mu.Unlock()
				sc.writeMu.Lock()
				_ = writeH2Frame(conn, h2FrameWindowUpdate, 0, st.id, windowUpdatePayload(uint32(len(payload))))
				sc.writeMu.Unlock()
			}
			if f.flags&h2FlagEndStream != 0 {
				sc.finishStream(st)
			}
		case h2FrameRSTStream:
			sc.mu.Lock()
			st := sc.streams[f.stream]
			sc.mu.Unlock()
			if st != nil {
				sc.abortStream(st)
			}
		case h2FrameGoAway:
			return
		case h2FramePushPromise:
			// clients must not push
			sc.resetStream(f.stream, 0x1)
		}
	}
}

const (
	// Maximum number of simultaneously open client streams; matches the
	// SETTINGS_MAX_CONCURRENT_STREAMS value advertised in serverSettings.
	h2MaxConcurrentStreams = 128
)

func (sc *h2ServerConn) applySettings(data []byte) {
	for i := 0; i+6 <= len(data); i += 6 {
		id := binary.BigEndian.Uint16(data[i : i+2])
		val := binary.BigEndian.Uint32(data[i+2 : i+6])
		switch id {
		case 4:
			newInit := int64(val)
			sc.mu.Lock()
			delta := newInit - sc.peerInitial
			sc.peerInitial = newInit
			for _, st := range sc.streams {
				st.sendWindow.add(delta)
			}
			sc.mu.Unlock()
		case 5:
			if val >= 16384 && val <= 16777215 {
				sc.mu.Lock()
				sc.peerMaxFrame = int(val)
				sc.mu.Unlock()
			}
		}
	}
}

func (sc *h2ServerConn) resetStream(id uint32, code uint32) {
	sc.mu.Lock()
	st := sc.streams[id]
	sc.mu.Unlock()
	if st != nil {
		sc.abortStream(st)
	}
	var p [4]byte
	binary.BigEndian.PutUint32(p[:], code)
	sc.writeMu.Lock()
	_ = writeH2Frame(sc.conn, h2FrameRSTStream, 0, id, p[:])
	sc.writeMu.Unlock()
}

// abortStream marks the stream cancelled and wakes any sender blocked on the
// flow-control windows so in-flight work stops promptly.
func (sc *h2ServerConn) abortStream(st *h2Stream) {
	st.mu.Lock()
	st.reset = true
	st.mu.Unlock()
	st.sendWindow.close()
}

func (sc *h2ServerConn) handleHeaderBlock(stream uint32, block []byte, endStream bool) {
	fields, err := decodeH2Headers(sc.decoder, block)
	if err != nil {
		log.Printf("h2 decode headers stream %d: %v", stream, err)
		sc.resetStream(stream, 0x1)
		return
	}
	sc.mu.Lock()
	pi := sc.peerInitial
	open := len(sc.streams)
	sc.mu.Unlock()
	if open >= h2MaxConcurrentStreams {
		sc.resetStream(stream, 0x7) // REFUSED_STREAM
		return
	}
	st := &h2Stream{id: stream, headers: fields, sendWindow: newFlowWindow(pi)}
	sc.mu.Lock()
	sc.streams[stream] = st
	sc.mu.Unlock()
	if endStream {
		sc.finishStream(st)
	}
}

func (sc *h2ServerConn) finishStream(st *h2Stream) {
	st.mu.Lock()
	if st.processed || st.reset {
		st.mu.Unlock()
		return
	}
	st.processed = true
	body := append([]byte(nil), st.body.Bytes()...)
	st.mu.Unlock()
	go func() {
		sc.processStream(st, body)
		// Release the retained request headers/body once the response has
		// been sent; late frames for this id degrade to the unknown-stream path.
		sc.mu.Lock()
		if sc.streams[st.id] == st {
			delete(sc.streams, st.id)
		}
		sc.mu.Unlock()
	}()
}

func (sc *h2ServerConn) processStream(st *h2Stream, body []byte) {
	st.mu.Lock()
	rst := st.reset
	st.mu.Unlock()
	if rst {
		return
	}
	method, path, authority, scheme := "", "/", sc.host, "https"
	for _, h := range st.headers {
		switch h.Name {
		case ":method":
			method = h.Value
		case ":path":
			path = h.Value
		case ":authority":
			authority = h.Value
		case ":scheme":
			scheme = h.Value
		}
	}
	// Pseudo-header values are interpolated into the HTTP/1 request line and
	// Host header downstream; reject control characters and spaces outright.
	if strings.ContainsAny(method, " \r\n\x00") || strings.ContainsAny(path, " \r\n\x00") ||
		strings.ContainsAny(authority, " \r\n\x00") || strings.ContainsAny(scheme, " \r\n\x00") {
		sc.resetStream(st.id, 0x1)
		return
	}
	if method == "" {
		sc.resetStream(st.id, 0x1)
		return
	}
	if method == http.MethodConnect {
		sc.sendH2Error(st.id, 501, "CONNECT not supported")
		return
	}
	targetHost := authority
	targetPort := sc.port
	if h, ps, err := net.SplitHostPort(authority); err == nil {
		targetHost = h
		if n, _ := strconv.Atoi(ps); n > 0 {
			targetPort = n
		}
	} else if authority == "" {
		targetHost = sc.host
	}
	if scheme == "" {
		scheme = "https"
	}
	newHeaders := sc.proxy.rewriteRequestHeaders(method, scheme, authority, path, st.headers)
	resp, err := sc.proxy.forwardRequest(targetHost, targetPort, method, path, authority, newHeaders, body, sc.pool, false)
	if err != nil {
		log.Printf("h2 upstream %s %s%s: %v", method, targetHost, path, err)
		sc.sendH2Error(st.id, 502, err.Error())
		return
	}
	sc.sendH2Response(st, resp, method == http.MethodHead)
}

func (sc *h2ServerConn) sendH2Error(stream uint32, status int, msg string) {
	body := []byte(msg)
	hdrs := []headerPair{
		{Name: ":status", Value: strconv.Itoa(status)},
		{Name: "content-type", Value: "text/plain; charset=utf-8"},
		{Name: "content-length", Value: strconv.Itoa(len(body))},
	}
	sc.mu.Lock()
	pi := sc.peerInitial
	sc.mu.Unlock()
	sc.sendH2Response(&h2Stream{id: stream, sendWindow: newFlowWindow(pi)}, &upstreamResponse{Status: status, Headers: hdrs, Body: body}, false)
}

func (sc *h2ServerConn) sendH2Response(st *h2Stream, resp *upstreamResponse, head bool) {
	fields := make([]headerPair, 0, len(resp.Headers)+1)
	fields = append(fields, headerPair{Name: ":status", Value: strconv.Itoa(resp.Status)})
	for _, h := range resp.Headers {
		if strings.HasPrefix(h.Name, ":") || hopByHop(h.Name) || h.Name == "content-length" || h.Name == "transfer-encoding" {
			continue
		}
		if h.Name == "alt-svc" {
			continue
		}
		fields = append(fields, headerPair{Name: strings.ToLower(h.Name), Value: h.Value})
	}
	block, err := encodeH2Headers(fields, 4096)
	if err != nil {
		sc.resetStream(st.id, 0x1)
		return
	}
	body := resp.Body
	if head {
		body = nil
	}
	flags := uint8(h2FlagEndHeaders)
	if len(body) == 0 {
		flags |= h2FlagEndStream
	}
	sc.writeMu.Lock()
	err = writeH2Frame(sc.conn, h2FrameHeaders, flags, st.id, block)
	sc.writeMu.Unlock()
	if err != nil || len(body) == 0 {
		return
	}
	sc.mu.Lock()
	pm := sc.peerMaxFrame
	sc.mu.Unlock()
	chunkSize := 16384
	if pm > 0 && pm < chunkSize {
		chunkSize = pm
	}
	for off := 0; off < len(body); {
		st.mu.Lock()
		rst := st.reset
		st.mu.Unlock()
		if rst {
			return
		}
		n := len(body) - off
		if n > chunkSize {
			n = chunkSize
		}
		// Respect client flow control windows.
		if !sc.connWindow.consume(int64(n)) || !st.sendWindow.consume(int64(n)) {
			return
		}
		f := uint8(0)
		if off+n >= len(body) {
			f = h2FlagEndStream
		}
		sc.writeMu.Lock()
		err = writeH2Frame(sc.conn, h2FrameData, f, st.id, body[off:off+n])
		sc.writeMu.Unlock()
		if err != nil {
			return
		}
		off += n
	}
}

// keep context import used in this file (for future streaming/cancellation)
var _ = context.Background
