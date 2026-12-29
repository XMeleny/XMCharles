package proxy

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"xmcharles/internal/model"
)

func isWebSocketUpgrade(req *http.Request) bool {
	if req == nil {
		return false
	}
	if !headerContainsToken(req.Header, "Connection", "upgrade") {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(req.Header.Get("Upgrade")), "websocket")
}

func headerContainsToken(h http.Header, key, token string) bool {
	for _, v := range h.Values(key) {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

// handleWebSocket proxies a ws:// or wss:// connection over raw net.Conn while capturing RFC 6455 frames.
func (s *Server) handleWebSocket(clientConn net.Conn, clientReader *bufio.Reader, req *http.Request, isTLS bool, clientAddr string) {
	startTime := time.Now()
	scheme := "ws"
	defaultPort := "80"
	if isTLS {
		scheme = "wss"
		defaultPort = "443"
	}

	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	targetAddr := ensurePort(host, defaultPort)

	fullURL := fmt.Sprintf("%s://%s%s", scheme, host, req.URL.RequestURI())
	recording := s.IsRecording() && !s.shouldIgnoreHost(host)

	var flow *model.Flow
	if recording {
		flow = &model.Flow{
			ID:          s.store.NextID(),
			Scheme:      scheme,
			Method:      "WS",
			Host:        host,
			Path:        req.URL.Path,
			URL:         fullURL,
			ClientAddr:  clientAddr,
			Status:      "active",
			ContentType: "websocket",
			StartTime:   startTime,
			IsWebSocket: true,
			Request: &model.RequestData{
				Method:  req.Method,
				URL:     fullURL,
				Proto:   req.Proto,
				Host:    host,
				Path:    req.URL.Path,
				Query:   req.URL.RawQuery,
				Headers: req.Header.Clone(),
			},
		}
		s.store.Add(flow)
	}

	// Dial upstream (supporting optional upstream HTTP proxy if configured).
	upstreamConn, err := s.dialUpstream(targetAddr, isTLS, stripHostPort(host))
	if err != nil {
		if flow != nil {
			flow.Status = "error"
			flow.Error = err.Error()
			flow.EndTime = time.Now()
			flow.DurationMs = flow.EndTime.Sub(startTime).Milliseconds()
			s.store.Update(flow)
		}
		_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	defer upstreamConn.Close()

	// Strip Sec-WebSocket-Extensions so frames remain uncompressed & readable in the inspector.
	outReq := req.Clone(req.Context())
	outReq.RequestURI = ""
	outReq.URL.Scheme = ""
	outReq.URL.Host = ""
	outReq.Header.Del("Sec-WebSocket-Extensions")
	outReq.Header.Del("Proxy-Connection")

	if err := outReq.Write(upstreamConn); err != nil {
		if flow != nil {
			flow.Status = "error"
			flow.Error = err.Error()
			flow.EndTime = time.Now()
			flow.DurationMs = flow.EndTime.Sub(startTime).Milliseconds()
			s.store.Update(flow)
		}
		return
	}

	upReader := bufio.NewReader(upstreamConn)
	resp, err := http.ReadResponse(upReader, outReq)
	if err != nil {
		if flow != nil {
			flow.Status = "error"
			flow.Error = err.Error()
			flow.EndTime = time.Now()
			flow.DurationMs = flow.EndTime.Sub(startTime).Milliseconds()
			s.store.Update(flow)
		}
		return
	}

	if flow != nil {
		flow.StatusCode = resp.StatusCode
		flow.Response = &model.ResponseData{
			StatusCode:  resp.StatusCode,
			Status:      resp.Status,
			Proto:       resp.Proto,
			Headers:     resp.Header.Clone(),
			ContentType: resp.Header.Get("Content-Type"),
		}
		if resp.StatusCode != http.StatusSwitchingProtocols {
			flow.Status = "done"
			flow.EndTime = time.Now()
			flow.DurationMs = flow.EndTime.Sub(startTime).Milliseconds()
		}
		s.store.Update(flow)
	}

	if err := resp.Write(clientConn); err != nil {
		return
	}

	if resp.StatusCode != http.StatusSwitchingProtocols {
		return
	}

	// Bidirectional copy + real-time RFC 6455 frame inspection via io.Pipe.
	var wg sync.WaitGroup
	wg.Add(2)

	// Client -> Server ("send")
	go func() {
		defer wg.Done()
		var pr *io.PipeReader
		var pw *io.PipeWriter
		var src io.Reader = clientReader
		if flow != nil {
			pr, pw = io.Pipe()
			src = io.TeeReader(clientReader, pw)
			go s.parseWSFrames(flow.ID, "send", pr)
		}
		_, _ = io.Copy(upstreamConn, src)
		if pw != nil {
			_ = pw.Close()
		}
		closeWrite(upstreamConn)
	}()

	// Server -> Client ("recv")
	go func() {
		defer wg.Done()
		var pr *io.PipeReader
		var pw *io.PipeWriter
		var src io.Reader = upReader
		if flow != nil {
			pr, pw = io.Pipe()
			src = io.TeeReader(upReader, pw)
			go s.parseWSFrames(flow.ID, "recv", pr)
		}
		_, _ = io.Copy(clientConn, src)
		if pw != nil {
			_ = pw.Close()
		}
		closeWrite(clientConn)
	}()

	wg.Wait()

	if flow != nil {
		flow.Status = "done"
		flow.EndTime = time.Now()
		flow.DurationMs = flow.EndTime.Sub(startTime).Milliseconds()
		s.store.Update(flow)
	}
}

func (s *Server) dialUpstream(targetAddr string, isTLS bool, serverName string) (net.Conn, error) {
	rawConn, err := s.dialRawUpstream(targetAddr)
	if err != nil {
		return nil, err
	}
	if !isTLS {
		return rawConn, nil
	}
	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName: serverName,
	})
	if err := tlsConn.Handshake(); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return tlsConn, nil
}

// parseWSFrames reads RFC 6455 frames from r and records messages to Store.
func (s *Server) parseWSFrames(flowID int64, direction string, r io.Reader) {
	br := bufio.NewReader(r)
	const maxFrameCapture = 1 * 1024 * 1024 // 1 MB per frame

	var fragOpcode byte
	var fragBuf []byte

	for {
		var hdr [2]byte
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return
		}
		fin := (hdr[0] & 0x80) != 0
		opcode := hdr[0] & 0x0F
		masked := (hdr[1] & 0x80) != 0
		payloadLen := uint64(hdr[1] & 0x7F)

		switch payloadLen {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(br, ext[:]); err != nil {
				return
			}
			payloadLen = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(br, ext[:]); err != nil {
				return
			}
			payloadLen = binary.BigEndian.Uint64(ext[:])
		}

		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(br, maskKey[:]); err != nil {
				return
			}
		}

		// Read payload (cap capture in memory, discard excess safely).
		readLen := payloadLen
		truncated := false
		if readLen > maxFrameCapture {
			readLen = maxFrameCapture
			truncated = true
		}
		payload := make([]byte, readLen)
		if _, err := io.ReadFull(br, payload); err != nil {
			return
		}
		if payloadLen > readLen {
			if _, err := io.CopyN(io.Discard, br, int64(payloadLen-readLen)); err != nil {
				return
			}
		}

		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i%4]
			}
		}

		// Handle fragmented messages (opcode 0 = continuation).
		if opcode == 0 {
			if len(fragBuf)+len(payload) <= maxFrameCapture {
				fragBuf = append(fragBuf, payload...)
			}
			if !fin {
				continue
			}
			opcode = fragOpcode
			payload = fragBuf
			fragBuf = nil
			fragOpcode = 0
		} else if !fin && (opcode == 1 || opcode == 2) {
			fragOpcode = opcode
			fragBuf = append([]byte(nil), payload...)
			continue
		}

		msg := model.WSMessage{
			Direction: direction,
			Opcode:    int(opcode),
			Size:      int(payloadLen),
			Timestamp: time.Now(),
		}

		switch opcode {
		case 1:
			msg.Type = "text"
			msg.Payload = string(payload)
			if truncated {
				msg.Payload += "\n... [truncated]"
			}
		case 2:
			msg.Type = "binary"
			msg.IsBinary = true
			msg.Payload = base64.StdEncoding.EncodeToString(payload)
		case 8:
			msg.Type = "close"
			if len(payload) >= 2 {
				code := binary.BigEndian.Uint16(payload[:2])
				reason := string(payload[2:])
				msg.Payload = fmt.Sprintf("Close (%d) %s", code, reason)
			} else {
				msg.Payload = "Close"
			}
		case 9:
			msg.Type = "ping"
			msg.Payload = string(payload)
		case 10:
			msg.Type = "pong"
			msg.Payload = string(payload)
		default:
			msg.Type = fmt.Sprintf("op-%d", opcode)
			msg.IsBinary = true
			msg.Payload = base64.StdEncoding.EncodeToString(payload)
		}

		s.store.AppendWSMessage(flowID, msg)
	}
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}
