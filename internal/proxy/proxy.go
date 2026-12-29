package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"xmcharles/internal/cert"
	"xmcharles/internal/model"
	"xmcharles/internal/store"
)

// Server is the core HTTP / HTTPS MITM / WebSocket proxy server.
type Server struct {
	addr     string
	uiPort   int
	certMgr  *cert.Manager
	store    *store.Store
	listener net.Listener
	httpSrv  *http.Server

	recording atomic.Bool

	cfgMu         sync.RWMutex
	sslConfig     model.SSLConfig
	upstreamProxy string
	transport     *http.Transport
}

func NewServer(addr string, uiPort int, certMgr *cert.Manager, st *store.Store) *Server {
	s := &Server{
		addr:    addr,
		uiPort:  uiPort,
		certMgr: certMgr,
		store:   st,
		sslConfig: model.SSLConfig{
			Enabled:      true,
			Mode:         "all",
			IncludeHosts: []string{},
			ExcludeHosts: []string{},
		},
	}
	s.recording.Store(true)
	s.transport = s.buildTransport("")
	return s
}

func (s *Server) buildTransport(upstream string) *http.Transport {
	var proxyFunc func(*http.Request) (*url.URL, error)
	if upstream != "" {
		if !strings.Contains(upstream, "://") {
			upstream = "http://" + upstream
		}
		if u, err := url.Parse(upstream); err == nil {
			proxyFunc = http.ProxyURL(u)
		}
	}
	// IMPORTANT: Never use http.ProxyFromEnvironment here; if Windows system proxy points to us,
	// we must connect directly (or only via explicitly configured upstreamProxy) to avoid loops.
	return &http.Transport{
		Proxy: proxyFunc,
		DialContext: (&net.Dialer{
			Timeout:   20 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
		DisableCompression:    true, // Keep raw wire Content-Encoding so we report accurate sizes & decode cleanly.
	}
}

func (s *Server) Start() error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return err
	}
	s.listener = ln
	s.httpSrv = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 30 * time.Second,
	}
	go func() {
		_ = s.httpSrv.Serve(ln)
	}()
	return nil
}

func (s *Server) Addr() string {
	if s.listener != nil {
		return s.listener.Addr().String()
	}
	return s.addr
}

func (s *Server) Port() int {
	if s.listener != nil {
		if tcpAddr, ok := s.listener.Addr().(*net.TCPAddr); ok {
			return tcpAddr.Port
		}
	}
	return 0
}

func (s *Server) Close() error {
	if s.httpSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		return s.httpSrv.Shutdown(ctx)
	}
	return nil
}

func (s *Server) IsRecording() bool {
	return s.recording.Load()
}

func (s *Server) SetRecording(v bool) {
	s.recording.Store(v)
}

func (s *Server) GetSSLConfig() model.SSLConfig {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	cp := s.sslConfig
	cp.IncludeHosts = append([]string(nil), s.sslConfig.IncludeHosts...)
	cp.ExcludeHosts = append([]string(nil), s.sslConfig.ExcludeHosts...)
	return cp
}

func (s *Server) SetSSLConfig(cfg model.SSLConfig) {
	if cfg.Mode != "all" && cfg.Mode != "include" {
		cfg.Mode = "all"
	}
	cfg.IncludeHosts = normalizePatterns(cfg.IncludeHosts)
	cfg.ExcludeHosts = normalizePatterns(cfg.ExcludeHosts)

	s.cfgMu.Lock()
	s.sslConfig = cfg
	s.cfgMu.Unlock()
}

func (s *Server) AddExcludeHost(host string) model.SSLConfig {
	host = strings.ToLower(strings.TrimSpace(stripHostPort(host)))
	if host == "" {
		return s.GetSSLConfig()
	}
	s.cfgMu.Lock()
	exists := false
	for _, h := range s.sslConfig.ExcludeHosts {
		if strings.EqualFold(h, host) {
			exists = true
			break
		}
	}
	if !exists {
		s.sslConfig.ExcludeHosts = append(s.sslConfig.ExcludeHosts, host)
	}
	cp := s.sslConfig
	cp.IncludeHosts = append([]string(nil), s.sslConfig.IncludeHosts...)
	cp.ExcludeHosts = append([]string(nil), s.sslConfig.ExcludeHosts...)
	s.cfgMu.Unlock()
	return cp
}

func (s *Server) GetUpstreamProxy() string {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.upstreamProxy
}

func (s *Server) SetUpstreamProxy(upstream string) error {
	upstream = strings.TrimSpace(upstream)
	if upstream != "" {
		testURL := upstream
		if !strings.Contains(testURL, "://") {
			testURL = "http://" + testURL
		}
		if _, err := url.Parse(testURL); err != nil {
			return fmt.Errorf("invalid upstream proxy URL: %w", err)
		}
	}
	tr := s.buildTransport(upstream)
	s.cfgMu.Lock()
	oldTr := s.transport
	s.upstreamProxy = upstream
	s.transport = tr
	s.cfgMu.Unlock()
	if oldTr != nil {
		oldTr.CloseIdleConnections()
	}
	return nil
}

func (s *Server) getTransport() *http.Transport {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.transport
}

// SetUpstreamRootCAs allows adding custom Root CAs for upstream TLS verification (e.g. corporate CA or tests).
func (s *Server) SetUpstreamRootCAs(pool *x509.CertPool) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	if s.transport.TLSClientConfig == nil {
		s.transport.TLSClientConfig = &tls.Config{}
	}
	s.transport.TLSClientConfig.RootCAs = pool
}

func (s *Server) shouldDecryptHost(host string) bool {
	s.cfgMu.RLock()
	cfg := s.sslConfig
	s.cfgMu.RUnlock()

	if !cfg.Enabled {
		return false
	}
	cleanHost := strings.ToLower(stripHostPort(host))
	for _, p := range cfg.ExcludeHosts {
		if matchHostPattern(cleanHost, p) {
			return false
		}
	}
	if cfg.Mode == "include" {
		for _, p := range cfg.IncludeHosts {
			if matchHostPattern(cleanHost, p) {
				return true
			}
		}
		return false
	}
	return true
}

func (s *Server) SetUIPort(port int) {
	s.cfgMu.Lock()
	s.uiPort = port
	s.cfgMu.Unlock()
}

func (s *Server) getUIPort() int {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.uiPort
}

func (s *Server) shouldIgnoreHost(host string) bool {
	h, port, err := net.SplitHostPort(host)
	if err != nil {
		return false
	}
	if port == fmt.Sprintf("%d", s.getUIPort()) || port == fmt.Sprintf("%d", s.Port()) {
		if h == "127.0.0.1" || strings.EqualFold(h, "localhost") || h == "::1" {
			return true
		}
	}
	return false
}

// ServeHTTP handles incoming HTTP proxy requests and HTTPS CONNECT tunnels.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
		return
	}

	// Special built-in convenience routes for mobile devices configured to use this proxy:
	// http://xmcharles.local/ssl or http://chls.pro/ssl
	if s.handleBuiltInCertRoute(w, r) {
		return
	}

	// Direct browser visit to proxy port itself (non-proxy request): redirect/guide to Web UI.
	if r.URL.Scheme == "" && (r.Host == s.Addr() || strings.HasSuffix(r.Host, fmt.Sprintf(":%d", s.Port()))) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, `<!doctype html><html><head><meta charset="utf-8"><title>XMCharles Proxy</title></head>
<body style="font-family:sans-serif;padding:32px;background:#0f172a;color:#e2e8f0">
<h2>XMCharles Proxy 正在运行</h2>
<p>当前端口是代理端口（<code>%s</code>）。请打开控制台界面：<a style="color:#38bdf8" href="http://127.0.0.1:%d">http://127.0.0.1:%d</a></p>
<p>手机端下载根证书：<a style="color:#38bdf8" href="/ssl">点击下载 xmcharles-ca.crt</a></p>
</body></html>`, s.Addr(), s.uiPort, s.uiPort)
		return
	}

	// Handle plain WebSocket upgrade (ws://).
	if isWebSocketUpgrade(r) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "hijacking not supported", http.StatusInternalServerError)
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		s.handleWebSocket(conn, rw.Reader, r, false, clientIPFromAddr(r.RemoteAddr))
		return
	}

	s.handleHTTPRequest(w, r, "http")
}

func (s *Server) handleBuiltInCertRoute(w http.ResponseWriter, r *http.Request) bool {
	host := strings.ToLower(stripHostPort(r.Host))
	path := strings.ToLower(strings.TrimRight(r.URL.Path, "/"))

	isSpecialHost := host == "xmcharles.local" || host == "chls.pro" || host == "charlesproxy.com" || host == "charles.local"
	isCertPath := path == "/ssl" || path == "/getssl" || path == "/ca.crt" || path == "/cert"

	// Also allow direct /ssl on proxy port itself.
	isDirectProxyHost := strings.HasSuffix(r.Host, fmt.Sprintf(":%d", s.Port()))

	if (isSpecialHost && (isCertPath || path == "")) || (isDirectProxyHost && isCertPath) {
		if path == "" && isSpecialHost {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>XMCharles CA 证书</title></head>
<body style="font-family:system-ui,sans-serif;max-width:520px;margin:40px auto;padding:0 20px;color:#1e293b">
<h2>XMCharles 根证书安装</h2>
<p>点击下方按钮下载根证书以开启 HTTPS 抓包：</p>
<p><a href="/ssl" style="display:inline-block;padding:12px 24px;background:#2563eb;color:#fff;text-decoration:none;border-radius:8px;font-weight:600">下载 XMCharles Root CA (.crt)</a></p>
<p style="font-size:13px;color:#64748b">iOS：下载后前往「设置 → 通用 → VPN与设备管理」安装描述文件，并在「关于本机 → 证书信任设置」中启用完全信任。<br><br>Android：设置 → 安全 → 加密与凭据 → 安装证书 → CA 证书。</p>
</body></html>`)
			return true
		}
		certBytes := s.certMgr.CACertPEM()
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		w.Header().Set("Content-Disposition", `attachment; filename="xmcharles-ca.crt"`)
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(certBytes)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(certBytes)
		return true
	}
	return false
}

func (s *Server) handleHTTPRequest(w http.ResponseWriter, r *http.Request, scheme string) {
	startTime := time.Now()

	// Ensure full URL fields.
	outURL := *r.URL
	if outURL.Scheme == "" {
		outURL.Scheme = scheme
	}
	if outURL.Host == "" {
		outURL.Host = r.Host
	}
	host := r.Host
	if host == "" {
		host = outURL.Host
	}

	recording := s.IsRecording() && !s.shouldIgnoreHost(host)

	// Capture request body while streaming full body to upstream.
	var reqCap *limitedBuffer
	var upstreamBody io.Reader
	if r.Body != nil && r.Body != http.NoBody {
		reqCap = newLimitedBuffer(MaxCaptureBodyBytes)
		upstreamBody = io.TeeReader(r.Body, reqCap)
	}

	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, outURL.String(), upstreamBody)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	outReq.Host = host
	outReq.ContentLength = r.ContentLength
	outReq.Header = r.Header.Clone()
	removeHopByHopHeaders(outReq.Header)

	var flow *model.Flow
	if recording {
		flow = &model.Flow{
			ID:         s.store.NextID(),
			Scheme:     scheme,
			Method:     r.Method,
			Host:       host,
			Path:       outURL.Path,
			URL:        outURL.String(),
			ClientAddr: clientIPFromAddr(r.RemoteAddr),
			Status:     "active",
			StartTime:  startTime,
			Request: &model.RequestData{
				Method:      r.Method,
				URL:         outURL.String(),
				Proto:       r.Proto,
				Host:        host,
				Path:        outURL.Path,
				Query:       outURL.RawQuery,
				Headers:     r.Header.Clone(),
				ContentType: r.Header.Get("Content-Type"),
			},
		}
		if flow.Path == "" {
			flow.Path = "/"
		}
		s.store.Add(flow)
	}

	resp, err := s.getTransport().RoundTrip(outReq)
	if reqCap != nil && flow != nil {
		flow.ReqSize = reqCap.total
		flow.Request.Body = buildBodyData(reqCap.Bytes(), reqCap.total, reqCap.truncated, r.Header.Get("Content-Encoding"), r.Header.Get("Content-Type"))
	}

	if err != nil {
		if flow != nil {
			flow.Status = "error"
			flow.Error = err.Error()
			flow.EndTime = time.Now()
			flow.DurationMs = flow.EndTime.Sub(startTime).Milliseconds()
			s.store.Update(flow)
		}
		http.Error(w, fmt.Sprintf("XMCharles upstream error: %v", err), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	// Copy response headers to client.
	dstHeader := w.Header()
	for k, vals := range resp.Header {
		for _, v := range vals {
			dstHeader.Add(k, v)
		}
	}
	removeHopByHopHeaders(dstHeader)
	w.WriteHeader(resp.StatusCode)

	resCap := newLimitedBuffer(MaxCaptureBodyBytes)
	isEventStream := strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream")

	if isEventStream {
		copyWithFlush(w, io.TeeReader(resp.Body, resCap))
	} else {
		_, _ = io.Copy(w, io.TeeReader(resp.Body, resCap))
	}

	if flow != nil {
		endTime := time.Now()
		flow.Status = "done"
		flow.StatusCode = resp.StatusCode
		flow.ContentType = resp.Header.Get("Content-Type")
		flow.ResSize = resCap.total
		flow.EndTime = endTime
		flow.DurationMs = endTime.Sub(startTime).Milliseconds()
		flow.Response = &model.ResponseData{
			StatusCode:  resp.StatusCode,
			Status:      resp.Status,
			Proto:       resp.Proto,
			Headers:     resp.Header.Clone(),
			ContentType: resp.Header.Get("Content-Type"),
			Body:        buildBodyData(resCap.Bytes(), resCap.total, resCap.truncated, resp.Header.Get("Content-Encoding"), resp.Header.Get("Content-Type")),
		}
		s.store.Update(flow)
	}
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, clientBuf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()

	targetHost := r.Host
	if !strings.Contains(targetHost, ":") {
		targetHost += ":443"
	}
	clientAddr := clientIPFromAddr(r.RemoteAddr)

	if !s.shouldDecryptHost(targetHost) {
		s.handleTransparentTunnel(clientConn, clientBuf, targetHost, r, clientAddr)
		return
	}

	// Acknowledge CONNECT tunnel and start MITM TLS handshake.
	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	// Flush any buffered bytes from clientBuf (usually empty for CONNECT).
	baseConn := wrapBufferedConn(clientConn, clientBuf.Reader)

	defaultServerName := stripHostPort(targetHost)
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := hello.ServerName
			if name == "" {
				name = defaultServerName
			}
			return s.certMgr.GetCertificateForHost(name)
		},
	}

	tlsConn := tls.Server(baseConn, tlsCfg)
	if err := tlsConn.Handshake(); err != nil {
		// Record TLS handshake failures so the user can see SSL pinning / untrusted CA errors directly in UI!
		if s.IsRecording() && !s.shouldIgnoreHost(targetHost) {
			now := time.Now()
			s.store.Add(&model.Flow{
				ID:         s.store.NextID(),
				Scheme:     "https",
				Method:     "CONNECT",
				Host:       targetHost,
				Path:       "/",
				URL:        "https://" + targetHost,
				ClientAddr: clientAddr,
				Status:     "error",
				StartTime:  now,
				EndTime:    now,
				IsTunnel:   true,
				Error:      fmt.Sprintf("TLS handshake failed (CA not trusted or SSL pinning): %v", err),
				Request: &model.RequestData{
					Method:  "CONNECT",
					URL:     "https://" + targetHost,
					Proto:   r.Proto,
					Host:    targetHost,
					Path:    "/",
					Headers: r.Header.Clone(),
				},
			})
		}
		return
	}
	defer tlsConn.Close()

	tlsVersion := tlsVersionString(tlsConn.ConnectionState().Version)
	br := bufio.NewReader(tlsConn)

	// Serve one or more HTTP/1.1 keep-alive requests over this decrypted TLS connection.
	for {
		_ = tlsConn.SetReadDeadline(time.Now().Add(90 * time.Second))
		innerReq, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		_ = tlsConn.SetReadDeadline(time.Time{})

		if innerReq.Host == "" {
			innerReq.Host = defaultServerName
		}
		innerReq.RemoteAddr = r.RemoteAddr

		// Check for wss:// WebSocket upgrade inside decrypted HTTPS connection!
		if isWebSocketUpgrade(innerReq) {
			s.handleWebSocket(tlsConn, br, innerReq, true, clientAddr)
			return
		}

		keepAlive := s.handleMITMHTTPRequest(tlsConn, innerReq, clientAddr, tlsVersion)
		if !keepAlive {
			return
		}
	}
}

func (s *Server) handleMITMHTTPRequest(tlsConn net.Conn, r *http.Request, clientAddr, tlsVersion string) bool {
	startTime := time.Now()

	host := r.Host
	outURL := *r.URL
	outURL.Scheme = "https"
	outURL.Host = host

	recording := s.IsRecording() && !s.shouldIgnoreHost(host)

	var reqCap *limitedBuffer
	var upstreamBody io.Reader
	if r.Body != nil && r.Body != http.NoBody {
		reqCap = newLimitedBuffer(MaxCaptureBodyBytes)
		upstreamBody = io.TeeReader(r.Body, reqCap)
	}

	outReq, err := http.NewRequest(r.Method, outURL.String(), upstreamBody)
	if err != nil {
		writeSimpleError(tlsConn, http.StatusBadGateway, err.Error())
		return false
	}
	outReq.Host = host
	outReq.ContentLength = r.ContentLength
	outReq.Header = r.Header.Clone()
	removeHopByHopHeaders(outReq.Header)

	var flow *model.Flow
	if recording {
		path := outURL.Path
		if path == "" {
			path = "/"
		}
		flow = &model.Flow{
			ID:         s.store.NextID(),
			Scheme:     "https",
			Method:     r.Method,
			Host:       host,
			Path:       path,
			URL:        outURL.String(),
			ClientAddr: clientAddr,
			Status:     "active",
			StartTime:  startTime,
			TLSVersion: tlsVersion,
			Request: &model.RequestData{
				Method:      r.Method,
				URL:         outURL.String(),
				Proto:       r.Proto,
				Host:        host,
				Path:        path,
				Query:       outURL.RawQuery,
				Headers:     r.Header.Clone(),
				ContentType: r.Header.Get("Content-Type"),
			},
		}
		s.store.Add(flow)
	}

	resp, err := s.getTransport().RoundTrip(outReq)
	if reqCap != nil && flow != nil {
		flow.ReqSize = reqCap.total
		flow.Request.Body = buildBodyData(reqCap.Bytes(), reqCap.total, reqCap.truncated, r.Header.Get("Content-Encoding"), r.Header.Get("Content-Type"))
	}

	if err != nil {
		if flow != nil {
			flow.Status = "error"
			flow.Error = err.Error()
			flow.EndTime = time.Now()
			flow.DurationMs = flow.EndTime.Sub(startTime).Milliseconds()
			s.store.Update(flow)
		}
		writeSimpleError(tlsConn, http.StatusBadGateway, fmt.Sprintf("XMCharles upstream error: %v", err))
		return false
	}
	defer resp.Body.Close()

	// Write HTTP/1.1 response back to decrypted client TLS connection while teeing response body.
	resCap := newLimitedBuffer(MaxCaptureBodyBytes)
	origBody := resp.Body
	resp.Body = struct {
		io.Reader
		io.Closer
	}{
		Reader: io.TeeReader(origBody, resCap),
		Closer: origBody,
	}

	// Normalize protocol to HTTP/1.1 for the client TLS connection (we accepted HTTP/1.1 via ALPN-less handshake).
	resp.Proto = "HTTP/1.1"
	resp.ProtoMajor = 1
	resp.ProtoMinor = 1
	removeHopByHopHeaders(resp.Header)

	clientWantsClose := r.Close || strings.EqualFold(r.Header.Get("Connection"), "close")
	if clientWantsClose {
		resp.Close = true
		resp.Header.Set("Connection", "close")
	} else {
		resp.Close = false
		resp.Header.Set("Connection", "keep-alive")
		if resp.ContentLength < 0 && resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotModified && r.Method != http.MethodHead {
			resp.TransferEncoding = []string{"chunked"}
		}
	}

	writeErr := resp.Write(tlsConn)

	if flow != nil {
		endTime := time.Now()
		flow.StatusCode = resp.StatusCode
		flow.ContentType = resp.Header.Get("Content-Type")
		flow.ResSize = resCap.total
		flow.EndTime = endTime
		flow.DurationMs = endTime.Sub(startTime).Milliseconds()
		if writeErr != nil && !errors.Is(writeErr, io.EOF) {
			flow.Status = "error"
			flow.Error = writeErr.Error()
		} else {
			flow.Status = "done"
		}
		flow.Response = &model.ResponseData{
			StatusCode:  resp.StatusCode,
			Status:      resp.Status,
			Proto:       resp.Proto,
			Headers:     resp.Header.Clone(),
			ContentType: resp.Header.Get("Content-Type"),
			Body:        buildBodyData(resCap.Bytes(), resCap.total, resCap.truncated, resp.Header.Get("Content-Encoding"), resp.Header.Get("Content-Type")),
		}
		s.store.Update(flow)
	}

	return writeErr == nil && !clientWantsClose
}

func (s *Server) handleTransparentTunnel(clientConn net.Conn, clientBuf *bufio.ReadWriter, targetHost string, r *http.Request, clientAddr string) {
	startTime := time.Now()
	recording := s.IsRecording() && !s.shouldIgnoreHost(targetHost)

	var flow *model.Flow
	if recording {
		flow = &model.Flow{
			ID:          s.store.NextID(),
			Scheme:      "tunnel",
			Method:      "CONNECT",
			Host:        targetHost,
			Path:        "/",
			URL:         "https://" + targetHost,
			ClientAddr:  clientAddr,
			Status:      "active",
			ContentType: "tunnel (SSL bypassed)",
			StartTime:   startTime,
			IsTunnel:    true,
			Request: &model.RequestData{
				Method:  "CONNECT",
				URL:     "https://" + targetHost,
				Proto:   r.Proto,
				Host:    targetHost,
				Path:    "/",
				Headers: r.Header.Clone(),
			},
		}
		s.store.Add(flow)
	}

	upstreamConn, err := s.dialRawUpstream(targetHost)
	if err != nil {
		if flow != nil {
			flow.Status = "error"
			flow.Error = err.Error()
			flow.EndTime = time.Now()
			flow.DurationMs = flow.EndTime.Sub(startTime).Milliseconds()
			s.store.Update(flow)
		}
		_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	defer upstreamConn.Close()

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	if flow != nil {
		flow.StatusCode = 200
		s.store.Update(flow)
	}

	var sent, recv int64
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		n, _ := io.Copy(upstreamConn, clientBuf.Reader)
		atomic.StoreInt64(&sent, n)
		closeWrite(upstreamConn)
	}()

	go func() {
		defer wg.Done()
		n, _ := io.Copy(clientConn, upstreamConn)
		atomic.StoreInt64(&recv, n)
		closeWrite(clientConn)
	}()

	wg.Wait()

	if flow != nil {
		endTime := time.Now()
		flow.Status = "done"
		flow.ReqSize = int(atomic.LoadInt64(&sent))
		flow.ResSize = int(atomic.LoadInt64(&recv))
		flow.EndTime = endTime
		flow.DurationMs = endTime.Sub(startTime).Milliseconds()
		s.store.Update(flow)
	}
}

// dialRawUpstream dials targetAddr directly, or tunnels via CONNECT through configured upstreamProxy.
func (s *Server) dialRawUpstream(targetAddr string) (net.Conn, error) {
	upstream := s.GetUpstreamProxy()
	dialer := &net.Dialer{Timeout: 20 * time.Second, KeepAlive: 30 * time.Second}
	if upstream == "" {
		return dialer.Dial("tcp", targetAddr)
	}

	if !strings.Contains(upstream, "://") {
		upstream = "http://" + upstream
	}
	u, err := url.Parse(upstream)
	if err != nil {
		return nil, err
	}
	proxyConn, err := dialer.Dial("tcp", u.Host)
	if err != nil {
		return nil, err
	}

	connectReq := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", targetAddr, targetAddr)
	if u.User != nil {
		pw, _ := u.User.Password()
		cred := u.User.Username() + ":" + pw
		connectReq += "Proxy-Authorization: Basic " + encodeBasicAuth(cred) + "\r\n"
	}
	connectReq += "\r\n"
	if _, err := io.WriteString(proxyConn, connectReq); err != nil {
		_ = proxyConn.Close()
		return nil, err
	}

	br := bufio.NewReader(proxyConn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = proxyConn.Close()
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = proxyConn.Close()
		return nil, fmt.Errorf("upstream proxy CONNECT failed: %s", resp.Status)
	}
	return wrapBufferedConn(proxyConn, br), nil
}

func encodeBasicAuth(s string) string {
	const table = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	var out bytes.Buffer
	b := []byte(s)
	for i := 0; i < len(b); i += 3 {
		var n uint32
		rem := len(b) - i
		n |= uint32(b[i]) << 16
		if rem > 1 {
			n |= uint32(b[i+1]) << 8
		}
		if rem > 2 {
			n |= uint32(b[i+2])
		}
		out.WriteByte(table[(n>>18)&0x3F])
		out.WriteByte(table[(n>>12)&0x3F])
		if rem > 1 {
			out.WriteByte(table[(n>>6)&0x3F])
		} else {
			out.WriteByte('=')
		}
		if rem > 2 {
			out.WriteByte(table[n&0x3F])
		} else {
			out.WriteByte('=')
		}
	}
	return out.String()
}

func writeSimpleError(conn net.Conn, code int, msg string) {
	body := msg + "\n"
	_, _ = fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		code, http.StatusText(code), len(body), body)
}

func copyWithFlush(w http.ResponseWriter, r io.Reader) {
	flusher, canFlush := w.(http.Flusher)
	buf := make([]byte, 8*1024)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if canFlush {
				flusher.Flush()
			}
		}
		if err != nil {
			return
		}
	}
}

func removeHopByHopHeaders(h http.Header) {
	if connHdr := h.Get("Connection"); connHdr != "" {
		for _, f := range strings.Split(connHdr, ",") {
			if f = strings.TrimSpace(f); f != "" {
				h.Del(f)
			}
		}
	}
	for _, k := range []string{
		"Connection",
		"Keep-Alive",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"Proxy-Connection",
		"Te",
		"Trailer",
		"Transfer-Encoding",
		"Upgrade",
	} {
		h.Del(k)
	}
}

func normalizePatterns(list []string) []string {
	out := make([]string, 0, len(list))
	seen := make(map[string]struct{}, len(list))
	for _, raw := range list {
		p := strings.ToLower(strings.TrimSpace(raw))
		if p == "" {
			continue
		}
		p = stripHostPort(p)
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out
}

func matchHostPattern(host, pattern string) bool {
	if pattern == "*" || pattern == host {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // ".example.com"
		return strings.HasSuffix(host, suffix) || host == pattern[2:]
	}
	if strings.Contains(pattern, "*") {
		return wildcardMatch(pattern, host)
	}
	return false
}

func wildcardMatch(pattern, str string) bool {
	p, s := 0, 0
	starIdx, matchIdx := -1, 0
	for s < len(str) {
		if p < len(pattern) && (pattern[p] == '?' || pattern[p] == str[s]) {
			p++
			s++
		} else if p < len(pattern) && pattern[p] == '*' {
			starIdx = p
			matchIdx = s
			p++
		} else if starIdx != -1 {
			p = starIdx + 1
			matchIdx++
			s = matchIdx
		} else {
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

func stripHostPort(hostport string) string {
	if strings.HasPrefix(hostport, "[") {
		if h, _, err := net.SplitHostPort(hostport); err == nil {
			return h
		}
		return strings.Trim(hostport, "[]")
	}
	if strings.Count(hostport, ":") == 1 {
		if h, _, err := net.SplitHostPort(hostport); err == nil {
			return h
		}
	}
	return hostport
}

func ensurePort(host, defaultPort string) string {
	if strings.HasPrefix(host, "[") {
		if _, _, err := net.SplitHostPort(host); err == nil {
			return host
		}
		return host + ":" + defaultPort
	}
	if strings.Contains(host, ":") {
		return host
	}
	return net.JoinHostPort(host, defaultPort)
}

func clientIPFromAddr(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

func tlsVersionString(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return ""
	}
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func wrapBufferedConn(c net.Conn, r *bufio.Reader) net.Conn {
	if r == nil || r.Buffered() == 0 {
		return c
	}
	return &bufferedConn{Conn: c, r: r}
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}
