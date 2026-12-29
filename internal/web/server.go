package web

import (
	"context"
	"embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	qrcode "github.com/skip2/go-qrcode"

	"xmcharles/internal/android"
	"xmcharles/internal/cert"
	"xmcharles/internal/model"
	"xmcharles/internal/proxy"
	"xmcharles/internal/store"
	"xmcharles/internal/sysproxy"
)

//go:embed static/*
var staticFS embed.FS

// Server serves the embedded Charles-style Web UI, REST API, SSE stream, and mobile cert helper.
type Server struct {
	addr        string
	proxySrv    *proxy.Server
	store       *store.Store
	certMgr     *cert.Manager
	sysProxyMgr *sysproxy.Manager
	androidMgr  *android.Manager
	onQuit      func()

	listener net.Listener
	httpSrv  *http.Server
}

func NewServer(
	addr string,
	proxySrv *proxy.Server,
	st *store.Store,
	certMgr *cert.Manager,
	sysProxyMgr *sysproxy.Manager,
	androidMgr *android.Manager,
	onQuit func(),
) *Server {
	if androidMgr == nil {
		androidMgr = android.NewManager(certMgr)
	}
	return &Server{
		addr:        addr,
		proxySrv:    proxySrv,
		store:       st,
		certMgr:     certMgr,
		sysProxyMgr: sysProxyMgr,
		androidMgr:  androidMgr,
		onQuit:      onQuit,
	}
}

func (s *Server) Start() error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return err
	}
	s.listener = ln

	mux := http.NewServeMux()

	// LAN-accessible routes (strictly read-only public CA certificate download & mobile onboarding).
	mux.HandleFunc("/cert/download", s.handleCertDownload)
	mux.HandleFunc("/cert/mobile", s.handleCertMobilePage)
	mux.HandleFunc("/cert/qr.png", s.handleCertQR)

	// Loopback-only management API & Web UI.
	mux.HandleFunc("/api/state", s.loopbackOnly(s.handleState))
	mux.HandleFunc("/api/events", s.loopbackOnly(s.handleSSE))
	mux.HandleFunc("/api/flows", s.loopbackOnly(s.handleFlows))
	mux.HandleFunc("/api/flows/", s.loopbackOnly(s.handleFlowDetail))
	mux.HandleFunc("/api/clear", s.loopbackOnly(s.handleClear))
	mux.HandleFunc("/api/recording", s.loopbackOnly(s.handleRecording))
	mux.HandleFunc("/api/sysproxy", s.loopbackOnly(s.handleSysProxy))
	mux.HandleFunc("/api/ssl", s.loopbackOnly(s.handleSSL))
	mux.HandleFunc("/api/ssl/exclude", s.loopbackOnly(s.handleSSLExclude))
	mux.HandleFunc("/api/upstream", s.loopbackOnly(s.handleUpstream))
	mux.HandleFunc("/api/export/har", s.loopbackOnly(s.handleExportHAR))
	mux.HandleFunc("/api/cert/install-windows", s.loopbackOnly(s.handleInstallWindowsCert))
	mux.HandleFunc("/api/android/devices", s.loopbackOnly(s.handleAndroidDevices))
	mux.HandleFunc("/api/android/proxy", s.loopbackOnly(s.handleAndroidProxy))
	mux.HandleFunc("/api/android/cert", s.loopbackOnly(s.handleAndroidCert))
	mux.HandleFunc("/api/quit", s.loopbackOnly(s.handleQuit))

	subFS, err := fs.Sub(staticFS, "static")
	if err != nil {
		return err
	}
	fileServer := http.FileServer(http.FS(subFS))
	mux.HandleFunc("/", s.loopbackOnly(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Cache-Control", "no-store")
		}
		fileServer.ServeHTTP(w, r)
	}))

	s.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 15 * time.Second,
	}
	go func() {
		_ = s.httpSrv.Serve(ln)
	}()
	return nil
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
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return s.httpSrv.Shutdown(ctx)
	}
	return nil
}

// loopbackOnly ensures captured traffic and proxy controls are never exposed to other devices on the LAN.
func (s *Server) loopbackOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			http.Error(w, "XMCharles Web UI is restricted to localhost. Use /cert/mobile to download the CA certificate.", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func (s *Server) currentState(sysErr string) model.AppState {
	return model.AppState{
		Recording:         s.proxySrv.IsRecording(),
		ProxyAddr:         s.proxySrv.Addr(),
		ProxyPort:         s.proxySrv.Port(),
		UIPort:            s.Port(),
		SystemProxyActive: s.sysProxyMgr.IsActive(),
		SystemProxyError:  sysErr,
		UpstreamProxy:     s.proxySrv.GetUpstreamProxy(),
		SSL:               s.proxySrv.GetSSLConfig(),
		CAInstalled:       s.certMgr.IsInstalledInWindowsUserStore(),
		CAPath:            s.certMgr.CertPath(),
		LANIPs:            discoverLANIPs(),
		FlowCount:         s.store.Count(),
	}
}

func (s *Server) broadcastState() {
	s.store.Broadcast(model.Event{
		Type: "state",
		Data: s.currentState(""),
	})
}

func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.currentState(""))
}

func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch := s.store.Subscribe()
	defer s.store.Unsubscribe(ch)

	// Send initial state immediately.
	sendSSE(w, flusher, model.Event{Type: "state", Data: s.currentState("")})

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			sendSSE(w, flusher, ev)
		case <-ticker.C:
			_, _ = fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

func sendSSE(w http.ResponseWriter, flusher http.Flusher, ev model.Event) {
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
	flusher.Flush()
}

func (s *Server) handleFlows(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"flows": s.store.ListSummaries(),
	})
}

func (s *Server) handleFlowDetail(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/flows/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	id, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		http.Error(w, "invalid flow id", http.StatusBadRequest)
		return
	}
	flow, ok := s.store.Get(id)
	if !ok {
		http.Error(w, "flow not found", http.StatusNotFound)
		return
	}

	// GET /api/flows/{id}/curl
	if len(parts) == 2 && parts[1] == "curl" {
		writeJSON(w, http.StatusOK, map[string]string{
			"curl": store.BuildCurl(flow),
		})
		return
	}

	// GET /api/flows/{id}/body/raw (download or render binary/image response body)
	if len(parts) == 3 && parts[1] == "body" && parts[2] == "raw" {
		if flow.Response == nil || flow.Response.Body == nil {
			http.NotFound(w, r)
			return
		}
		ct := flow.Response.ContentType
		if ct == "" {
			ct = "application/octet-stream"
		}
		w.Header().Set("Content-Type", ct)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if flow.Response.Body.IsBinary {
			raw, err := base64.StdEncoding.DecodeString(flow.Response.Body.Base64)
			if err != nil {
				http.Error(w, "decode body failed", http.StatusInternalServerError)
				return
			}
			_, _ = w.Write(raw)
		} else {
			_, _ = w.Write([]byte(flow.Response.Body.Text))
		}
		return
	}

	writeJSON(w, http.StatusOK, flow)
}

func (s *Server) handleClear(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	host := strings.TrimSpace(r.URL.Query().Get("host"))
	if host != "" {
		removed := s.store.ClearHost(host)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "removed": removed})
		return
	}
	s.store.Clear()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleRecording(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Recording bool `json:"recording"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.proxySrv.SetRecording(body.Recording)
	s.broadcastState()
	writeJSON(w, http.StatusOK, s.currentState(""))
}

func (s *Server) handleSysProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	var err error
	if body.Enabled {
		err = s.sysProxyMgr.Enable(fmt.Sprintf("127.0.0.1:%d", s.proxySrv.Port()))
	} else {
		err = s.sysProxyMgr.Disable()
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, s.currentState(err.Error()))
		return
	}
	s.broadcastState()
	writeJSON(w, http.StatusOK, s.currentState(""))
}

func (s *Server) handleSSL(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, s.proxySrv.GetSSLConfig())
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var cfg model.SSLConfig
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.proxySrv.SetSSLConfig(cfg)
	s.broadcastState()
	writeJSON(w, http.StatusOK, s.currentState(""))
}

func (s *Server) handleSSLExclude(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Host string `json:"host"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.proxySrv.AddExcludeHost(body.Host)
	s.broadcastState()
	writeJSON(w, http.StatusOK, s.currentState(""))
}

func (s *Server) handleUpstream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		UpstreamProxy string `json:"upstreamProxy"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.proxySrv.SetUpstreamProxy(body.UpstreamProxy); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.broadcastState()
	writeJSON(w, http.StatusOK, s.currentState(""))
}

func (s *Server) handleExportHAR(w http.ResponseWriter, r *http.Request) {
	var ids []int64
	if raw := strings.TrimSpace(r.URL.Query().Get("ids")); raw != "" {
		for _, part := range strings.Split(raw, ",") {
			if id, err := strconv.ParseInt(strings.TrimSpace(part), 10, 64); err == nil {
				ids = append(ids, id)
			}
		}
	}
	data, err := s.store.ExportHAR(ids)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	filename := fmt.Sprintf("xmcharles-%s.har", time.Now().Format("20060102-150405"))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleCertDownload(w http.ResponseWriter, r *http.Request) {
	pemBytes := s.certMgr.CACertPEM()
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="xmcharles-ca.crt"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(pemBytes)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(pemBytes)
}

func (s *Server) handleCertQR(w http.ResponseWriter, r *http.Request) {
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	if ip == "" {
		ips := discoverLANIPs()
		if len(ips) > 0 {
			ip = ips[0]
		} else {
			ip = "127.0.0.1"
		}
	}
	targetURL := fmt.Sprintf("http://%s:%d/cert/mobile", ip, s.Port())
	pngBytes, err := qrcode.Encode(targetURL, qrcode.Medium, 240)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(pngBytes)
}

func (s *Server) handleCertMobilePage(w http.ResponseWriter, r *http.Request) {
	hostOnly := r.Host
	if h, _, err := net.SplitHostPort(r.Host); err == nil {
		hostOnly = h
	}
	proxyPort := s.proxySrv.Port()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprintf(w, `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>XMCharles 手机抓包配置</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 0; padding: 24px 18px; background: #0f172a; color: #e2e8f0; }
  .card { max-width: 520px; margin: 0 auto; background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 24px; }
  h1 { margin: 0 0 8px; font-size: 20px; }
  p { color: #94a3b8; font-size: 14px; line-height: 1.6; }
  .box { background: #0f172a; border: 1px solid #334155; border-radius: 10px; padding: 14px; margin: 14px 0; font-family: monospace; font-size: 15px; color: #38bdf8; }
  .btn { display: block; text-align: center; background: #2563eb; color: #fff; text-decoration: none; padding: 14px; border-radius: 10px; font-weight: 600; font-size: 16px; margin: 18px 0; }
  ol { padding-left: 20px; color: #cbd5e1; font-size: 14px; line-height: 1.7; }
</style>
</head>
<body>
<div class="card">
  <h1>XMCharles 手机 HTTPS 抓包配置</h1>
  <p>确保手机和电脑连接到同一个 Wi-Fi 局域网。</p>
  <div class="box">
    代理服务器：%s<br>
    代理端口：%d
  </div>
  <a class="btn" href="/cert/download">下载 XMCharles Root CA 证书 (.crt)</a>
  <ol>
    <li><strong>设置 Wi-Fi 代理</strong>：进入手机 Wi-Fi 详情 → 配置代理（手动）→ 填入上方服务器 IP 与端口。</li>
    <li><strong>iOS 信任证书</strong>：下载描述文件后，打开「设置 → 通用 → VPN 与设备管理」安装，再进入「设置 → 通用 → 关于本机 → 证书信任设置」开启完全信任。</li>
    <li><strong>Android 信任证书</strong>：打开「设置 → 安全/更多安全设置 → 加密与凭据 → 安装证书 → CA 证书」，选择刚下载的 <code>xmcharles-ca.crt</code>。</li>
  </ol>
</div>
</body>
</html>`, hostOnly, proxyPort)
}

func (s *Server) handleInstallWindowsCert(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	msg, err := s.certMgr.InstallToWindowsUserStore()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"ok":          false,
			"message":     msg,
			"error":       err.Error(),
			"caInstalled": s.certMgr.IsInstalledInWindowsUserStore(),
		})
		return
	}
	s.broadcastState()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"message":     msg,
		"caInstalled": s.certMgr.IsInstalledInWindowsUserStore(),
	})
}

func (s *Server) handleAndroidDevices(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, s.androidMgr.Status())
}

func (s *Server) handleAndroidProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Serial        string `json:"serial"`
		Enabled       bool   `json:"enabled"`
		ProxyAddr     string `json:"proxyAddr"`
		UseUSBReverse bool   `json:"useUSBReverse"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	res, err := s.androidMgr.SetProxy(body.Serial, body.Enabled, body.ProxyAddr, body.UseUSBReverse, s.proxySrv.Port())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, res)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleAndroidCert(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Serial string `json:"serial"`
		Mode   string `json:"mode"` // "user" or "system"
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	res, err := s.androidMgr.InstallCert(body.Serial, body.Mode)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, res)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleQuit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	if s.onQuit != nil {
		go func() {
			time.Sleep(150 * time.Millisecond)
			s.onQuit()
		}()
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// discoverLANIPs returns sorted IPv4 LAN addresses suitable for mobile proxy configuration.
func discoverLANIPs() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var primary []string
	var secondary []string

	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		nameLower := strings.ToLower(iface.Name)
		isVirtual := strings.Contains(nameLower, "vethernet") ||
			strings.Contains(nameLower, "vmware") ||
			strings.Contains(nameLower, "virtualbox") ||
			strings.Contains(nameLower, "docker") ||
			strings.Contains(nameLower, "wsl") ||
			strings.Contains(nameLower, "tailscale") ||
			strings.Contains(nameLower, "zerotier")

		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() {
				continue
			}
			s := ip4.String()
			if isVirtual {
				secondary = append(secondary, s)
			} else {
				primary = append(primary, s)
			}
		}
	}
	return append(primary, secondary...)
}
