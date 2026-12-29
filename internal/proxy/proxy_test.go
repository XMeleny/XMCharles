package proxy_test

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/andybalholm/brotli"

	"xmcharles/internal/cert"
	"xmcharles/internal/model"
	"xmcharles/internal/proxy"
	"xmcharles/internal/store"
	"xmcharles/internal/sysproxy"
	"xmcharles/internal/web"
)

func setupTestEnv(t *testing.T) (*proxy.Server, *store.Store, *cert.Manager, *web.Server) {
	t.Helper()
	dir := t.TempDir()
	cm, err := cert.NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	st := store.New(1000)
	ps := proxy.NewServer("127.0.0.1:0", 0, cm, st)
	if err := ps.Start(); err != nil {
		t.Fatalf("proxy Start: %v", err)
	}
	t.Cleanup(func() { _ = ps.Close() })

	sp := sysproxy.NewManager(dir)
	ws := web.NewServer("127.0.0.1:0", ps, st, cm, sp, nil, nil)
	if err := ws.Start(); err != nil {
		t.Fatalf("web Start: %v", err)
	}
	t.Cleanup(func() { _ = ws.Close() })
	ps.SetUIPort(ws.Port())

	return ps, st, cm, ws
}

func TestHTTPProxyCaptureAndDecompression(t *testing.T) {
	ps, st, _, _ := setupTestEnv(t)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/gzip":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			gz := gzip.NewWriter(w)
			_, _ = gz.Write([]byte(`{"encoding":"gzip","ok":true}`))
			_ = gz.Close()
		case "/api/br":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "br")
			bw := brotli.NewWriter(w)
			_, _ = bw.Write([]byte(`{"encoding":"brotli","ok":true}`))
			_ = bw.Close()
		default:
			body, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Echo", "yes")
			_, _ = fmt.Fprintf(w, `{"method":%q,"query":%q,"body":%q}`, r.Method, r.URL.RawQuery, string(body))
		}
	}))
	defer upstream.Close()

	proxyURL, _ := url.Parse("http://" + ps.Addr())
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}

	// 1. POST JSON
	resp, err := client.Post(upstream.URL+"/items?page=2", "application/json", strings.NewReader(`{"name":"xmcharles"}`))
	if err != nil {
		t.Fatalf("POST failed: %v", err)
	}
	respBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(respBody), "xmcharles") {
		t.Fatalf("unexpected POST response: %d %s", resp.StatusCode, string(respBody))
	}

	// 2. Gzip response
	resp2, err := client.Get(upstream.URL + "/api/gzip")
	if err != nil {
		t.Fatalf("GET gzip failed: %v", err)
	}
	_, _ = io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()

	// 3. Brotli response
	req3, _ := http.NewRequest("GET", upstream.URL+"/api/br", nil)
	req3.Header.Set("Accept-Encoding", "br")
	resp3, err := client.Do(req3)
	if err != nil {
		t.Fatalf("GET br failed: %v", err)
	}
	_, _ = io.ReadAll(resp3.Body)
	_ = resp3.Body.Close()

	// Verify captured flows
	summaries := st.ListSummaries()
	if len(summaries) != 3 {
		t.Fatalf("expected 3 captured flows, got %d", len(summaries))
	}

	f1, ok := st.Get(summaries[0].ID)
	if !ok || f1.Request.Body == nil || !strings.Contains(f1.Request.Body.Text, "xmcharles") {
		t.Fatalf("POST request body not captured properly: %+v", f1)
	}

	f2, ok := st.Get(summaries[1].ID)
	if !ok || f2.Response.Body == nil || !strings.Contains(f2.Response.Body.Text, `"encoding":"gzip"`) {
		t.Fatalf("gzip response not decoded properly: %+v", f2.Response)
	}

	f3, ok := st.Get(summaries[2].ID)
	if !ok || f3.Response.Body == nil || !strings.Contains(f3.Response.Body.Text, `"encoding":"brotli"`) {
		t.Fatalf("brotli response not decoded properly: %+v", f3.Response)
	}

	// Verify HAR export & cURL builder
	harBytes, err := st.ExportHAR(nil)
	if err != nil {
		t.Fatalf("ExportHAR failed: %v", err)
	}
	var har map[string]any
	if err := json.Unmarshal(harBytes, &har); err != nil {
		t.Fatalf("invalid HAR JSON: %v", err)
	}
	curlCmd := store.BuildCurl(f1)
	if !strings.Contains(curlCmd, "curl") || !strings.Contains(curlCmd, "--data-raw") {
		t.Fatalf("unexpected curl command: %s", curlCmd)
	}
}

func TestHTTPSMITMAndBypass(t *testing.T) {
	ps, st, cm, _ := setupTestEnv(t)

	tlsUpstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"secure":true,"path":"`+r.URL.Path+`"}`)
	}))
	defer tlsUpstream.Close()

	// Trust the test upstream's self-signed cert in the proxy transport.
	upPool := x509.NewCertPool()
	upPool.AddCert(tlsUpstream.Certificate())
	ps.SetUpstreamRootCAs(upPool)

	// Trust XMCharles Root CA in the test client (just like a Windows browser after installing CA).
	clientPool := x509.NewCertPool()
	if !clientPool.AppendCertsFromPEM(cm.CACertPEM()) {
		t.Fatalf("failed to parse XMCharles CA PEM")
	}

	proxyURL, _ := url.Parse("http://" + ps.Addr())
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: clientPool},
		},
		Timeout: 5 * time.Second,
	}

	// 1. HTTPS MITM enabled: should decrypt and capture plaintext JSON.
	resp, err := client.Get(tlsUpstream.URL + "/secret-api")
	if err != nil {
		t.Fatalf("HTTPS MITM GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(body), `"secure":true`) {
		t.Fatalf("unexpected HTTPS response: %s", string(body))
	}

	summaries := st.ListSummaries()
	if len(summaries) != 1 || summaries[0].Scheme != "https" || summaries[0].Path != "/secret-api" {
		t.Fatalf("expected decrypted HTTPS flow, got %+v", summaries)
	}
	f, _ := st.Get(summaries[0].ID)
	if f.Response == nil || f.Response.Body == nil || !strings.Contains(f.Response.Body.Text, `"secure":true`) {
		t.Fatalf("HTTPS response body not captured: %+v", f)
	}

	// 2. Exclude host (SSL Bypass): should tunnel transparently!
	st.Clear()
	ps.SetSSLConfig(model.SSLConfig{
		Enabled:      true,
		Mode:         "all",
		ExcludeHosts: []string{"127.0.0.1"},
	})

	bypassClient := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: upPool}, // Direct upstream cert now!
		},
		Timeout: 5 * time.Second,
	}
	resp2, err := bypassClient.Get(tlsUpstream.URL + "/tunneled")
	if err != nil {
		t.Fatalf("HTTPS bypass GET failed: %v", err)
	}
	_, _ = io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	bypassClient.CloseIdleConnections()

	time.Sleep(50 * time.Millisecond)
	summaries2 := st.ListSummaries()
	if len(summaries2) != 1 || !summaries2[0].IsTunnel || summaries2[0].Method != "CONNECT" {
		t.Fatalf("expected CONNECT tunnel flow, got %+v", summaries2)
	}
}

func TestBuiltInCertRoutesAndWebAPI(t *testing.T) {
	ps, _, _, ws := setupTestEnv(t)

	proxyURL, _ := url.Parse("http://" + ps.Addr())
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}

	// Test mobile proxy convenience route http://xmcharles.local/ssl
	resp, err := client.Get("http://xmcharles.local/ssl")
	if err != nil {
		t.Fatalf("GET xmcharles.local/ssl failed: %v", err)
	}
	pemData, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(pemData), "BEGIN CERTIFICATE") {
		t.Fatalf("unexpected cert response: %d", resp.StatusCode)
	}

	// Test Web UI state & QR PNG endpoint
	uiBase := fmt.Sprintf("http://127.0.0.1:%d", ws.Port())
	stateResp, err := http.Get(uiBase + "/api/state")
	if err != nil || stateResp.StatusCode != 200 {
		t.Fatalf("GET /api/state failed: %v", err)
	}
	_ = stateResp.Body.Close()

	qrResp, err := http.Get(uiBase + "/cert/qr.png?ip=192.168.1.10")
	if err != nil || qrResp.StatusCode != 200 {
		t.Fatalf("GET /cert/qr.png failed: %v", err)
	}
	qrBytes, _ := io.ReadAll(qrResp.Body)
	_ = qrResp.Body.Close()
	if !bytes.HasPrefix(qrBytes, []byte{0x89, 'P', 'N', 'G'}) {
		t.Fatalf("expected valid PNG header from /cert/qr.png")
	}
}

func TestWebSocketCapture(t *testing.T) {
	ps, st, _, _ := setupTestEnv(t)

	// Minimal RFC 6455 echo server
	wsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ws listen: %v", err)
	}
	defer wsLn.Close()

	go func() {
		conn, err := wsLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		key := req.Header.Get("Sec-WebSocket-Key")
		h := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		accept := base64.StdEncoding.EncodeToString(h[:])
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)

		// Read one masked text frame from client and echo unmasked frame back
		var hdr [2]byte
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return
		}
		n := int(hdr[1] & 0x7F)
		var mask [4]byte
		_, _ = io.ReadFull(br, mask[:])
		payload := make([]byte, n)
		_, _ = io.ReadFull(br, payload)
		for i := range payload {
			payload[i] ^= mask[i%4]
		}

		reply := append([]byte("echo:"), payload...)
		out := []byte{0x81, byte(len(reply))}
		out = append(out, reply...)
		_, _ = conn.Write(out)
	}()

	// Connect via XMCharles HTTP proxy with Upgrade: websocket
	conn, err := net.DialTimeout("tcp", ps.Addr(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()

	wsHost := wsLn.Addr().String()
	upgradeReq := fmt.Sprintf("GET http://%s/chat HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", wsHost, wsHost)
	_, _ = io.WriteString(conn, upgradeReq)

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("expected 101 Switching Protocols, got err=%v resp=%+v", err, resp)
	}

	// Send masked text frame: "hello-ws"
	msg := []byte("hello-ws")
	mask := [4]byte{0x12, 0x34, 0x56, 0x78}
	frame := []byte{0x81, 0x80 | byte(len(msg))}
	frame = append(frame, mask[:]...)
	for i, b := range msg {
		frame = append(frame, b^mask[i%4])
	}
	_, _ = conn.Write(frame)

	// Read echoed unmasked frame
	var rhdr [2]byte
	if _, err := io.ReadFull(br, rhdr[:]); err != nil {
		t.Fatalf("read ws reply header: %v", err)
	}
	rlen := int(rhdr[1] & 0x7F)
	rpayload := make([]byte, rlen)
	if _, err := io.ReadFull(br, rpayload); err != nil {
		t.Fatalf("read ws reply payload: %v", err)
	}
	if string(rpayload) != "echo:hello-ws" {
		t.Fatalf("unexpected ws echo: %q", string(rpayload))
	}
	_ = conn.Close()

	// Wait briefly for pipe goroutines to record frames
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		sums := st.ListSummaries()
		if len(sums) == 1 && sums[0].WSCount >= 2 {
			f, _ := st.Get(sums[0].ID)
			if len(f.WSMessages) >= 2 && f.WSMessages[0].Payload == "hello-ws" && f.WSMessages[1].Payload == "echo:hello-ws" {
				return
			}
			// Ordering between goroutines might interleave; verify both exist
			var gotSend, gotRecv bool
			for _, m := range f.WSMessages {
				if m.Direction == "send" && m.Payload == "hello-ws" {
					gotSend = true
				}
				if m.Direction == "recv" && m.Payload == "echo:hello-ws" {
					gotRecv = true
				}
			}
			if gotSend && gotRecv {
				return
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	_ = binary.BigEndian // keep import reference clean if needed
	t.Fatalf("WebSocket frames were not captured in store: %+v", st.ListSummaries())
}
