package model

import (
	"net/http"
	"time"
)

// WSMessage represents a single WebSocket frame captured on a flow.
type WSMessage struct {
	ID        int64     `json:"id"`
	Direction string    `json:"direction"` // "send" (client->server) or "recv" (server->client)
	Opcode    int       `json:"opcode"`    // 1=text, 2=binary, 8=close, 9=ping, 10=pong
	Type      string    `json:"type"`      // "text", "binary", "close", "ping", "pong"
	Payload   string    `json:"payload"`   // UTF-8 text or base64 for binary
	IsBinary  bool      `json:"isBinary"`
	Size      int       `json:"size"`
	Timestamp time.Time `json:"timestamp"`
}

// BodyData holds captured HTTP body payload (decoded when applicable).
type BodyData struct {
	RawSize     int    `json:"rawSize"`     // Original wire byte length
	Size        int    `json:"size"`        // Captured/decoded byte length
	Encoding    string `json:"encoding"`    // Original Content-Encoding (gzip/br/zstd/deflate)
	ContentType string `json:"contentType"` // MIME type
	Text        string `json:"text,omitempty"`
	Base64      string `json:"base64,omitempty"`
	IsBinary    bool   `json:"isBinary"`
	Truncated   bool   `json:"truncated"`
}

// RequestData captures details of an HTTP request.
type RequestData struct {
	Method      string      `json:"method"`
	URL         string      `json:"url"`
	Proto       string      `json:"proto"`
	Host        string      `json:"host"`
	Path        string      `json:"path"`
	Query       string      `json:"query"`
	Headers     http.Header `json:"headers"`
	Body        *BodyData   `json:"body,omitempty"`
	ContentType string      `json:"contentType"`
}

// ResponseData captures details of an HTTP response.
type ResponseData struct {
	StatusCode  int         `json:"statusCode"`
	Status      string      `json:"status"`
	Proto       string      `json:"proto"`
	Headers     http.Header `json:"headers"`
	Body        *BodyData   `json:"body,omitempty"`
	ContentType string      `json:"contentType"`
}

// Flow represents a single captured HTTP/HTTPS/WebSocket/CONNECT transaction.
type Flow struct {
	ID          int64         `json:"id"`
	Scheme      string        `json:"scheme"`   // http, https, ws, wss, tunnel
	Method      string        `json:"method"`   // GET, POST, CONNECT, ...
	Host        string        `json:"host"`     // host or host:port
	Path        string        `json:"path"`     // request path
	URL         string        `json:"url"`      // full URL
	ClientAddr  string        `json:"clientAddr"`
	Status      string        `json:"status"`   // "active", "done", "error"
	StatusCode  int           `json:"statusCode"`
	ContentType string        `json:"contentType"`
	ReqSize     int           `json:"reqSize"`
	ResSize     int           `json:"resSize"`
	StartTime   time.Time     `json:"startTime"`
	EndTime     time.Time     `json:"endTime,omitempty"`
	DurationMs  int64         `json:"durationMs"`
	Error       string        `json:"error,omitempty"`
	IsWebSocket bool          `json:"isWebSocket"`
	IsTunnel    bool          `json:"isTunnel"`
	TLSVersion  string        `json:"tlsVersion,omitempty"`
	Request     *RequestData  `json:"request,omitempty"`
	Response    *ResponseData `json:"response,omitempty"`
	WSMessages  []WSMessage   `json:"wsMessages,omitempty"`
}

// FlowSummary is a lightweight representation streamed over SSE for the list/tree view.
type FlowSummary struct {
	ID          int64     `json:"id"`
	Scheme      string    `json:"scheme"`
	Method      string    `json:"method"`
	Host        string    `json:"host"`
	Path        string    `json:"path"`
	URL         string    `json:"url"`
	ClientAddr  string    `json:"clientAddr"`
	Status      string    `json:"status"`
	StatusCode  int       `json:"statusCode"`
	ContentType string    `json:"contentType"`
	ReqSize     int       `json:"reqSize"`
	ResSize     int       `json:"resSize"`
	StartTime   time.Time `json:"startTime"`
	DurationMs  int64     `json:"durationMs"`
	Error       string    `json:"error,omitempty"`
	IsWebSocket bool      `json:"isWebSocket"`
	IsTunnel    bool      `json:"isTunnel"`
	WSCount     int       `json:"wsCount"`
}

func (f *Flow) Summary() FlowSummary {
	return FlowSummary{
		ID:          f.ID,
		Scheme:      f.Scheme,
		Method:      f.Method,
		Host:        f.Host,
		Path:        f.Path,
		URL:         f.URL,
		ClientAddr:  f.ClientAddr,
		Status:      f.Status,
		StatusCode:  f.StatusCode,
		ContentType: f.ContentType,
		ReqSize:     f.ReqSize,
		ResSize:     f.ResSize,
		StartTime:   f.StartTime,
		DurationMs:  f.DurationMs,
		Error:       f.Error,
		IsWebSocket: f.IsWebSocket,
		IsTunnel:    f.IsTunnel,
		WSCount:     len(f.WSMessages),
	}
}

// SSLConfig controls HTTPS MITM decryption rules.
type SSLConfig struct {
	Enabled      bool     `json:"enabled"`      // Master toggle for HTTPS decryption
	Mode         string   `json:"mode"`         // "all" (decrypt all except excludes) or "include" (only includes)
	IncludeHosts []string `json:"includeHosts"` // Wildcard host patterns like "*.example.com"
	ExcludeHosts []string `json:"excludeHosts"` // Wildcard host patterns to bypass MITM
}

// Event is pushed over SSE to connected Web UI clients.
type Event struct {
	Type string `json:"type"` // "flow_add", "flow_update", "ws_message", "clear", "state"
	Data any    `json:"data"`
}

// AppState summarizes live proxy runtime status for the UI.
type AppState struct {
	Recording         bool      `json:"recording"`
	ProxyAddr         string    `json:"proxyAddr"`
	ProxyPort         int       `json:"proxyPort"`
	UIPort            int       `json:"uiPort"`
	SystemProxyActive bool      `json:"systemProxyActive"`
	SystemProxyError  string    `json:"systemProxyError,omitempty"`
	UpstreamProxy     string    `json:"upstreamProxy"`
	SSL               SSLConfig `json:"ssl"`
	CAInstalled       bool      `json:"caInstalled"`
	CAPath            string    `json:"caPath"`
	LANIPs            []string  `json:"lanIPs"`
	FlowCount         int       `json:"flowCount"`
}
