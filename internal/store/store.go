package store

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"xmcharles/internal/model"
)

const DefaultMaxFlows = 5000

// Store manages captured flows in memory and fans out live events to SSE subscribers.
type Store struct {
	mu       sync.RWMutex
	flows    []*model.Flow
	byID     map[int64]*model.Flow
	maxFlows int
	nextID   atomic.Int64
	nextWSID atomic.Int64

	subMu       sync.RWMutex
	subscribers map[chan model.Event]struct{}
}

func New(maxFlows int) *Store {
	if maxFlows <= 0 {
		maxFlows = DefaultMaxFlows
	}
	return &Store{
		flows:       make([]*model.Flow, 0, 256),
		byID:        make(map[int64]*model.Flow, 256),
		maxFlows:    maxFlows,
		subscribers: make(map[chan model.Event]struct{}),
	}
}

func (s *Store) NextID() int64 {
	return s.nextID.Add(1)
}

func (s *Store) Add(flow *model.Flow) {
	if flow.ID == 0 {
		flow.ID = s.NextID()
	}
	s.mu.Lock()
	if len(s.flows) >= s.maxFlows {
		evictCount := s.maxFlows / 10
		if evictCount < 1 {
			evictCount = 1
		}
		for i := 0; i < evictCount; i++ {
			delete(s.byID, s.flows[i].ID)
		}
		s.flows = append(s.flows[:0], s.flows[evictCount:]...)
	}
	s.flows = append(s.flows, flow)
	s.byID[flow.ID] = flow
	summary := flow.Summary()
	s.mu.Unlock()

	s.Broadcast(model.Event{
		Type: "flow_add",
		Data: summary,
	})
}

func (s *Store) Update(flow *model.Flow) {
	s.mu.RLock()
	_, ok := s.byID[flow.ID]
	summary := flow.Summary()
	s.mu.RUnlock()
	if !ok {
		return
	}
	s.Broadcast(model.Event{
		Type: "flow_update",
		Data: summary,
	})
}

func (s *Store) AppendWSMessage(flowID int64, msg model.WSMessage) {
	msg.ID = s.nextWSID.Add(1)
	if msg.Timestamp.IsZero() {
		msg.Timestamp = time.Now()
	}

	s.mu.Lock()
	flow, ok := s.byID[flowID]
	if ok {
		const maxWSMessagesPerFlow = 2000
		if len(flow.WSMessages) >= maxWSMessagesPerFlow {
			flow.WSMessages = append(flow.WSMessages[:0], flow.WSMessages[200:]...)
		}
		flow.WSMessages = append(flow.WSMessages, msg)
		if msg.Direction == "send" {
			flow.ReqSize += msg.Size
		} else {
			flow.ResSize += msg.Size
		}
	}
	var summary model.FlowSummary
	if ok {
		summary = flow.Summary()
	}
	s.mu.Unlock()

	if !ok {
		return
	}

	s.Broadcast(model.Event{
		Type: "ws_message",
		Data: map[string]any{
			"flowId":  flowID,
			"message": msg,
			"summary": summary,
		},
	})
}

func (s *Store) Get(id int64) (*model.Flow, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	f, ok := s.byID[id]
	if !ok {
		return nil, false
	}
	// Shallow clone with copied WSMessages slice for safe JSON marshaling.
	cp := *f
	if len(f.WSMessages) > 0 {
		cp.WSMessages = make([]model.WSMessage, len(f.WSMessages))
		copy(cp.WSMessages, f.WSMessages)
	}
	return &cp, true
}

func (s *Store) ListSummaries() []model.FlowSummary {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.FlowSummary, len(s.flows))
	for i, f := range s.flows {
		out[i] = f.Summary()
	}
	return out
}

func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.flows)
}

func (s *Store) Clear() {
	s.mu.Lock()
	s.flows = s.flows[:0]
	s.byID = make(map[int64]*model.Flow, 256)
	s.mu.Unlock()

	s.Broadcast(model.Event{
		Type: "clear",
		Data: map[string]any{"ok": true},
	})
}

func (s *Store) ClearHost(host string) int {
	s.mu.Lock()
	kept := make([]*model.Flow, 0, len(s.flows))
	removed := 0
	for _, f := range s.flows {
		if strings.EqualFold(f.Host, host) {
			delete(s.byID, f.ID)
			removed++
		} else {
			kept = append(kept, f)
		}
	}
	s.flows = kept
	s.mu.Unlock()

	if removed > 0 {
		s.Broadcast(model.Event{
			Type: "clear_host",
			Data: map[string]any{"host": host, "removed": removed},
		})
	}
	return removed
}

func (s *Store) Subscribe() chan model.Event {
	ch := make(chan model.Event, 256)
	s.subMu.Lock()
	s.subscribers[ch] = struct{}{}
	s.subMu.Unlock()
	return ch
}

func (s *Store) Unsubscribe(ch chan model.Event) {
	s.subMu.Lock()
	delete(s.subscribers, ch)
	s.subMu.Unlock()
	close(ch)
}

func (s *Store) Broadcast(ev model.Event) {
	s.subMu.RLock()
	defer s.subMu.RUnlock()
	for ch := range s.subscribers {
		select {
		case ch <- ev:
		default:
			// Drop if subscriber buffer is full so proxy latency is never impacted.
		}
	}
}

// ExportHAR builds a HAR 1.2 JSON document for all flows (or a filtered list of IDs).
func (s *Store) ExportHAR(ids []int64) ([]byte, error) {
	s.mu.RLock()
	var selected []*model.Flow
	if len(ids) == 0 {
		selected = make([]*model.Flow, len(s.flows))
		copy(selected, s.flows)
	} else {
		for _, id := range ids {
			if f, ok := s.byID[id]; ok {
				selected = append(selected, f)
			}
		}
	}
	s.mu.RUnlock()

	entries := make([]map[string]any, 0, len(selected))
	for _, f := range selected {
		if f.Request == nil {
			continue
		}
		entries = append(entries, flowToHAREntry(f))
	}

	har := map[string]any{
		"log": map[string]any{
			"version": "1.2",
			"creator": map[string]any{
				"name":    "XMCharles",
				"version": "1.0.0",
			},
			"entries": entries,
		},
	}
	return json.MarshalIndent(har, "", "  ")
}

func flowToHAREntry(f *model.Flow) map[string]any {
	reqHeaders := headerToHARList(f.Request.Headers)
	queryString := make([]map[string]string, 0)
	if parsed, err := url.Parse(f.Request.URL); err == nil {
		q := parsed.Query()
		keys := make([]string, 0, len(q))
		for k := range q {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			for _, v := range q[k] {
				queryString = append(queryString, map[string]string{"name": k, "value": v})
			}
		}
	}

	harReq := map[string]any{
		"method":      f.Request.Method,
		"url":         f.Request.URL,
		"httpVersion": f.Request.Proto,
		"cookies":     []any{},
		"headers":     reqHeaders,
		"queryString": queryString,
		"headersSize": -1,
		"bodySize":    f.ReqSize,
	}
	if f.Request.Body != nil && (f.Request.Body.Text != "" || f.Request.Body.Base64 != "") {
		postData := map[string]any{
			"mimeType": f.Request.ContentType,
		}
		if f.Request.Body.IsBinary {
			postData["text"] = f.Request.Body.Base64
		} else {
			postData["text"] = f.Request.Body.Text
		}
		harReq["postData"] = postData
	}

	harRes := map[string]any{
		"status":      0,
		"statusText":  "",
		"httpVersion": "HTTP/1.1",
		"cookies":     []any{},
		"headers":     []any{},
		"content": map[string]any{
			"size":     0,
			"mimeType": "",
		},
		"redirectURL": "",
		"headersSize": -1,
		"bodySize":    f.ResSize,
	}
	if f.Response != nil {
		content := map[string]any{
			"size":     f.ResSize,
			"mimeType": f.Response.ContentType,
		}
		if f.Response.Body != nil {
			if f.Response.Body.IsBinary {
				content["text"] = f.Response.Body.Base64
				content["encoding"] = "base64"
			} else {
				content["text"] = f.Response.Body.Text
			}
		}
		statusText := f.Response.Status
		if parts := strings.SplitN(statusText, " ", 2); len(parts) == 2 {
			statusText = parts[1]
		}
		harRes = map[string]any{
			"status":      f.Response.StatusCode,
			"statusText":  statusText,
			"httpVersion": f.Response.Proto,
			"cookies":     []any{},
			"headers":     headerToHARList(f.Response.Headers),
			"content":     content,
			"redirectURL": f.Response.Headers.Get("Location"),
			"headersSize": -1,
			"bodySize":    f.ResSize,
		}
	}

	return map[string]any{
		"startedDateTime": f.StartTime.UTC().Format(time.RFC3339Nano),
		"time":            f.DurationMs,
		"request":         harReq,
		"response":        harRes,
		"cache":           map[string]any{},
		"timings": map[string]any{
			"send":    0,
			"wait":    f.DurationMs,
			"receive": 0,
		},
	}
}

func headerToHARList(h http.Header) []map[string]string {
	if len(h) == 0 {
		return []map[string]string{}
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]map[string]string, 0, len(keys))
	for _, k := range keys {
		for _, v := range h[k] {
			out = append(out, map[string]string{"name": k, "value": v})
		}
	}
	return out
}

// BuildCurl generates a ready-to-run curl command for a flow.
func BuildCurl(f *model.Flow) string {
	if f == nil || f.Request == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("curl")
	if f.Request.Method != "" && f.Request.Method != "GET" {
		fmt.Fprintf(&b, " -X %s", shellQuote(f.Request.Method))
	}
	fmt.Fprintf(&b, " %s", shellQuote(f.Request.URL))

	keys := make([]string, 0, len(f.Request.Headers))
	for k := range f.Request.Headers {
		lower := strings.ToLower(k)
		if lower == "content-length" || lower == "host" || lower == "connection" || lower == "proxy-connection" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range f.Request.Headers[k] {
			fmt.Fprintf(&b, " \\\n  -H %s", shellQuote(fmt.Sprintf("%s: %s", k, v)))
		}
	}
	if f.Request.Body != nil && f.Request.Body.Text != "" && !f.Request.Body.IsBinary {
		fmt.Fprintf(&b, " \\\n  --data-raw %s", shellQuote(f.Request.Body.Text))
	}
	return b.String()
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}
