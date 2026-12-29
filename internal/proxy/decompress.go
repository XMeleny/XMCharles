package proxy

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/base64"
	"io"
	"mime"
	"strings"
	"unicode/utf8"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"

	"xmcharles/internal/model"
)

const (
	MaxCaptureBodyBytes = 4 * 1024 * 1024 // 4 MB max captured per body
	MaxDecodeBodyBytes  = 8 * 1024 * 1024 // 8 MB max decoded text
)

// limitedBuffer captures up to limit bytes while tracking total bytes seen.
type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	total     int
	truncated bool
}

func newLimitedBuffer(limit int) *limitedBuffer {
	return &limitedBuffer{limit: limit}
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	l.total += n
	rem := l.limit - l.buf.Len()
	if rem > 0 {
		if n <= rem {
			l.buf.Write(p)
		} else {
			l.buf.Write(p[:rem])
			l.truncated = true
		}
	} else if n > 0 {
		l.truncated = true
	}
	return n, nil
}

func (l *limitedBuffer) Bytes() []byte {
	return l.buf.Bytes()
}

// buildBodyData decodes compressed HTTP bodies and classifies text vs binary safely.
func buildBodyData(raw []byte, rawTotal int, truncated bool, contentEncoding, contentType string) *model.BodyData {
	if rawTotal == 0 && len(raw) == 0 {
		return nil
	}

	encoding := strings.TrimSpace(strings.ToLower(contentEncoding))
	decoded := raw
	decodedTruncated := truncated

	if len(raw) > 0 && encoding != "" && encoding != "identity" && !truncated {
		if d, trunc, ok := decodeBody(raw, encoding); ok {
			decoded = d
			decodedTruncated = decodedTruncated || trunc
		}
	}

	isBinary := detectBinary(decoded, contentType)
	bd := &model.BodyData{
		RawSize:     rawTotal,
		Size:        len(decoded),
		Encoding:    encoding,
		ContentType: contentType,
		IsBinary:    isBinary,
		Truncated:   decodedTruncated,
	}

	if isBinary {
		// Cap base64 preview size at 2 MB to keep JSON payloads responsive.
		const maxB64Bytes = 2 * 1024 * 1024
		preview := decoded
		if len(preview) > maxB64Bytes {
			preview = preview[:maxB64Bytes]
			bd.Truncated = true
		}
		bd.Base64 = base64.StdEncoding.EncodeToString(preview)
	} else {
		bd.Text = string(decoded)
	}
	return bd
}

func decodeBody(raw []byte, encoding string) ([]byte, bool, bool) {
	// Handle chained encodings like "gzip" or "br" (use last/primary token).
	parts := strings.Split(encoding, ",")
	data := raw
	truncated := false

	for i := len(parts) - 1; i >= 0; i-- {
		enc := strings.TrimSpace(parts[i])
		var r io.Reader
		var closer func()

		switch enc {
		case "", "identity":
			continue
		case "gzip", "x-gzip":
			gr, err := gzip.NewReader(bytes.NewReader(data))
			if err != nil {
				return nil, false, false
			}
			r = gr
			closer = func() { _ = gr.Close() }
		case "deflate":
			fr := flate.NewReader(bytes.NewReader(data))
			r = fr
			closer = func() { _ = fr.Close() }
		case "br":
			r = brotli.NewReader(bytes.NewReader(data))
			closer = func() {}
		case "zstd":
			zr, err := zstd.NewReader(bytes.NewReader(data))
			if err != nil {
				return nil, false, false
			}
			r = zr
			closer = func() { zr.Close() }
		default:
			return nil, false, false
		}

		limited := io.LimitReader(r, MaxDecodeBodyBytes+1)
		out, err := io.ReadAll(limited)
		closer()
		if err != nil && len(out) == 0 {
			return nil, false, false
		}
		if len(out) > MaxDecodeBodyBytes {
			out = out[:MaxDecodeBodyBytes]
			truncated = true
		}
		data = out
	}

	return data, truncated, true
}

func detectBinary(data []byte, contentType string) bool {
	if len(data) == 0 {
		return false
	}

	mediaType := ""
	if contentType != "" {
		if mt, _, err := mime.ParseMediaType(contentType); err == nil {
			mediaType = strings.ToLower(mt)
		} else {
			mediaType = strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
		}
	}

	// Explicit binary MIME prefixes.
	if strings.HasPrefix(mediaType, "image/") ||
		strings.HasPrefix(mediaType, "audio/") ||
		strings.HasPrefix(mediaType, "video/") ||
		strings.HasPrefix(mediaType, "font/") ||
		mediaType == "application/octet-stream" ||
		mediaType == "application/pdf" ||
		mediaType == "application/zip" ||
		mediaType == "application/gzip" ||
		mediaType == "application/wasm" ||
		mediaType == "application/protobuf" ||
		mediaType == "application/x-protobuf" ||
		mediaType == "application/grpc" {
		if mediaType != "image/svg+xml" {
			return true
		}
	}

	// Explicit text MIME types.
	if strings.HasPrefix(mediaType, "text/") ||
		mediaType == "application/json" ||
		strings.HasSuffix(mediaType, "+json") ||
		mediaType == "application/xml" ||
		strings.HasSuffix(mediaType, "+xml") ||
		mediaType == "application/javascript" ||
		mediaType == "application/x-javascript" ||
		mediaType == "application/x-www-form-urlencoded" ||
		mediaType == "application/graphql" ||
		mediaType == "image/svg+xml" {
		return !utf8.Valid(sampleBytes(data, 4096))
	}

	// Fallback heuristic: check UTF-8 validity and null bytes on sample.
	sample := sampleBytes(data, 4096)
	if !utf8.Valid(sample) {
		return true
	}
	for _, b := range sample {
		if b == 0 {
			return true
		}
	}
	return false
}

func sampleBytes(data []byte, max int) []byte {
	if len(data) <= max {
		return data
	}
	// Avoid splitting a multi-byte UTF-8 rune at the cut point.
	s := data[:max]
	for len(s) > 0 && !utf8.Valid(s) && (max-len(s)) < 4 {
		s = s[:len(s)-1]
	}
	return s
}
