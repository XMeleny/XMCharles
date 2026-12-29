package android

import (
	"testing"

	"xmcharles/internal/cert"
)

func TestParseADBDevices(t *testing.T) {
	sample := `List of devices attached
* daemon not running; starting now at tcp:5037
* daemon started successfully
R5CR123456A            device product:o1q model:SM_G9910 device:o1q transport_id:1
192.168.1.88:5555      device model:Pixel_8 product:shiba
ABC999                 unauthorized transport_id:2
emulator-5554          offline
`
	devs := parseADBDevices(sample)
	if len(devs) != 4 {
		t.Fatalf("expected 4 devices, got %d: %+v", len(devs), devs)
	}
	if devs[0].Serial != "R5CR123456A" || devs[0].State != "device" || devs[0].Model != "SM_G9910" || devs[0].Product != "o1q" {
		t.Fatalf("unexpected device[0]: %+v", devs[0])
	}
	if devs[1].Serial != "192.168.1.88:5555" || devs[1].Model != "Pixel_8" {
		t.Fatalf("unexpected device[1]: %+v", devs[1])
	}
	if devs[2].State != "unauthorized" || devs[2].Model != "ABC999" {
		t.Fatalf("unexpected device[2]: %+v", devs[2])
	}
	if devs[3].Serial != "emulator-5554" || devs[3].State != "offline" {
		t.Fatalf("unexpected device[3]: %+v", devs[3])
	}
}

func TestNormalizeProxySetting(t *testing.T) {
	cases := map[string]string{
		"":                   "",
		"null":               "",
		"NULL\n":             "",
		":0":                 "",
		"0:0":                "",
		" 192.168.1.10:8888": "192.168.1.10:8888",
		"127.0.0.1:8888\r\n": "127.0.0.1:8888",
	}
	for in, want := range cases {
		if got := normalizeProxySetting(in); got != want {
			t.Errorf("normalizeProxySetting(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestValidateProxyAddr(t *testing.T) {
	valid := []struct {
		in   string
		addr string
		port int
	}{
		{"192.168.1.10:8888", "192.168.1.10:8888", 8888},
		{"http://10.0.2.2:8888/", "10.0.2.2:8888", 8888},
		{"127.0.0.1:9090", "127.0.0.1:9090", 9090},
	}
	for _, tc := range valid {
		addr, port, err := validateProxyAddr(tc.in)
		if err != nil || addr != tc.addr || port != tc.port {
			t.Errorf("validateProxyAddr(%q) = (%q, %d, %v), want (%q, %d, nil)", tc.in, addr, port, err, tc.addr, tc.port)
		}
	}

	invalid := []string{
		"",
		"192.168.1.10",
		":8888",
		"192.168.1.10:0",
		"192.168.1.10:70000",
		"192.168.1.10;rm -rf /:8888",
		"bad host:8888",
	}
	for _, in := range invalid {
		if _, _, err := validateProxyAddr(in); err == nil {
			t.Errorf("validateProxyAddr(%q) expected error, got nil", in)
		}
	}
}

func TestAndroidCertHash(t *testing.T) {
	cm, err := cert.NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	h := cm.AndroidSubjectHash()
	if len(h) != 8 {
		t.Fatalf("expected 8-char hex hash, got %q", h)
	}
	for _, c := range h {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			t.Fatalf("hash %q contains non-hex char %q", h, c)
		}
	}
}

func TestIsLocalProxyTarget(t *testing.T) {
	localIPs := []string{"10.40.112.46", "192.168.1.5"}
	if !isLocalProxyTarget("127.0.0.1:8888", 8888, localIPs) {
		t.Error("expected 127.0.0.1:8888 to match")
	}
	if !isLocalProxyTarget("10.0.2.2:8888", 8888, localIPs) {
		t.Error("expected 10.0.2.2:8888 to match")
	}
	if !isLocalProxyTarget("10.40.112.46:8888", 8888, localIPs) {
		t.Error("expected LAN IP:8888 to match")
	}
	if isLocalProxyTarget("10.40.112.46:9999", 8888, localIPs) {
		t.Error("different port should not match")
	}
	if isLocalProxyTarget("8.8.8.8:8888", 8888, localIPs) {
		t.Error("foreign IP should not match")
	}
}

func TestManagedProxyPersistence(t *testing.T) {
	cm, err := cert.NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	m1 := NewManager(cm)
	m1.trackManagedProxy("DEV123", "192.168.1.99:7890", 7890)

	m2 := NewManager(cm)
	rec, ok := m2.untrackManagedProxy("DEV123")
	if !ok || rec.ProxyAddr != "192.168.1.99:7890" || rec.ReversePort != 7890 {
		t.Fatalf("expected persisted proxy record, got ok=%v rec=%+v", ok, rec)
	}
	m3 := NewManager(cm)
	if _, ok := m3.untrackManagedProxy("DEV123"); ok {
		t.Fatalf("expected record to be removed after untrack")
	}
}
