package cert

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	caCertFileName = "xmcharles-ca.crt"
	caKeyFileName  = "xmcharles-ca.key"
	caCommonName   = "XMCharles Proxy Root CA"
)

// Manager manages the local Root CA and dynamically signed leaf TLS certificates.
type Manager struct {
	dir        string
	certPath   string
	keyPath    string
	caCert     *x509.Certificate
	caKey      *rsa.PrivateKey
	caCertPEM  []byte
	caCertDER  []byte
	caTLSCert  tls.Certificate
	leafKey    *rsa.PrivateKey // Shared RSA key for fast leaf cert signing (standard proxy optimization)

	mu    sync.RWMutex
	cache map[string]*tls.Certificate
}

// DefaultDataDir returns %APPDATA%\XMCharles on Windows (or ~/.xmcharles elsewhere).
func DefaultDataDir() string {
	if appData := os.Getenv("APPDATA"); appData != "" {
		return filepath.Join(appData, "XMCharles")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".xmcharles")
	}
	return filepath.Join(".", "xmcharles-data")
}

// NewManager loads an existing Root CA from dir or generates and saves a new one.
func NewManager(dir string) (*Manager, error) {
	if dir == "" {
		dir = DefaultDataDir()
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create cert dir: %w", err)
	}

	m := &Manager{
		dir:      dir,
		certPath: filepath.Join(dir, caCertFileName),
		keyPath:  filepath.Join(dir, caKeyFileName),
		cache:    make(map[string]*tls.Certificate, 128),
	}

	if err := m.loadOrCreateCA(); err != nil {
		return nil, err
	}

	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key: %w", err)
	}
	m.leafKey = leafKey

	return m, nil
}

func (m *Manager) DataDir() string  { return m.dir }
func (m *Manager) CertPath() string { return m.certPath }
func (m *Manager) CACertPEM() []byte {
	out := make([]byte, len(m.caCertPEM))
	copy(out, m.caCertPEM)
	return out
}
func (m *Manager) CACertDER() []byte {
	out := make([]byte, len(m.caCertDER))
	copy(out, m.caCertDER)
	return out
}

// AndroidSubjectHash returns the OpenSSL subject_hash_old (8-char lowercase hex)
// used by Android for CA certificate filenames (<hash>.0).
func (m *Manager) AndroidSubjectHash() string {
	if m.caCert == nil {
		return ""
	}
	return SubjectHashOld(m.caCert.RawSubject)
}

// SubjectHashOld computes OpenSSL's X509_NAME_hash_old: little-endian uint32 of MD5(RawSubject).
func SubjectHashOld(rawSubject []byte) string {
	sum := md5.Sum(rawSubject)
	val := binary.LittleEndian.Uint32(sum[:4])
	return fmt.Sprintf("%08x", val)
}

func (m *Manager) loadOrCreateCA() error {
	certPEM, certErr := os.ReadFile(m.certPath)
	keyPEM, keyErr := os.ReadFile(m.keyPath)
	if certErr == nil && keyErr == nil {
		if err := m.parseCA(certPEM, keyPEM); err == nil {
			// Verify CA is still valid.
			if time.Now().Before(m.caCert.NotAfter.Add(-24 * time.Hour)) {
				return nil
			}
		}
	}
	return m.generateAndSaveCA()
}

func (m *Manager) parseCA(certPEM, keyPEM []byte) error {
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return errors.New("invalid CA cert PEM")
	}
	caCert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return err
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return errors.New("invalid CA key PEM")
	}
	var rsaKey *rsa.PrivateKey
	if k, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes); err == nil {
		rsaKey = k
	} else if kAny, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes); err == nil {
		var ok bool
		rsaKey, ok = kAny.(*rsa.PrivateKey)
		if !ok {
			return errors.New("CA key is not RSA")
		}
	} else {
		return err
	}

	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return err
	}

	m.caCert = caCert
	m.caKey = rsaKey
	m.caCertPEM = certPEM
	m.caCertDER = certBlock.Bytes
	m.caTLSCert = tlsCert
	return nil
}

func (m *Manager) generateAndSaveCA() error {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return fmt.Errorf("generate CA key: %w", err)
	}

	serial, err := randomSerial()
	if err != nil {
		return err
	}

	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return err
	}
	ski := sha1.Sum(pubDER)

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   caCommonName,
			Organization: []string{"XMCharles"},
			Country:      []string{"CN"},
		},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
		SubjectKeyId:          ski[:],
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return fmt.Errorf("create CA cert: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})

	if err := os.WriteFile(m.certPath, certPEM, 0o644); err != nil {
		return fmt.Errorf("write CA cert: %w", err)
	}
	if err := os.WriteFile(m.keyPath, keyPEM, 0o600); err != nil {
		return fmt.Errorf("write CA key: %w", err)
	}

	return m.parseCA(certPEM, keyPEM)
}

// GetCertificateForHost returns a cached or newly signed leaf certificate for host.
func (m *Manager) GetCertificateForHost(host string) (*tls.Certificate, error) {
	host = stripPort(strings.TrimSpace(strings.ToLower(host)))
	if host == "" {
		host = "localhost"
	}

	m.mu.RLock()
	if cert, ok := m.cache[host]; ok {
		m.mu.RUnlock()
		return cert, nil
	}
	m.mu.RUnlock()

	m.mu.Lock()
	defer m.mu.Unlock()
	if cert, ok := m.cache[host]; ok {
		return cert, nil
	}

	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}

	now := time.Now()
	// Keep validity <= 365 days for modern Chrome/Apple TLS compliance (<= 398 days).
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   host,
			Organization: []string{"XMCharles"},
		},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.AddDate(0, 12, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		AuthorityKeyId:        m.caCert.SubjectKeyId,
	}

	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, m.caCert, &m.leafKey.PublicKey, m.caKey)
	if err != nil {
		return nil, fmt.Errorf("sign leaf cert for %s: %w", host, err)
	}

	leafCert := &tls.Certificate{
		Certificate: [][]byte{derBytes, m.caCertDER},
		PrivateKey:  m.leafKey,
	}

	if len(m.cache) > 4096 {
		// Simple bound to avoid unbounded memory growth over long sessions.
		m.cache = make(map[string]*tls.Certificate, 256)
	}
	m.cache[host] = leafCert
	return leafCert, nil
}

// IsInstalledInWindowsUserStore checks whether XMCharles Root CA exists in CurrentUser Root store.
func (m *Manager) IsInstalledInWindowsUserStore() bool {
	if runtime.GOOS != "windows" {
		return false
	}
	out, err := exec.Command("certutil", "-user", "-store", "Root", caCommonName).CombinedOutput()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), caCommonName)
}

// InstallToWindowsUserStore triggers Windows' standard user-consent dialog (certutil -user -addstore Root).
// Windows shows a native security confirmation dialog to the user before trusting the root CA.
func (m *Manager) InstallToWindowsUserStore() (string, error) {
	if runtime.GOOS != "windows" {
		return "", errors.New("Windows certificate store install is only supported on Windows")
	}
	out, err := exec.Command("certutil", "-user", "-addstore", "Root", m.certPath).CombinedOutput()
	msg := strings.TrimSpace(string(out))
	if err != nil {
		if msg == "" {
			msg = err.Error()
		}
		return msg, fmt.Errorf("install CA certificate failed: %s", msg)
	}
	return msg, nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	if n.Sign() <= 0 {
		n = big.NewInt(1)
	}
	return n, nil
}

func stripPort(hostport string) string {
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
