//go:build windows

package sysproxy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

const (
	internetSettingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

	internetOptionSettingsChanged = 39
	internetOptionRefresh         = 37

	regSZ    = 1
	regDWORD = 4
)

var (
	advapi32            = syscall.NewLazyDLL("advapi32.dll")
	procRegSetValueExW  = advapi32.NewProc("RegSetValueExW")
	procRegDeleteValueW = advapi32.NewProc("RegDeleteValueW")

	wininet                = syscall.NewLazyDLL("wininet.dll")
	procInternetSetOptionW = wininet.NewProc("InternetSetOptionW")
)

type proxySnapshot struct {
	HasEnable   bool   `json:"hasEnable"`
	ProxyEnable uint32 `json:"proxyEnable"`

	HasServer   bool   `json:"hasServer"`
	ProxyServer string `json:"proxyServer"`

	HasOverride   bool   `json:"hasOverride"`
	ProxyOverride string `json:"proxyOverride"`
}

// Manager safely toggles Windows WinINet user proxy settings and restores prior state on exit.
type Manager struct {
	mu         sync.Mutex
	backupPath string
	active     bool
	backup     *proxySnapshot
	lastServer string
}

func NewManager(dataDir string) *Manager {
	m := &Manager{
		backupPath: filepath.Join(dataDir, "sysproxy_backup.json"),
	}
	// If a previous run left a backup file and system proxy still points to us, recover backup info.
	if b, err := os.ReadFile(m.backupPath); err == nil {
		var snap proxySnapshot
		if json.Unmarshal(b, &snap) == nil {
			m.backup = &snap
		}
	}
	return m
}

func (m *Manager) IsActive() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.active
}

// Enable sets Windows system proxy to proxyAddr (e.g. "127.0.0.1:8888").
func (m *Manager) Enable(proxyAddr string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.active {
		snap, err := readCurrentSnapshot()
		if err != nil {
			return fmt.Errorf("read current proxy settings: %w", err)
		}
		// Only overwrite backup if we don't already have an unrestored backup from an abnormal exit.
		if m.backup == nil {
			m.backup = snap
			if data, err := json.MarshalIndent(snap, "", "  "); err == nil {
				_ = os.WriteFile(m.backupPath, data, 0o600)
			}
		}
	}

	override := "localhost;127.0.0.1;<local>"
	if err := writeProxySettings(1, proxyAddr, override); err != nil {
		return err
	}
	notifyWinINet()
	m.active = true
	m.lastServer = proxyAddr
	return nil
}

// Disable restores the exact Windows system proxy settings captured before Enable().
func (m *Manager) Disable() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.backup != nil {
		if err := restoreSnapshot(m.backup); err != nil {
			return err
		}
		m.backup = nil
		_ = os.Remove(m.backupPath)
	} else {
		// No prior snapshot; simply disable proxy safely.
		if err := setRegDWORD("ProxyEnable", 0); err != nil {
			return err
		}
	}
	notifyWinINet()
	m.active = false
	m.lastServer = ""
	return nil
}

// RestoreIfActive should be called on process shutdown so the user never loses internet access.
func (m *Manager) RestoreIfActive() error {
	m.mu.Lock()
	active := m.active
	m.mu.Unlock()
	if !active {
		return nil
	}
	return m.Disable()
}

func openInternetSettingsKey(access uint32) (syscall.Handle, error) {
	pathPtr, err := syscall.UTF16PtrFromString(internetSettingsKey)
	if err != nil {
		return 0, err
	}
	var h syscall.Handle
	if err := syscall.RegOpenKeyEx(syscall.HKEY_CURRENT_USER, pathPtr, 0, access, &h); err != nil {
		return 0, err
	}
	return h, nil
}

func readCurrentSnapshot() (*proxySnapshot, error) {
	h, err := openInternetSettingsKey(syscall.KEY_QUERY_VALUE)
	if err != nil {
		return nil, err
	}
	defer syscall.RegCloseKey(h)

	snap := &proxySnapshot{}
	if v, ok := queryRegDWORD(h, "ProxyEnable"); ok {
		snap.HasEnable = true
		snap.ProxyEnable = v
	}
	if v, ok := queryRegSZ(h, "ProxyServer"); ok {
		snap.HasServer = true
		snap.ProxyServer = v
	}
	if v, ok := queryRegSZ(h, "ProxyOverride"); ok {
		snap.HasOverride = true
		snap.ProxyOverride = v
	}
	return snap, nil
}

func restoreSnapshot(snap *proxySnapshot) error {
	h, err := openInternetSettingsKey(syscall.KEY_SET_VALUE)
	if err != nil {
		return err
	}
	defer syscall.RegCloseKey(h)

	if snap.HasEnable {
		if err := setRegDWORDHandle(h, "ProxyEnable", snap.ProxyEnable); err != nil {
			return err
		}
	} else {
		_ = setRegDWORDHandle(h, "ProxyEnable", 0)
	}

	if snap.HasServer {
		if err := setRegSZHandle(h, "ProxyServer", snap.ProxyServer); err != nil {
			return err
		}
	} else {
		_ = deleteRegValueHandle(h, "ProxyServer")
	}

	if snap.HasOverride {
		if err := setRegSZHandle(h, "ProxyOverride", snap.ProxyOverride); err != nil {
			return err
		}
	} else {
		_ = deleteRegValueHandle(h, "ProxyOverride")
	}
	return nil
}

func writeProxySettings(enable uint32, server, override string) error {
	h, err := openInternetSettingsKey(syscall.KEY_SET_VALUE)
	if err != nil {
		return err
	}
	defer syscall.RegCloseKey(h)

	if err := setRegSZHandle(h, "ProxyServer", server); err != nil {
		return err
	}
	if err := setRegSZHandle(h, "ProxyOverride", override); err != nil {
		return err
	}
	if err := setRegDWORDHandle(h, "ProxyEnable", enable); err != nil {
		return err
	}
	return nil
}

func setRegDWORD(name string, val uint32) error {
	h, err := openInternetSettingsKey(syscall.KEY_SET_VALUE)
	if err != nil {
		return err
	}
	defer syscall.RegCloseKey(h)
	return setRegDWORDHandle(h, name, val)
}

func queryRegDWORD(h syscall.Handle, name string) (uint32, bool) {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, false
	}
	var typ uint32
	var val uint32
	size := uint32(unsafe.Sizeof(val))
	err = syscall.RegQueryValueEx(h, namePtr, nil, &typ, (*byte)(unsafe.Pointer(&val)), &size)
	if err != nil || typ != regDWORD {
		return 0, false
	}
	return val, true
}

func queryRegSZ(h syscall.Handle, name string) (string, bool) {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return "", false
	}
	var typ uint32
	var size uint32
	if err := syscall.RegQueryValueEx(h, namePtr, nil, &typ, nil, &size); err != nil || size == 0 {
		return "", false
	}
	buf := make([]uint16, size/2+1)
	if err := syscall.RegQueryValueEx(h, namePtr, nil, &typ, (*byte)(unsafe.Pointer(&buf[0])), &size); err != nil {
		return "", false
	}
	return syscall.UTF16ToString(buf), true
}

func setRegDWORDHandle(h syscall.Handle, name string, val uint32) error {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	r1, _, _ := procRegSetValueExW.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(namePtr)),
		0,
		uintptr(regDWORD),
		uintptr(unsafe.Pointer(&val)),
		uintptr(unsafe.Sizeof(val)),
	)
	if r1 != 0 {
		return syscall.Errno(r1)
	}
	return nil
}

func setRegSZHandle(h syscall.Handle, name, val string) error {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	encoded := utf16.Encode([]rune(val + "\x00"))
	r1, _, _ := procRegSetValueExW.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(namePtr)),
		0,
		uintptr(regSZ),
		uintptr(unsafe.Pointer(&encoded[0])),
		uintptr(len(encoded)*2),
	)
	if r1 != 0 {
		return syscall.Errno(r1)
	}
	return nil
}

func deleteRegValueHandle(h syscall.Handle, name string) error {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	r1, _, _ := procRegDeleteValueW.Call(uintptr(h), uintptr(unsafe.Pointer(namePtr)))
	if r1 != 0 {
		return syscall.Errno(r1)
	}
	return nil
}

func notifyWinINet() {
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionRefresh, 0, 0)
}
