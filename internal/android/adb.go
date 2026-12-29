package android

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"xmcharles/internal/cert"
)

const (
	defaultCommandTimeout = 15 * time.Second
	remoteUserCertPath    = "/sdcard/Download/xmcharles-ca.crt"
)

// Device describes an Android device detected via ADB.
type Device struct {
	Serial              string `json:"serial"`
	State               string `json:"state"`               // "device", "unauthorized", "offline", etc.
	Model               string `json:"model"`               // e.g. "Pixel_8"
	Product             string `json:"product"`             // e.g. "shiba"
	AndroidVersion      string `json:"androidVersion"`      // e.g. "14"
	SDKInt              int    `json:"sdkInt"`              // e.g. 34
	CurrentProxy        string `json:"currentProxy"`        // "" when disabled, otherwise "host:port"
	ProxyEnabled        bool   `json:"proxyEnabled"`
	SystemCertInstalled bool   `json:"systemCertInstalled"`
	CertFilename        string `json:"certFilename"` // "<hash>.0"
}

// StatusResponse summarizes ADB availability and all connected Android devices.
type StatusResponse struct {
	ADBAvailable bool     `json:"adbAvailable"`
	ADBPath      string   `json:"adbPath"`
	ADBError     string   `json:"adbError,omitempty"`
	CertFilename string   `json:"certFilename"`
	Devices      []Device `json:"devices"`
}

// ActionResult is returned by certificate installation or proxy toggle operations.
type ActionResult struct {
	OK      bool    `json:"ok"`
	Message string  `json:"message"`
	Details string  `json:"details,omitempty"`
	Device  *Device `json:"device,omitempty"`
}

type managedProxyRecord struct {
	ProxyAddr   string `json:"proxyAddr"`
	ReversePort int    `json:"reversePort,omitempty"`
}

// Manager interacts with USB/Wi-Fi connected Android devices via the official adb CLI.
type Manager struct {
	certMgr   *cert.Manager
	statePath string

	mu             sync.Mutex
	managedProxies map[string]managedProxyRecord // serial -> record
}

func NewManager(certMgr *cert.Manager) *Manager {
	m := &Manager{
		certMgr:        certMgr,
		statePath:      filepath.Join(certMgr.DataDir(), "android_proxies.json"),
		managedProxies: make(map[string]managedProxyRecord),
	}
	m.loadManagedProxies()
	return m
}

func (m *Manager) loadManagedProxies() {
	b, err := os.ReadFile(m.statePath)
	if err != nil {
		return
	}
	var saved map[string]managedProxyRecord
	if json.Unmarshal(b, &saved) == nil && saved != nil {
		m.managedProxies = saved
	}
}

func (m *Manager) saveManagedProxiesLocked() {
	if len(m.managedProxies) == 0 {
		_ = os.Remove(m.statePath)
		return
	}
	if b, err := json.MarshalIndent(m.managedProxies, "", "  "); err == nil {
		_ = os.WriteFile(m.statePath, b, 0o600)
	}
}

func (m *Manager) trackManagedProxy(serial, proxyAddr string, reversePort int) {
	m.mu.Lock()
	m.managedProxies[serial] = managedProxyRecord{
		ProxyAddr:   proxyAddr,
		ReversePort: reversePort,
	}
	m.saveManagedProxiesLocked()
	m.mu.Unlock()
}

func (m *Manager) untrackManagedProxy(serial string) (managedProxyRecord, bool) {
	m.mu.Lock()
	rec, ok := m.managedProxies[serial]
	if ok {
		delete(m.managedProxies, serial)
		m.saveManagedProxiesLocked()
	}
	m.mu.Unlock()
	return rec, ok
}

// FindADB locates adb on PATH or common Windows/macOS/Linux Android SDK directories.
func FindADB() (string, error) {
	if p, err := exec.LookPath("adb"); err == nil {
		return p, nil
	}

	exeName := "adb"
	if runtime.GOOS == "windows" {
		exeName = "adb.exe"
	}

	var candidates []string
	for _, envKey := range []string{"ANDROID_HOME", "ANDROID_SDK_ROOT"} {
		if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
			candidates = append(candidates, filepath.Join(v, "platform-tools", exeName))
		}
	}
	if localAppData := os.Getenv("LOCALAPPDATA"); localAppData != "" {
		candidates = append(candidates, filepath.Join(localAppData, "Android", "Sdk", "platform-tools", exeName))
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates,
			filepath.Join(home, "AppData", "Local", "Android", "Sdk", "platform-tools", exeName),
			filepath.Join(home, "Library", "Android", "sdk", "platform-tools", exeName),
			filepath.Join(home, "Android", "Sdk", "platform-tools", exeName),
		)
	}
	if runtime.GOOS == "windows" {
		candidates = append(candidates,
			`C:\Android\Sdk\platform-tools\adb.exe`,
			`D:\Android\Sdk\platform-tools\adb.exe`,
		)
	}

	for _, c := range candidates {
		if c == "" {
			continue
		}
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, nil
		}
	}
	return "", errors.New("未找到 adb，请安装 Android Platform-Tools 并将其加入系统 PATH（或设置 ANDROID_HOME）")
}

func (m *Manager) certFilename() string {
	h := m.certMgr.AndroidSubjectHash()
	if h == "" {
		return "xmcharles-ca.0"
	}
	return h + ".0"
}

// Status returns ADB availability and the refreshed list of connected Android devices.
func (m *Manager) Status() StatusResponse {
	resp := StatusResponse{
		CertFilename: m.certFilename(),
		Devices:      []Device{},
	}
	adbPath, err := FindADB()
	if err != nil {
		resp.ADBError = err.Error()
		return resp
	}
	resp.ADBAvailable = true
	resp.ADBPath = adbPath

	out, err := runADB(adbPath, defaultCommandTimeout, "devices", "-l")
	if err != nil {
		resp.ADBError = fmt.Sprintf("执行 adb devices 失败: %v (%s)", err, strings.TrimSpace(out))
		return resp
	}

	devices := parseADBDevices(out)
	for i := range devices {
		devices[i].CertFilename = resp.CertFilename
		if devices[i].State == "device" {
			m.populateDeviceDetails(adbPath, &devices[i])
		}
	}
	resp.Devices = devices
	return resp
}

// GetDevice refreshes details for a single device serial.
func (m *Manager) GetDevice(serial string) (*Device, error) {
	st := m.Status()
	if !st.ADBAvailable {
		return nil, errors.New(st.ADBError)
	}
	for i := range st.Devices {
		if st.Devices[i].Serial == serial {
			d := st.Devices[i]
			return &d, nil
		}
	}
	return nil, fmt.Errorf("未找到序列号为 %s 的 Android 设备", serial)
}

func (m *Manager) populateDeviceDetails(adbPath string, d *Device) {
	// Fetch model, Android release, SDK int, current global http_proxy, and cert presence in a single shell round-trip.
	certFile := m.certFilename()
	script := fmt.Sprintf(
		`echo "MODEL=$(getprop ro.product.model)"; `+
			`echo "REL=$(getprop ro.build.version.release)"; `+
			`echo "SDK=$(getprop ro.build.version.sdk)"; `+
			`echo "PROXY=$(settings get global http_proxy)"; `+
			`if [ -f "/apex/com.android.conscrypt/cacerts/%s" ] || [ -f "/system/etc/security/cacerts/%s" ]; then echo "SYSCERT=1"; else echo "SYSCERT=0"; fi`,
		certFile, certFile,
	)

	out, err := runADB(adbPath, 6*time.Second, "-s", d.Serial, "shell", script)
	if err != nil {
		return
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "MODEL":
			if v != "" {
				d.Model = v
			}
		case "REL":
			d.AndroidVersion = v
		case "SDK":
			if n, err := strconv.Atoi(v); err == nil {
				d.SDKInt = n
			}
		case "PROXY":
			d.CurrentProxy = normalizeProxySetting(v)
			d.ProxyEnabled = d.CurrentProxy != ""
		case "SYSCERT":
			d.SystemCertInstalled = v == "1"
		}
	}
}

// SetProxy enables or disables the Android global HTTP proxy on the target device.
// When enabled is true, proxyAddr must be a valid "host:port" (e.g. "192.168.1.10:8888" or "127.0.0.1:8888").
// If useUSBReverse is true (or host is 127.0.0.1/localhost) and localProxyPort > 0, it automatically configures `adb reverse`.
func (m *Manager) SetProxy(serial string, enabled bool, proxyAddr string, useUSBReverse bool, localProxyPort int) (ActionResult, error) {
	adbPath, err := FindADB()
	if err != nil {
		return ActionResult{OK: false, Message: err.Error()}, err
	}
	serial = strings.TrimSpace(serial)
	if serial == "" {
		return ActionResult{OK: false, Message: "请选择一个 Android 设备"}, errors.New("empty serial")
	}

	if !enabled {
		// Clear global proxy cleanly: setting ":0" first triggers Android's PROXY_CHANGE_ACTION immediately.
		clearCmd := "settings put global http_proxy :0; " +
			"settings delete global http_proxy; " +
			"settings delete global global_http_proxy_host; " +
			"settings delete global global_http_proxy_port; " +
			"settings delete global global_http_proxy_exclusion_list"
		out, err := runADB(adbPath, defaultCommandTimeout, "-s", serial, "shell", clearCmd)
		if err != nil {
			msg := fmt.Sprintf("关闭 Android 代理失败: %v (%s)", err, strings.TrimSpace(out))
			return ActionResult{OK: false, Message: msg, Details: out}, errors.New(msg)
		}
		if localProxyPort > 0 {
			_, _ = runADB(adbPath, 5*time.Second, "-s", serial, "reverse", "--remove", fmt.Sprintf("tcp:%d", localProxyPort))
		}
		if rec, ok := m.untrackManagedProxy(serial); ok && rec.ReversePort > 0 && rec.ReversePort != localProxyPort {
			_, _ = runADB(adbPath, 5*time.Second, "-s", serial, "reverse", "--remove", fmt.Sprintf("tcp:%d", rec.ReversePort))
		}
		dev, _ := m.GetDevice(serial)
		return ActionResult{
			OK:      true,
			Message: "已关闭 Android 设备代理并恢复直连",
			Device:  dev,
		}, nil
	}

	normalized, port, err := validateProxyAddr(proxyAddr)
	if err != nil {
		return ActionResult{OK: false, Message: err.Error()}, err
	}

	var details []string
	reversePort := 0
	hostOnly, _, _ := net.SplitHostPort(normalized)
	if (useUSBReverse || hostOnly == "127.0.0.1" || strings.EqualFold(hostOnly, "localhost")) && localProxyPort > 0 {
		revOut, revErr := runADB(adbPath, defaultCommandTimeout, "-s", serial, "reverse", fmt.Sprintf("tcp:%d", port), fmt.Sprintf("tcp:%d", localProxyPort))
		if revErr != nil {
			msg := fmt.Sprintf("配置 USB 端口转发 (adb reverse) 失败: %v (%s)", revErr, strings.TrimSpace(revOut))
			return ActionResult{OK: false, Message: msg, Details: revOut}, errors.New(msg)
		}
		reversePort = port
		details = append(details, fmt.Sprintf("已建立 USB 反向转发: 设备 tcp:%d -> 本机 tcp:%d", port, localProxyPort))
	}

	out, err := runADB(adbPath, defaultCommandTimeout, "-s", serial, "shell", "settings", "put", "global", "http_proxy", normalized)
	if err != nil {
		msg := fmt.Sprintf("设置 Android 代理失败: %v (%s)", err, strings.TrimSpace(out))
		return ActionResult{OK: false, Message: msg, Details: out}, errors.New(msg)
	}
	m.trackManagedProxy(serial, normalized, reversePort)
	details = append(details, fmt.Sprintf("已写入 settings global http_proxy = %s", normalized))

	dev, _ := m.GetDevice(serial)
	return ActionResult{
		OK:      true,
		Message: fmt.Sprintf("已开启 Android 设备代理：%s", normalized),
		Details: strings.Join(details, "\n"),
		Device:  dev,
	}, nil
}

// CleanupAllProxies clears global http_proxy and adb reverse rules on:
// 1) any Android device whose proxy was enabled via XMCharles (tracked across sessions), and
// 2) any currently connected Android device whose http_proxy points to this XMCharles instance.
func (m *Manager) CleanupAllProxies(localProxyPort int) {
	adbPath, err := FindADB()
	if err != nil {
		return
	}

	targets := make(map[string]int) // serial -> extra reversePort to remove

	m.mu.Lock()
	for serial, rec := range m.managedProxies {
		targets[serial] = rec.ReversePort
	}
	m.mu.Unlock()

	// Also inspect currently attached online devices pointing to our local proxy port.
	st := m.Status()
	localIPs := discoverLocalIPv4s()
	for _, dev := range st.Devices {
		if dev.State != "device" || !dev.ProxyEnabled {
			continue
		}
		if isLocalProxyTarget(dev.CurrentProxy, localProxyPort, localIPs) {
			if _, exists := targets[dev.Serial]; !exists {
				_, p, err := validateProxyAddr(dev.CurrentProxy)
				if err == nil {
					targets[dev.Serial] = p
				} else {
					targets[dev.Serial] = localProxyPort
				}
			}
		}
	}

	if len(targets) == 0 {
		return
	}

	clearCmd := "settings put global http_proxy :0; " +
		"settings delete global http_proxy; " +
		"settings delete global global_http_proxy_host; " +
		"settings delete global global_http_proxy_port; " +
		"settings delete global global_http_proxy_exclusion_list"

	for serial, revPort := range targets {
		if _, err := runADB(adbPath, 6*time.Second, "-s", serial, "shell", clearCmd); err != nil {
			log.Printf("Warning: failed to clear Android proxy on %s: %v", serial, err)
			continue
		}
		if localProxyPort > 0 {
			_, _ = runADB(adbPath, 4*time.Second, "-s", serial, "reverse", "--remove", fmt.Sprintf("tcp:%d", localProxyPort))
		}
		if revPort > 0 && revPort != localProxyPort {
			_, _ = runADB(adbPath, 4*time.Second, "-s", serial, "reverse", "--remove", fmt.Sprintf("tcp:%d", revPort))
		}
		m.untrackManagedProxy(serial)
		log.Printf("Cleared Android device proxy on %s", serial)
	}
}

func isLocalProxyTarget(proxyAddr string, localPort int, localIPs []string) bool {
	if localPort <= 0 {
		return false
	}
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(proxyAddr))
	if err != nil {
		return false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port != localPort {
		return false
	}
	hostLower := strings.ToLower(strings.TrimSpace(host))
	if hostLower == "127.0.0.1" || hostLower == "localhost" || hostLower == "10.0.2.2" {
		return true
	}
	for _, ip := range localIPs {
		if hostLower == strings.ToLower(ip) {
			return true
		}
	}
	return false
}

func discoverLocalIPv4s() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var ips []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok {
				if ip4 := ipNet.IP.To4(); ip4 != nil {
					ips = append(ips, ip4.String())
				}
			}
		}
	}
	return ips
}

// InstallCert installs XMCharles Root CA onto the Android device.
// mode:
//   - "user"   (default): pushes xmcharles-ca.crt to /sdcard/Download/ and launches Android CertInstaller / Security Settings.
//   - "system" (requires adb root): installs <hash>.0 into Android system cacerts (supports API 34+ APEX & <=33).
func (m *Manager) InstallCert(serial, mode string) (ActionResult, error) {
	adbPath, err := FindADB()
	if err != nil {
		return ActionResult{OK: false, Message: err.Error()}, err
	}
	serial = strings.TrimSpace(serial)
	if serial == "" {
		return ActionResult{OK: false, Message: "请选择一个 Android 设备"}, errors.New("empty serial")
	}

	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "user"
	}

	switch mode {
	case "user":
		return m.installUserCert(adbPath, serial)
	case "system":
		return m.installSystemCert(adbPath, serial)
	default:
		return ActionResult{OK: false, Message: "不支持的安装模式，仅支持 user 或 system"}, errors.New("invalid mode")
	}
}

func (m *Manager) installUserCert(adbPath, serial string) (ActionResult, error) {
	var logs []string

	// 1. Push CA certificate to /sdcard/Download/xmcharles-ca.crt
	pushOut, err := runADB(adbPath, defaultCommandTimeout, "-s", serial, "push", m.certMgr.CertPath(), remoteUserCertPath)
	if err != nil {
		msg := fmt.Sprintf("推送证书到手机失败: %v (%s)", err, strings.TrimSpace(pushOut))
		return ActionResult{OK: false, Message: msg, Details: pushOut}, errors.New(msg)
	}
	logs = append(logs, fmt.Sprintf("已推送证书至手机: %s", remoteUserCertPath))

	// Check device SDK version to pick the best Android Settings / CertInstaller intent.
	dev, _ := m.GetDevice(serial)
	sdkInt := 0
	if dev != nil {
		sdkInt = dev.SDKInt
	}

	if sdkInt > 0 && sdkInt <= 29 {
		// Android 10 and below: CertInstallerMain can directly open the cert file for confirmation.
		out, err := runADB(adbPath, defaultCommandTimeout, "-s", serial, "shell",
			"am", "start", "-n", "com.android.certinstaller/.CertInstallerMain",
			"-a", "android.credentials.INSTALL",
			"-t", "application/x-x509-ca-cert",
			"-d", "file://"+remoteUserCertPath,
		)
		if err == nil && !strings.Contains(strings.ToLower(out), "error") {
			logs = append(logs, "已拉起手机系统证书安装弹窗，请在手机屏幕输入锁屏密码并确认安装。")
			return ActionResult{
				OK:      true,
				Message: "证书已推送并已打开手机安装弹窗，请在手机上点击确认",
				Details: strings.Join(logs, "\n"),
				Device:  dev,
			}, nil
		}
	}

	// Android 11+ (or fallback): open Android Security Settings so user can select CA cert from Download folder.
	_, _ = runADB(adbPath, defaultCommandTimeout, "-s", serial, "shell", "am", "start", "-a", "android.settings.SECURITY_SETTINGS")
	logs = append(logs, "已自动打开手机「安全设置」页面。")
	logs = append(logs, "Android 11+ 需手动选择证书：请点击「加密与凭据 / 更多安全设置 → 安装证书 → CA 证书」，选择 Download 目录下的 xmcharles-ca.crt。")

	return ActionResult{
		OK:      true,
		Message: "证书已推送至手机 Download/xmcharles-ca.crt，请在手机屏幕完成信任安装",
		Details: strings.Join(logs, "\n"),
		Device:  dev,
	}, nil
}

func (m *Manager) installSystemCert(adbPath, serial string) (ActionResult, error) {
	var logs []string

	// Check whether adbd is already root, or try official `adb root` (only succeeds on userdebug/eng/emulator builds).
	uidOut, _ := runADB(adbPath, 6*time.Second, "-s", serial, "shell", "id", "-u")
	if strings.TrimSpace(uidOut) != "0" {
		rootOut, rootErr := runADB(adbPath, 10*time.Second, "-s", serial, "root")
		rootOutTrim := strings.TrimSpace(rootOut)
		if rootErr != nil || strings.Contains(strings.ToLower(rootOutTrim), "cannot run as root") {
			msg := "当前设备不支持 adb root（量产版系统不允许安装系统证书），请改用「安装为用户证书（免 Root）」模式"
			return ActionResult{OK: false, Message: msg, Details: rootOutTrim}, errors.New(msg)
		}
		logs = append(logs, "adb root: "+rootOutTrim)
		_, _ = runADB(adbPath, 15*time.Second, "-s", serial, "wait-for-device")
		uidOut2, _ := runADB(adbPath, 6*time.Second, "-s", serial, "shell", "id", "-u")
		if strings.TrimSpace(uidOut2) != "0" {
			msg := "设备未能切换到 root 模式，请改用「安装为用户证书（免 Root）」模式"
			return ActionResult{OK: false, Message: msg, Details: uidOut2}, errors.New(msg)
		}
	}

	certFile := m.certFilename()
	// Write temporary <hash>.0 PEM file locally to push.
	tmpFile := filepath.Join(m.certMgr.DataDir(), certFile)
	if err := os.WriteFile(tmpFile, m.certMgr.CACertPEM(), 0o644); err != nil {
		return ActionResult{OK: false, Message: "生成临时证书文件失败: " + err.Error()}, err
	}

	remoteTmp := "/data/local/tmp/" + certFile
	pushOut, err := runADB(adbPath, defaultCommandTimeout, "-s", serial, "push", tmpFile, remoteTmp)
	if err != nil {
		msg := fmt.Sprintf("推送系统证书临时文件失败: %v (%s)", err, strings.TrimSpace(pushOut))
		return ActionResult{OK: false, Message: msg, Details: pushOut}, errors.New(msg)
	}
	logs = append(logs, fmt.Sprintf("已推送 %s 至 %s", certFile, remoteTmp))

	// Install into system cacerts safely: try direct write if already rw; otherwise bind-mount a copy-up dir
	// (works on Android 14+ APEX Conscrypt and read-only /system without modifying system partitions).
	installScript := fmt.Sprintf(`set -e
CERT_NAME="%s"
SRC="/data/local/tmp/$CERT_NAME"

if [ -d /apex/com.android.conscrypt/cacerts ]; then
  TARGET="/apex/com.android.conscrypt/cacerts"
else
  TARGET="/system/etc/security/cacerts"
fi

# Try direct write first (succeeds when rw-mounted or already bind-mounted)
if cp "$SRC" "$TARGET/$CERT_NAME" 2>/dev/null; then
  chmod 644 "$TARGET/$CERT_NAME"
  chown root:root "$TARGET/$CERT_NAME" 2>/dev/null || true
  chcon u:object_r:system_file:s0 "$TARGET/$CERT_NAME" 2>/dev/null || true
  echo "MODE=direct TARGET=$TARGET"
else
  TMPDIR="/data/local/tmp/xmcharles-cacerts"
  rm -rf "$TMPDIR"
  mkdir -p "$TMPDIR"
  chmod 755 "$TMPDIR"
  cp -a "$TARGET/." "$TMPDIR/"
  cp "$SRC" "$TMPDIR/$CERT_NAME"
  chown -R root:root "$TMPDIR" 2>/dev/null || true
  chmod 644 "$TMPDIR"/* 2>/dev/null || true
  chcon -R u:object_r:system_file:s0 "$TMPDIR" 2>/dev/null || true
  mount --bind "$TMPDIR" "$TARGET"
  if [ "$TARGET" = "/apex/com.android.conscrypt/cacerts" ] && command -v nsenter >/dev/null 2>&1; then
    for zpid in $(pidof zygote 2>/dev/null) $(pidof zygote64 2>/dev/null); do
      nsenter --mount="/proc/$zpid/ns/mnt" -- mount --bind "$TMPDIR" "$TARGET" 2>/dev/null || true
    done
  fi
  echo "MODE=bind TARGET=$TARGET"
fi
`, certFile)

	out, err := runADB(adbPath, 20*time.Second, "-s", serial, "shell", installScript)
	if err != nil {
		msg := fmt.Sprintf("安装系统证书失败: %v (%s)", err, strings.TrimSpace(out))
		return ActionResult{OK: false, Message: msg, Details: strings.Join(append(logs, out), "\n")}, errors.New(msg)
	}
	logs = append(logs, strings.TrimSpace(out))

	dev, _ := m.GetDevice(serial)
	return ActionResult{
		OK:      true,
		Message: fmt.Sprintf("已将系统证书 %s 安装到调试设备（建议重启目标 App 生效）", certFile),
		Details: strings.Join(logs, "\n"),
		Device:  dev,
	}, nil
}

func runADB(adbPath string, timeout time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, adbPath, args...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.String(), err
}

func parseADBDevices(output string) []Device {
	var list []Device
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "List of devices") || strings.HasPrefix(line, "*") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		d := Device{
			Serial: fields[0],
			State:  fields[1],
		}
		for _, f := range fields[2:] {
			if k, v, ok := strings.Cut(f, ":"); ok {
				switch k {
				case "model":
					d.Model = v
				case "product":
					d.Product = v
				}
			}
		}
		if d.Model == "" {
			d.Model = d.Serial
		}
		list = append(list, d)
	}
	return list
}

func normalizeProxySetting(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" || strings.EqualFold(v, "null") || v == ":0" || v == "0:0" {
		return ""
	}
	return v
}

func validateProxyAddr(addr string) (string, int, error) {
	addr = strings.TrimSpace(addr)
	addr = strings.TrimPrefix(addr, "http://")
	addr = strings.TrimPrefix(addr, "https://")
	addr = strings.TrimSuffix(addr, "/")

	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, fmt.Errorf("代理地址格式无效，请使用 host:port（例如 192.168.1.10:8888）")
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return "", 0, errors.New("代理主机不能为空")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, errors.New("代理端口必须为 1-65535 之间的数字")
	}
	// Reject whitespace or shell metacharacters so shell argument is strictly safe.
	if strings.ContainsAny(host, " \t\r\n;|&$`\"'\\<>()") {
		return "", 0, errors.New("代理主机名包含非法字符")
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), port, nil
}
