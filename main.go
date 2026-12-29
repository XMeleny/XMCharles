package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"

	"xmcharles/internal/android"
	"xmcharles/internal/cert"
	"xmcharles/internal/proxy"
	"xmcharles/internal/store"
	"xmcharles/internal/sysproxy"
	"xmcharles/internal/web"
)

func main() {
	proxyAddr := flag.String("proxy-addr", "0.0.0.0:8888", "HTTP/HTTPS proxy listen address")
	uiAddr := flag.String("ui-addr", "0.0.0.0:8889", "Web UI & mobile cert helper listen address (API restricted to localhost)")
	dataDir := flag.String("data-dir", "", "Directory for Root CA and state (default %APPDATA%\\XMCharles)")
	maxFlows := flag.Int("max-flows", store.DefaultMaxFlows, "Maximum number of captured flows kept in memory")
	upstream := flag.String("upstream", "", "Optional upstream HTTP proxy (e.g. http://127.0.0.1:7890)")
	autoSysProxy := flag.Bool("auto-sysproxy", false, "Automatically enable Windows system proxy on startup")
	noBrowser := flag.Bool("no-browser", false, "Do not automatically open the Web UI window on startup")
	flag.Parse()

	certMgr, err := cert.NewManager(*dataDir)
	if err != nil {
		log.Fatalf("Failed to initialize CA certificate manager: %v", err)
	}

	flowStore := store.New(*maxFlows)
	sysProxyMgr := sysproxy.NewManager(certMgr.DataDir())
	androidMgr := android.NewManager(certMgr)

	// Parse UI port ahead of time if specified, updated once web server binds.
	proxySrv := proxy.NewServer(*proxyAddr, 8889, certMgr, flowStore)
	if *upstream != "" {
		if err := proxySrv.SetUpstreamProxy(*upstream); err != nil {
			log.Fatalf("Invalid -upstream proxy: %v", err)
		}
	}
	if err := proxySrv.Start(); err != nil {
		log.Fatalf("Failed to start proxy server on %s: %v", *proxyAddr, err)
	}

	quitCh := make(chan struct{})
	var quitOnce sync.Once
	triggerQuit := func() {
		quitOnce.Do(func() { close(quitCh) })
	}

	webSrv := web.NewServer(*uiAddr, proxySrv, flowStore, certMgr, sysProxyMgr, androidMgr, triggerQuit)
	if err := webSrv.Start(); err != nil {
		_ = proxySrv.Close()
		log.Fatalf("Failed to start Web UI server on %s: %v", *uiAddr, err)
	}
	proxySrv.SetUIPort(webSrv.Port())

	if *autoSysProxy {
		if err := sysProxyMgr.Enable(fmt.Sprintf("127.0.0.1:%d", proxySrv.Port())); err != nil {
			log.Printf("Warning: failed to enable Windows system proxy: %v", err)
		}
	}

	uiURL := fmt.Sprintf("http://127.0.0.1:%d", webSrv.Port())
	fmt.Println("====================================================")
	fmt.Println("  XMCharles - HTTP/HTTPS/WebSocket Capture Proxy")
	fmt.Println("====================================================")
	fmt.Printf("  Proxy Listen : %s\n", proxySrv.Addr())
	fmt.Printf("  Web Console  : %s\n", uiURL)
	fmt.Printf("  Root CA Cert : %s\n", certMgr.CertPath())
	fmt.Println("  Press Ctrl+C to stop (Windows & Android proxies will be restored automatically).")
	fmt.Println("====================================================")

	if !*noBrowser {
		openAppWindow(uiURL)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	select {
	case <-sigCh:
		fmt.Println("\nShutting down XMCharles...")
	case <-quitCh:
		fmt.Println("\nQuit requested from UI. Shutting down XMCharles...")
	}

	if err := sysProxyMgr.RestoreIfActive(); err != nil {
		log.Printf("Warning: failed to restore Windows system proxy: %v", err)
	}
	androidMgr.CleanupAllProxies(proxySrv.Port())
	_ = webSrv.Close()
	_ = proxySrv.Close()
	fmt.Println("XMCharles stopped cleanly.")
}

// openAppWindow launches the Web UI in Edge/Chrome standalone app mode (--app=URL) on Windows.
func openAppWindow(url string) {
	if runtime.GOOS != "windows" {
		return
	}

	candidates := []string{
		filepath.Join(os.Getenv("ProgramFiles(x86)"), "Microsoft", "Edge", "Application", "msedge.exe"),
		filepath.Join(os.Getenv("ProgramFiles"), "Microsoft", "Edge", "Application", "msedge.exe"),
		filepath.Join(os.Getenv("ProgramFiles"), "Google", "Chrome", "Application", "chrome.exe"),
		filepath.Join(os.Getenv("ProgramFiles(x86)"), "Google", "Chrome", "Application", "chrome.exe"),
		filepath.Join(os.Getenv("LocalAppData"), "Google", "Chrome", "Application", "chrome.exe"),
	}

	for _, exe := range candidates {
		if exe == "" {
			continue
		}
		if _, err := os.Stat(exe); err == nil {
			cmd := exec.Command(exe,
				"--app="+url,
				"--window-size=1440,900",
			)
			if err := cmd.Start(); err == nil {
				return
			}
		}
	}

	// Fallback to default system browser.
	_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
}
