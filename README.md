# XMCharles

轻量级、专为 Windows 打造的 **HTTP / HTTPS / WebSocket 抓包工具**（类似 Charles，专注抓包分析，单文件 `.exe` 零外部依赖）。

## 核心功能

- **HTTP / HTTPS 实时抓包**：支持动态签发域名证书进行 HTTPS 解密，自动解码 `gzip` / `deflate` / `br (Brotli)` / `zstd` 响应体。
- **双视图浏览**：支持 Charles 经典 **Sequence（时序列表）** 与 **Structure（域名树形）** 视图切换。
- **Windows 系统代理一键接管**：点击顶部「系统代理」按钮即可修改 WinINet 系统代理，程序正常退出或按 `Ctrl+C` 时会自动恢复原有代理设置（并在 `%APPDATA%\XMCharles\sysproxy_backup.json` 保留快照防止断网）。
- **HTTPS 解密规则 & 上游代理**：
  - 支持「解密全部域名（排除黑名单）」和「仅解密白名单」两种模式，支持 `*.example.com` 通配符；
  - 右键请求可一键「跳过 SSL」以应对 SSL Pinning；
  - 支持配置上游 HTTP 代理（如 `http://127.0.0.1:7890`），方便与 Clash / V2Ray / 公司代理联用。
- **手机 / 局域网抓包**：默认监听 `0.0.0.0:8888`，控制台自动识别本机局域网 IP 并生成扫码下载证书二维码，也支持手机浏览器配置代理后直接访问 `http://xmcharles.local/ssl` 或 `http://chls.pro/ssl` 下载 Root CA。
- **Android 设备 ADB 一键管理**：
  - 自动发现 USB / 无线 ADB 连接的 Android 设备并显示型号、系统版本、当前代理状态；
  - **一键 Toggle 设备代理到任意指定地址**（`host:port`），内置本机局域网 IP、USB 反向转发（`adb reverse` 免同 Wi-Fi 直连 `127.0.0.1:8888`）、模拟器 `10.0.2.2:8888` 快捷填入，关闭或退出 XMCharles 时自动清理代理与反向转发并恢复直连；
  - **一键给 Android 设备安装 XMCharles 根证书**：支持「用户证书（通用免 Root，推送至手机并拉起系统安装/安全设置）」与「系统证书（需 `adb root`，自动计算 `<hash>.0` 并兼容 Android 14+ APEX Conscrypt 与 Android 13 及以下）」。
- **WebSocket 实时帧捕获**：支持 `ws://` 和 `wss://` 双向文本/二进制帧解析与实时展示。
- **开发者分析与导出**：
  - Request/Response 分屏查看（Overview / Headers / Query / Cookies / JSON 语法高亮 / 表单表格 / 图片预览 / Hex / Raw）；
  - 关键词、正则、请求方法、状态码、内容类型多维过滤；
  - 一键复制 URL、复制为 `cURL`、导出标准 **HAR 1.2** 文件。

## 快速使用

1. **构建可执行文件**：
   ```powershell
   go build -ldflags="-s -w" -o XMCharles.exe .
   ```
2. **启动**：
   直接双击 `XMCharles.exe`（或在终端运行 `.\XMCharles.exe`），程序会自动以独立应用窗口（Edge/Chrome App 模式）打开控制台 `http://127.0.0.1:8889`。
3. **开启 HTTPS 抓包**：
   - 点击右上角「证书 / 手机抓包」→「一键安装到 Windows 根证书」（在 Windows 弹出的安全确认窗中点击「是」），安装后重启浏览器生效；
   - 点击顶部「系统代理」开关即可开始抓包。

## 命令行参数

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `-proxy-addr` | `0.0.0.0:8888` | 代理监听地址（改为 `127.0.0.1:8888` 可仅限本机） |
| `-ui-addr` | `0.0.0.0:8889` | 控制台与手机证书下载页地址（控制台和 API 严格限制仅本机回环可访问） |
| `-auto-sysproxy` | `false` | 启动时自动接管 Windows 系统代理 |
| `-upstream` | `""` | 上游 HTTP 代理地址（例如 `http://127.0.0.1:7890`） |
| `-no-browser` | `false` | 启动时不自动弹出桌面窗口 |
| `-max-flows` | `5000` | 内存中最多保留的抓包条数 |
| `-data-dir` | `%APPDATA%\XMCharles` | 根证书与系统代理备份存储目录 |
