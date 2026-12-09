# ProxyPilot

<p align="center">
  <strong>English</strong> | <a href="./README_CN.md">简体中文</a>
</p>

A lightweight Windows desktop proxy tunnel manager, multi-hop chain builder, and anti-leak application launcher built with **Python + Tkinter + Mihomo**.

---

## Architecture

```mermaid
flowchart LR
    Apps["Isolated Apps / Browsers\n(Chromium Flags + Clean Env + PAC/TUN)"] --> Local["Local Proxy Entry\n127.0.0.1:17890"]
    Local --> Engine["ProxyPilot Engine\n(Mihomo Core / Bridge / SSH)"]
    Engine -->|"NIC Lock + HNetCfg COM Firewall"| NIC["Selected Physical NIC\n(e.g. WLAN / LAN)"]
    NIC --> Pipeline["3-Stage Pipeline\n① Entry → ② Relay Pool → ③ Final Exit"]
    Pipeline --> Guard["Exit & Google GeoIP Guard\n(IPv4/IPv6 + YouTube GL + Search + Gemini + OAuth2)"]
```

---

## Key Features

- **10 Proxy Protocols & Share-Link / YAML Importer**
  - Supports **SSH** (key & Paramiko password tunnel with keepalive), **HTTP/HTTPS**, **SOCKS5**, **VLESS** (TLS / Reality), **VMess**, **Trojan**, **Shadowsocks (SS)**, **Hysteria2**, **Mieru**, and **AnyTLS**.
  - One-click import from share URIs (`vless://`, `vmess://`, `trojan://`, `ss://`, `hy2://`, `mierus://`, `http(s)://`, `socks5://`) or local Clash / Mihomo YAML subscription files (strictly local read-only, zero automatic network fetches).
- **3-Stage Multi-Hop Pipeline (`① Entry → ② Relay Pool → ③ Final Exit`)**
  - Visual pipeline builder supporting multi-node relay pools (`fallback` / `url-test`) chained via Mihomo `dialer-proxy`.
- **Physical NIC Locking + Session-Scoped Windows Firewall Guard**
  - Bind outbound traffic to a specific Windows IPv4 interface (`interface-name` + `source_address`), preventing proxy traffic from leaking onto restricted or organizational networks.
  - Optional **Auto Firewall Hard Lock** via native `HNetCfg.FwPolicy2` COM API: locks outbound source IPv4 on connect, hot-updates on DHCP IP changes, and cleans up automatically on disconnect/exit.
  - Built-in **5-Step NIC Isolation Audit** with live process TCP connection table (works across Mihomo, SSH, and HTTP/SOCKS5 bridge sessions).
- **Interface-Bound Dual-Mode Batch Speed Test & Google GeoIP Guard**
  - Batch-test local subscription nodes concurrently through the selected NIC using **Fast (HTTP `gstatic/generate_204` + `unified-delay`)** or **Strict (HTTPS `google.com/generate_204`)** mode.
  - Automatically inherits subscription `proxy-server-nameserver` without domestic DNS racing.
  - **Google GeoIP & Service Verification**: checks YouTube `INNERTUBE_CONTEXT_GL`, Google Search ccTLD redirect, Gemini availability, OAuth2 latency, and IPv6 leak status — plus one-click **Top 3 → Relay Pool** and batch **Check Google Geo**.
- **Anti-Leak App Isolation & Desktop Shortcuts**
  - Per-app profile binding, Chromium/Electron isolation flags (WebRTC & DNS leak protection), fail-closed PAC/TUN modes, global shared domain list, and headless `--launch` isolated desktop shortcuts.
- **Native Windows 11 Experience**
  - Native Win32 `ctypes` system tray (color-coded status badge, Explorer-restart recovery) + single-instance wakeup.
  - Light / Dark theme toggle with Win11 immersive title bar (`DwmSetWindowAttribute`), DPAPI encrypted credential storage, and 5 UI languages (`en`, `zh_CN`, `ja`, `ko`, `es`).

---

## Quick Start

### Requirements
- Windows 10 / 11 (x64)
- Python 3.11+
- [Mihomo](https://github.com/MetaCubeX/mihomo) (`mihomo.exe`) for VLESS / VMess / Trojan / SS / Hysteria2 / Mieru / AnyTLS / TUN / Batch Speed Test

### Run from Source
```powershell
pip install -r requirements.txt
python proxypilot.py
```

### Run Unit Tests
```powershell
python -m unittest discover -v
```

### Build Standalone `.exe`
```powershell
pip install pyinstaller
python -m PyInstaller --noconfirm --clean --onefile --windowed --name ProxyPilot `
  --icon proxypilot.ico --add-data "proxypilot.ico;." proxypilot.py
```

---

## Security & Privacy Notes
- All saved SSH and proxy passwords are encrypted locally using Windows **DPAPI** (`CryptProtectData`), scoped to the current Windows user account.
- No telemetry, no analytics, and no automatic cloud sync. Local subscription YAML browsing is strictly read-only.
- Intended for lawful network engineering, privacy protection, and multi-NIC traffic isolation.

## License
[MIT](LICENSE)
