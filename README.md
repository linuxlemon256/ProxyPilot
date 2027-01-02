<div align="center">

<img src="./assets/proxypilot.ico" alt="ProxyPilot Logo" width="72" height="72" />

# ProxyPilot

**A lightweight Windows desktop proxy tunnel manager, 3-stage multi-hop chain builder, and anti-leak application launcher.**

[![Release](https://img.shields.io/github/v/release/linuxlemon256/ProxyPilot?style=flat-square&color=blue)](https://github.com/linuxlemon256/ProxyPilot/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg?style=flat-square)](./LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20(x64)-0078D6?style=flat-square&logo=windows)](https://github.com/linuxlemon256/ProxyPilot/releases)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Core](https://img.shields.io/badge/Core-Mihomo%20%2F%20Paramiko-6f42c1?style=flat-square)](https://github.com/MetaCubeX/mihomo)

**English** | [简体中文](./README_CN.md)

[Features](#-key-features) • [Protocols](#-supported-protocols) • [Getting Started](#-getting-started) • [CLI & Workflows](#-usage--cli) • [FAQ](#-faq)

</div>

---

## Table of Contents

- [Overview](#-overview)
- [Architecture](#-architecture)
- [Key Features](#-key-features)
- [Supported Protocols](#-supported-protocols)
- [Getting Started](#-getting-started)
  - [Option 1: Download Prebuilt Binary (Recommended)](#option-1-download-prebuilt-binary-recommended)
  - [Option 2: Run from Source](#option-2-run-from-source)
  - [Option 3: Build Standalone Executable](#option-3-build-standalone-executable)
- [Usage & CLI](#-usage--cli)
- [Project Structure](#-project-structure)
- [Security & Privacy](#-security--privacy)
- [FAQ](#-faq)
- [Contributing](#-contributing)
- [License](#-license)

---

## 📖 Overview

**ProxyPilot** is built with **Python + Tkinter + Mihomo** for Windows users who need strict outbound interface isolation, visual multi-hop proxy chaining, and verifiable exit-region integrity without modifying global system-wide routing for unrelated apps.

Typical use cases:
- **Multi-NIC Traffic Isolation**: Keep daily work traffic on an organizational intranet adapter while locking proxy tunnels exclusively to a dedicated WAN/hotspot/router NIC.
- **3-Stage Multi-Hop Chaining**: Visually assemble `Entry → Relay Pool → Final Exit` pipelines with automatic failover (`fallback`) or lowest-latency selection (`url-test`).
- **Anti-Leak App Launching**: Launch isolated Chromium/Electron browsers and desktop applications with WebRTC/DNS leak protection, fail-closed PAC/TUN rules, and independent profiles.

---

## 🏗 Architecture

```mermaid
flowchart LR
    Apps["Isolated Apps & Browsers<br/>(Chromium Flags · Clean Env · PAC/TUN)"] --> Local["Local Proxy Entry<br/>127.0.0.1:17890"]
    Local --> Engine["ProxyPilot Engine<br/>(Mihomo Core / Local Bridge / SSH)"]
    Engine -->|"NIC Lock + HNetCfg COM Firewall"| NIC["Selected Physical NIC<br/>(e.g. WLAN / Dedicated LAN)"]
    NIC --> Pipeline["3-Stage Pipeline<br/>① Entry → ② Relay Pool → ③ Final Exit"]
    Pipeline --> Guard["Exit & Google GeoIP Guard<br/>(IPv4/IPv6 · YouTube GL · Search · Gemini · OAuth2)"]
```

---

## ✨ Key Features

### Multi-Hop & Protocol Engine
- **10 Proxy Protocols**: Native support for SSH (key & Paramiko password keepalive), HTTP/HTTPS, SOCKS5, VLESS (TLS / Reality), VMess, Trojan, Shadowsocks, Hysteria2, Mieru, and AnyTLS.
- **Share-Link & Local YAML Import**: One-click import from standard share URIs or local Clash/Mihomo YAML subscription files (strictly local read-only parsing; zero automatic network fetches).
- **3-Stage Visual Pipeline**: Chain `① Entry → ② Relay Pool → ③ Final Exit` via Mihomo `dialer-proxy` with `fallback` and `url-test` relay pool strategies.

### Physical NIC Locking & Firewall Hardening
- **Strict Interface Binding**: Bind proxy outbound connections to a specific Windows IPv4 adapter (`interface-name` + `source_address`), preventing traffic from spilling onto restricted or organizational networks.
- **Session-Scoped Windows Firewall Guard**: Optional **Auto Firewall Hard Lock** powered by the native `HNetCfg.FwPolicy2` COM API. Writes new outbound allow/block rules before removing old ones, hot-updates on DHCP IP changes, and automatically cleans up on disconnect or exit.
- **5-Step NIC Isolation Audit**: Built-in live audit tool displaying process TCP connections and verifying outbound interface alignment across Mihomo, SSH, and HTTP/SOCKS5 bridge sessions.

### Interface-Bound Speed Testing & GeoIP Verification
- **Dual-Mode Batch Speed Test**: Test local subscription nodes concurrently through the selected physical NIC in either **Fast Mode** (HTTP `gstatic/generate_204` + `unified-delay`) or **Strict Mode** (Google HTTPS), automatically inheriting subscription `proxy-server-nameserver` to avoid domestic DNS racing.
- **Google GeoIP & Service Guard**: Verifies IPv4/IPv6 exit addresses, IPv6 leak status, YouTube `INNERTUBE_CONTEXT_GL`, Google Search ccTLD redirect, Gemini availability, and OAuth2 latency.
- **One-Click Node Curation**: Promote the **Top 3 fastest nodes** directly into the Relay Pool or run batch **Google GeoIP** checks across candidates.

### App Isolation & Native Windows 11 UX
- **Per-App Profiles & Shortcuts**: Bind specific apps to dedicated profiles, apply Chromium/Electron anti-leak flags, manage a global shared domain list, and generate headless `--launch` desktop shortcuts.
- **Native Win32 System Tray**: Pure `ctypes` tray icon with color-coded connection status, automatic Explorer-restart recovery, and single-instance wakeup.
- **Modern Desktop Polish**: Light / Dark theme switching with Win11 immersive title bar (`DwmSetWindowAttribute`), DPAPI encrypted credentials, **SHA-256 verified auto-update**, and 5 UI languages (`English`, `简体中文`, `日本語`, `한국어`, `Español`).

---

## 🔌 Supported Protocols

| Protocol | Backend Engine | Transport / Security Highlights | Share URI Scheme |
| :--- | :--- | :--- | :--- |
| **SSH** | OpenSSH / Paramiko | Key file or password auth, keepalive | `ssh://` |
| **HTTP / HTTPS** | Local Bridge / Mihomo | Basic Auth, TLS | `http://`, `https://` |
| **SOCKS5** | Local Bridge / Mihomo | Username/Password auth, UDP | `socks5://` |
| **VLESS** | Mihomo | TLS, Reality, XTLS-Vision, WS, gRPC | `vless://` |
| **VMess** | Mihomo | Auto/AES-128-GCM, TLS, WS, gRPC | `vmess://` |
| **Trojan** | Mihomo | TLS, WS, gRPC | `trojan://` |
| **Shadowsocks** | Mihomo | AEAD & 2022 ciphers | `ss://` |
| **Hysteria2** | Mihomo | QUIC, obfs, bandwidth control | `hy2://`, `hysteria2://` |
| **Mieru** | Mihomo | TCP/UDP multiplexing | `mierus://` |
| **AnyTLS** | Mihomo | TLS padding & multiplexing | `anytls://` |

---

## 🚀 Getting Started

### Prerequisites

- **OS**: Windows 10 / 11 (64-bit)
- **Mihomo Core** *(required for VLESS, VMess, Trojan, SS, Hysteria2, Mieru, AnyTLS, TUN mode, and Batch Speed Test)*: Download `mihomo-windows-amd64.exe` from [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo/releases) and rename it to `mihomo.exe`.
- **Python 3.11+** *(only required if running from source or building locally)*

### Option 1: Download Prebuilt Binary (Recommended)

1. Download `ProxyPilot.exe` from the [GitHub Releases](https://github.com/linuxlemon256/ProxyPilot/releases) page.
2. Launch `ProxyPilot.exe` and click **Mihomo Core… → Download Latest** to automatically fetch and install the latest official `mihomo.exe` into `./bin/mihomo.exe` (supports optional GitHub mirror prefixes and active local proxy).
   - Or manually place `mihomo.exe` in `./mihomo.exe`, `./bin/mihomo.exe`, or system `PATH`.

### Option 2: Run from Source

```powershell
git clone https://github.com/linuxlemon256/ProxyPilot.git
cd ProxyPilot
pip install -r requirements.txt
python main.py
```

Run the unit test suite:

```powershell
python -m unittest discover -v
```

### Option 3: Build Standalone Executable

```powershell
pip install pyinstaller
python scripts/build.py
```

Or invoke PyInstaller directly:

```powershell
python -m PyInstaller --noconfirm --clean --onefile --windowed --name ProxyPilot `
  --paths src --icon assets/proxypilot.ico --add-data "assets/proxypilot.ico;." main.py
```

The standalone binary will be generated at `dist/ProxyPilot.exe`.

---

## 💻 Usage & CLI

### Typical Multi-NIC Isolation Workflow

1. **Select Physical NIC**: Choose your dedicated outbound interface (e.g. WLAN or a secondary proxy router NIC) in the network binding dropdown.
2. **Import or Configure Nodes**: Paste share links or open a local Clash/Mihomo YAML file to browse and batch-test nodes through the selected NIC.
3. **Assemble Pipeline (Optional)**: Assign `① Entry`, `② Relay Pool`, and `③ Final Exit` nodes, or use a single direct node.
4. **Enable Firewall Guard (Optional)**: Turn on **Auto Firewall Hard Lock** (requires elevation) to strictly block non-selected NICs during active sessions.
5. **Verify & Launch**: Run the **5-Step NIC Audit** and **Google GeoIP Check**, then launch isolated apps or desktop shortcuts.

### Command-Line Arguments

| Argument | Alias | Description |
| :--- | :--- | :--- |
| `--minimized` | `-m`, `--background` | Start ProxyPilot minimized to the Windows system tray. |
| `--launch` | `-l` | Headlessly launch a configured application with its bound proxy profile. |
| `--profile "<name>"` | — | Target profile name (used with `--launch`). |
| `--app "<name>"` | — | Target application name (used with `--launch`). |
| `--restart` | `-r` | Restart the target application if it is already running (used with `--launch`). |

Example headless shortcut command:

```powershell
ProxyPilot.exe --launch --restart --profile "Work-US" --app "Chrome"
```

---

## 📂 Project Structure

```text
ProxyPilot/
├── assets/
│   └── proxypilot.ico           # Application and system tray icon
├── scripts/
│   └── build.py                 # PyInstaller packaging helper
├── src/
│   ├── proxypilot.py            # Main GUI application, pipeline engine, NIC audit & CLI launcher
│   ├── proxy_protocols.py       # 10-protocol schemas, URI/YAML parsers, Mihomo config & local bridges
│   ├── exit_guard.py            # IPv4/IPv6 leak checks & Google GeoIP/YouTube/Gemini/OAuth2 verifier
│   ├── tray_helper.py           # Native Win32 ctypes system tray & single-instance IPC wakeup
│   ├── credential_store.py      # Windows DPAPI encrypted credential storage
│   ├── ssh_password_tunnel.py   # Paramiko SSH password tunnel with keepalive
│   ├── mihomo_downloader.py     # Built-in one-click Mihomo Windows binary downloader
│   ├── app_updater.py           # SHA-256 verified GitHub Releases auto-updater & self-swapper
│   ├── process_guard.py         # Win32 Job Object child-process lifecycle guard
│   └── i18n.py                  # Multi-language localization (en, zh_CN, ja, ko, es)
├── tests/
│   ├── __init__.py              # Test bootstrap exposing src/ to unittest discovery
│   ├── test_proxypilot.py       # Core engine & GUI logic unit tests
│   ├── test_features.py         # Multi-hop, DNS anti-leak, NIC audit & firewall unit tests
│   └── test_i18n.py             # Localization consistency tests
├── main.py                      # Application entry point
├── requirements.txt             # Python dependencies
├── LICENSE                      # MIT License
├── README.md                    # English documentation
└── README_CN.md                 # Simplified Chinese documentation
```

---

## 🔒 Security & Privacy

- **Local DPAPI Encryption**: All saved SSH and proxy passwords are encrypted locally using Windows DPAPI (`CryptProtectData`), scoped strictly to the current Windows user account.
- **Zero Telemetry**: No analytics, no crash-report uploads, and no background cloud syncing. Local subscription YAML browsing is strictly read-only.
- **Clean Session Teardown**: Session-scoped Windows Firewall rules are tracked by deterministic rule names and removed automatically when disconnecting or exiting.
- **Intended Use**: Designed for lawful network engineering, multi-NIC traffic isolation, and privacy protection.

---

## ❓ FAQ

<details>
<summary><strong>When does ProxyPilot require Administrator privileges?</strong></summary>

Standard proxy modes (local HTTP/SOCKS5, PAC, isolated app launching, and batch speed testing) work **without** Administrator privileges. Elevation (UAC) is only needed if you enable **TUN mode** or **Auto Firewall Hard Lock** (`HNetCfg.FwPolicy2`).

</details>

<details>
<summary><strong>Why does Windows SmartScreen warn about ProxyPilot.exe?</strong></summary>

`ProxyPilot.exe` is packaged from Python using PyInstaller without a paid Authenticode code-signing certificate. You can verify the SHA-256 checksum on the Releases page or build the executable yourself from source.

</details>

<details>
<summary><strong>Do I need mihomo.exe for SSH / HTTP / SOCKS5?</strong></summary>

No. Pure SSH, HTTP/HTTPS, and SOCKS5 tunnels can run via ProxyPilot's built-in engines. `mihomo.exe` is required for VLESS, VMess, Trojan, Shadowsocks, Hysteria2, Mieru, AnyTLS, multi-hop chaining, TUN mode, and batch speed testing.

</details>

---

## 🤝 Contributing

Contributions, bug reports, and pull requests are welcome!

1. Fork the repository and create a feature branch (`git checkout -b feat/your-feature`).
2. Add or update unit tests and ensure `python -m unittest discover -v` passes completely.
3. Open a Pull Request with a clear summary of your changes.

---

## 📄 License

Distributed under the **MIT License**. See [LICENSE](./LICENSE) for details.
