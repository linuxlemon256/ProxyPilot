<div align="center">

<img src="./assets/proxypilot.ico" alt="ProxyPilot Logo" width="72" height="72" />

# ProxyPilot

**轻量级 Windows 桌面代理隧道管理器、三段式多跳链路编排器与应用防泄漏启动工具**

[![Release](https://img.shields.io/github/v/release/linuxlemon256/ProxyPilot?style=flat-square&color=blue)](https://github.com/linuxlemon256/ProxyPilot/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg?style=flat-square)](./LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20(x64)-0078D6?style=flat-square&logo=windows)](https://github.com/linuxlemon256/ProxyPilot/releases)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Core](https://img.shields.io/badge/Core-Mihomo%20%2F%20Paramiko-6f42c1?style=flat-square)](https://github.com/MetaCubeX/mihomo)

[English](./README.md) | **简体中文**

[核心特性](#-核心特性) • [支持协议](#-支持协议) • [快速开始](#-快速开始) • [使用与命令行](#-使用与命令行) • [常见问题](#-常见问题)

</div>

---

## 目录

- [项目简介](#-项目简介)
- [工作架构](#-工作架构)
- [核心特性](#-核心特性)
- [支持协议](#-支持协议)
- [快速开始](#-快速开始)
  - [方式一：直接下载预编译版本（推荐）](#方式一直接下载预编译版本推荐)
  - [方式二：从源码运行](#方式二从源码运行)
  - [方式三：本地打包独立 `.exe`](#方式三本地打包独立-exe)
- [使用与命令行](#-使用与命令行)
- [项目结构](#-项目结构)
- [安全与隐私](#-安全与隐私)
- [常见问题](#-常见问题)
- [参与贡献](#-参与贡献)
- [开源协议](#-开源协议)

---

## 📖 项目简介

**ProxyPilot** 是一款基于 **Python + Tkinter + Mihomo** 构建的 Windows 桌面工具，专为需要**严格物理网口隔离**、**可视化多跳链路编排**以及**可验证出口归属地**的场景而设计，无需全局劫持无关软件的网络路由。

典型使用场景：
- **多网口流量隔离**：在组织内网与独立代理网卡（如 WLAN / 独立代理路由网口）并存的环境下，将代理出站流量严格锁定到指定物理网卡，防止串网泄露。
- **三段式多跳代理**：可视化组装 `① 入口 → ② 中转池 → ③ 落地出口` 链路，中转池支持自动故障转移（`fallback`）与低延迟择优（`url-test`）。
- **应用级防泄漏隔离**：为 Chromium/Electron 及桌面应用注入防 WebRTC/DNS 泄漏参数、独立配置环境与 Fail-Closed 严格 PAC/TUN 策略。

---

## 🏗 工作架构

```mermaid
flowchart LR
    Apps["隔离应用与浏览器<br/>(Chromium 防泄漏参数 · 干净环境 · PAC/TUN)"] --> Local["本地代理入口<br/>127.0.0.1:17890"]
    Local --> Engine["ProxyPilot 核心引擎<br/>(Mihomo Core / 本地桥接 / SSH)"]
    Engine -->|"网口锁定 + HNetCfg COM 防火墙"| NIC["指定物理网卡<br/>(如 WLAN / 独立代理网口)"]
    NIC --> Pipeline["三段式多跳链路<br/>① 入口 → ② 中转池 → ③ 落地出口"]
    Pipeline --> Guard["出口与 Google 归属地守卫<br/>(IPv4/IPv6 · YouTube GL · Search · Gemini · OAuth2)"]
```

---

## ✨ 核心特性

### 多跳链路与协议引擎
- **10 大代理协议**：原生支持 SSH（密钥 & Paramiko 密码隧道保活）、HTTP/HTTPS、SOCKS5、VLESS（TLS / Reality）、VMess、Trojan、Shadowsocks、Hysteria2、Mieru、AnyTLS。
- **分享链接与本地 YAML 一键导入**：支持直接粘贴主流协议分享链接，或只读加载本地 Clash / Mihomo 订阅 YAML 文件（纯本地解析，零联网拉取）。
- **三段式可视化编排**：底层通过 Mihomo `dialer-proxy` 无缝串联 `① 入口 → ② 中转池 → ③ 落地出口`，支持中转池 `fallback` 与 `url-test` 策略。

### 物理网口锁定与防火墙硬锁
- **严格网口绑定**：将代理出站锁定到指定 Windows IPv4 网卡（`interface-name` + `source_address`），避免代理流量溢出到受限网络或组织内网。
- **会话级 Windows 防火墙硬锁**：可选开启基于原生 `HNetCfg.FwPolicy2` COM API 的自动防火墙硬锁；采用“先写新规则再删旧规则”无空窗切换，支持 DHCP 换 IP 自动热同步，断开连接或退出程序时自动清理规则不留残留。
- **5 步全链路网口隔离审计**：内置实时进程 TCP 连接表与网口核验面板，全面覆盖 Mihomo、SSH 及 HTTP/SOCKS5 本地桥接会话。

### 指定网口批量测速与 Google 归属地守卫
- **双模式并发批量测速**：通过指定物理网卡对本地订阅节点并发测速，支持 **快速模式**（HTTP `gstatic/generate_204` + `unified-delay`）与 **严格模式**（Google HTTPS）自由切换，自动继承订阅 `proxy-server-nameserver` 防止国内 DNS 抢跑污染。
- **Google 归属地与服务校验**：一键检测出口 IPv4/IPv6、IPv6 直连泄露、YouTube `INNERTUBE_CONTEXT_GL`、Google Search 地区跳转、Gemini 可用性与 OAuth2 延迟。
- **一键筛选与编排**：支持 **最快 3 个节点一键进中转池** 以及对候选节点执行 **批量测 Google 地区**。

### 应用防泄漏与 Windows 11 原生体验
- **应用专属绑定与快捷方式**：支持应用级节点配置绑定、Chromium/Electron 防泄漏启动参数、全局共享网站域名列表，以及 `--launch` 无窗口桌面隔离快捷方式。
- **原生 Win32 系统托盘**：纯 `ctypes` 实现的系统托盘，支持连接状态色标、资源管理器重启自动重挂与单实例防重开唤醒。
- **现代桌面体验**：一键切换浅色 / 深色主题（同步 Win11 沉浸式标题栏 `DwmSetWindowAttribute`），凭据采用本机 DPAPI 加密存储，支持 **SHA-256 校验自动更新**，内置 5 种界面语言（中 / 英 / 日 / 韩 / 西）。

---

## 🔌 支持协议

| 协议 | 底层引擎 | 传输与安全特性 | 分享链接前缀 |
| :--- | :--- | :--- | :--- |
| **SSH** | OpenSSH / Paramiko | 密钥 / 密码认证、心跳保活 | `ssh://` |
| **HTTP / HTTPS** | 本地桥接 / Mihomo | Basic Auth、TLS | `http://`, `https://` |
| **SOCKS5** | 本地桥接 / Mihomo | 用户名密码认证、UDP | `socks5://` |
| **VLESS** | Mihomo | TLS、Reality、XTLS-Vision、WS、gRPC | `vless://` |
| **VMess** | Mihomo | Auto/AES-128-GCM、TLS、WS、gRPC | `vmess://` |
| **Trojan** | Mihomo | TLS、WS、gRPC | `trojan://` |
| **Shadowsocks** | Mihomo | AEAD / 2022 加密套件 | `ss://` |
| **Hysteria2** | Mihomo | QUIC、混淆、带宽控制 | `hy2://`, `hysteria2://` |
| **Mieru** | Mihomo | TCP/UDP 多路复用 | `mierus://` |
| **AnyTLS** | Mihomo | TLS 填充与多路复用 | `anytls://` |

---

## 🚀 快速开始

### 环境要求

- **操作系统**：Windows 10 / 11（64 位）
- **Mihomo 内核** *（使用 VLESS / VMess / Trojan / SS / Hysteria2 / Mieru / AnyTLS / TUN 及批量测速时必需）*：前往 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo/releases) 下载 `mihomo-windows-amd64.exe` 并重命名为 `mihomo.exe`。
- **Python 3.11+** *（仅源码运行或本地打包时需要）*

### 方式一：直接下载预编译版本（推荐）

1. 前往 [GitHub Releases](https://github.com/linuxlemon256/ProxyPilot/releases) 下载 `ProxyPilot.exe`。
2. 双击启动 `ProxyPilot.exe`，点击右上角 **「Mihomo 内核… → 一键下载最新内核」** 即可自动从官方 Releases 拉取并安装到 `./bin/mihomo.exe`（支持可选 GitHub 镜像前缀与当前活动代理加速）。
   - 如需离线安装，也可手动将 `mihomo.exe` 放在 `./mihomo.exe`、`./bin/mihomo.exe` 或系统 `PATH` 中。

### 方式二：从源码运行

```powershell
git clone https://github.com/linuxlemon256/ProxyPilot.git
cd ProxyPilot
pip install -r requirements.txt
python main.py
```

运行完整单元测试：

```powershell
python -m unittest discover -v
```

### 方式三：本地打包独立 `.exe`

```powershell
pip install pyinstaller
python scripts/build.py
```

或手动执行 PyInstaller 命令：

```powershell
python -m PyInstaller --noconfirm --clean --onefile --windowed --name ProxyPilot `
  --paths src --icon assets/proxypilot.ico --add-data "assets/proxypilot.ico;." main.py
```

打包完成后，独立可执行文件位于 `dist/ProxyPilot.exe`。

---

## 💻 使用与命令行

### 典型多网口隔离流程

1. **选择出站物理网口**：在界面网口下拉框中选定专用于代理的物理网卡（如 WLAN 或独立代理路由网口）。
2. **导入或筛选节点**：粘贴分享链接，或加载本地 Clash / Mihomo YAML 订阅文件，通过指定网口执行批量测速。
3. **编排链路（可选）**：按需配置 `① 入口 → ② 中转池 → ③ 落地出口`，也可直接单节点直连。
4. **开启防火墙硬锁（可选）**：勾选 **自动防火墙硬锁**（需管理员权限），在会话期间从系统防火墙层面阻断非指定网口出站。
5. **审计并启动应用**：运行 **5 步网口隔离审计** 与 **Google 归属地校验**，确认无泄露后启动隔离应用或桌面快捷方式。

### 命令行参数

| 参数 | 简写 | 说明 |
| :--- | :--- | :--- |
| `--minimized` | `-m`, `--background` | 启动后直接最小化到 Windows 系统托盘。 |
| `--launch` | `-l` | 无主窗口静默启动已绑定代理配置的目标应用。 |
| `--profile "<名称>"` | — | 指定使用的代理配置名称（配合 `--launch`）。 |
| `--app "<名称>"` | — | 指定要启动的目标应用名称（配合 `--launch`）。 |
| `--restart` | `-r` | 若目标应用已在运行，先结束再按隔离环境重启（配合 `--launch`）。 |

桌面隔离快捷方式命令示例：

```powershell
ProxyPilot.exe --launch --restart --profile "Work-US" --app "Chrome"
```

---

## 📂 项目结构

```text
ProxyPilot/
├── assets/
│   └── proxypilot.ico           # 程序与系统托盘图标
├── scripts/
│   └── build.py                 # PyInstaller 打包辅助脚本
├── src/
│   ├── proxypilot.py            # 主 GUI 程序、多跳引擎、网口审计与 CLI 启动器
│   ├── proxy_protocols.py       # 10 大协议定义、分享链接/YAML 解析、Mihomo 配置生成与本地桥接
│   ├── exit_guard.py            # IPv4/IPv6 泄露检测与 Google 归属地/YouTube/Gemini/OAuth2 校验
│   ├── tray_helper.py           # 原生 Win32 ctypes 系统托盘与单实例唤醒
│   ├── credential_store.py      # Windows DPAPI 本地加密凭据存储
│   ├── ssh_password_tunnel.py   # Paramiko SSH 密码隧道与心跳保活
│   ├── mihomo_downloader.py     # 内置一键下载 / 安装 Mihomo Windows 内核模块
│   ├── app_updater.py           # 基于 GitHub Releases + SHA-256 校验的自动更新模块
│   ├── process_guard.py         # Win32 Job Object 子进程防孤儿守卫
│   └── i18n.py                  # 多语言国际化词典（en / zh_CN / ja / ko / es）
├── tests/
│   ├── __init__.py              # 单元测试引导（自动将 src/ 加入模块搜索路径）
│   ├── test_proxypilot.py       # 核心逻辑与界面状态单元测试
│   ├── test_features.py         # 多跳链路、防 DNS 泄露、网口审计与防火墙单元测试
│   └── test_i18n.py             # 多语言键完整性测试
├── main.py                      # 程序主入口
├── requirements.txt             # Python 依赖清单
├── LICENSE                      # MIT 开源协议
├── README.md                    # 英文说明文档
└── README_CN.md                 # 简体中文说明文档
```

---

## 🔒 安全与隐私

- **本机 DPAPI 加密**：所有保存的 SSH 与代理密码均通过 Windows DPAPI（`CryptProtectData`）按当前 Windows 用户加密存储，绝不写明文。
- **零遥测零联网**：无任何数据上报、统计或自动云端同步；本地订阅 YAML 浏览为纯只读模式。
- **规则无残留清理**：会话级防火墙规则使用固定命名空间管理，断开隧道或退出程序时自动清理。
- **合规声明**：本项目仅用于合法的网络工程调试、多网口流量隔离与个人隐私保护。

---

## ❓ 常见问题

<details>
<summary><strong>什么时候需要管理员权限（UAC）？</strong></summary>

日常使用本地 HTTP/SOCKS5 代理、PAC 分流、应用防泄漏启动及批量测速均**不需要**管理员权限；仅在开启 **TUN 模式** 或 **自动防火墙硬锁**（`HNetCfg.FwPolicy2`）时需要管理员权限。

</details>

<details>
<summary><strong>为什么 Windows SmartScreen 会提示未知发布者？</strong></summary>

`ProxyPilot.exe` 由 PyInstaller 从源码直接打包，未购买商业 Authenticode 代码签名证书。你可以在 Releases 页面核对 SHA-256 校验值，或直接通过源码自行本地打包。

</details>

<details>
<summary><strong>只用 SSH / HTTP / SOCKS5 需要下载 mihomo.exe 吗？</strong></summary>

不需要。纯 SSH、HTTP/HTTPS、SOCKS5 隧道可直接由 ProxyPilot 内置引擎运行；仅当使用 VLESS / VMess / Trojan / SS / Hysteria2 / Mieru / AnyTLS、三段多跳、TUN 模式或批量测速时需要 `mihomo.exe`。

</details>

---

## 🤝 参与贡献

欢迎提交 Issue 或 Pull Request！

1. Fork 本仓库并创建功能分支（`git checkout -b feat/your-feature`）。
2. 补充或更新对应单元测试，确保 `python -m unittest discover -v` 全部通过。
3. 提交 Pull Request 并清晰说明改动内容与验证结果。

---

## 📄 开源协议

本项目基于 **MIT License** 开源，详见 [LICENSE](./LICENSE)。
