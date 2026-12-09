# ProxyPilot

<p align="center">
  <a href="./README.md">English</a> | <strong>简体中文</strong>
</p>

一款基于 **Python + Tkinter + Mihomo** 构建的轻量级 Windows 桌面代理隧道管理器、三段式多跳链路编排器与应用防泄漏启动工具。

---

## 工作架构

```mermaid
flowchart LR
    Apps["隔离应用 / 浏览器\n(Chromium 防泄漏参数 + 干净环境 + PAC/TUN)"] --> Local["本地代理入口\n127.0.0.1:17890"]
    Local --> Engine["ProxyPilot 核心引擎\n(Mihomo Core / Bridge / SSH)"]
    Engine -->|"网口锁定 + HNetCfg COM 防火墙"| NIC["指定物理网卡\n(如 WLAN / 独立代理网口)"]
    NIC --> Pipeline["三段式多跳链路\n① 入口 → ② 中转池 → ③ 落地出口"]
    Pipeline --> Guard["出口与 Google 归属地守卫\n(IPv4/IPv6 + YouTube GL + Search + Gemini + OAuth2)"]
```

---

## 核心特性

- **10 大代理协议 + 分享链接 / 本地 YAML 一键导入**
  - 原生支持 **SSH**（密钥 & Paramiko 密码隧道保活）、**HTTP/HTTPS**、**SOCKS5**、**VLESS**（TLS / Reality）、**VMess**、**Trojan**、**Shadowsocks (SS)**、**Hysteria2**、**Mieru**、**AnyTLS**。
  - 支持直接粘贴主流分享链接（`vless://`、`vmess://`、`trojan://`、`ss://`、`hy2://`、`mierus://`、`http(s)://`、`socks5://`）或只读加载本地 Clash / Mihomo 订阅 YAML（纯本地解析，零联网拉取）。
- **三段式多跳链路（`① 入口 → ② 中转池 → ③ 落地出口`）**
  - 可视化组装多跳代理，支持中转池自动故障转移（`fallback`）或测速选优（`url-test`），底层通过 Mihomo `dialer-proxy` 无缝串联。
- **物理网口锁定 + 会话级 Windows 防火墙硬锁**
  - 可将代理出站严格锁定到指定 Windows IPv4 网卡（`interface-name` + `source_address`），多网卡环境下（如组织内网 + 独立热点/代理专线）绝不串网泄露。
  - 可选开启 **自动防火墙硬锁**（基于原生 `HNetCfg.FwPolicy2` COM API，先写新规则再删旧规则）：连接时自动锁死非指定网口，DHCP 换 IP 自动热同步，断开/退出时自动清理不留残留。
  - 内置 **5 步全链路网口隔离审计** 与实时进程 TCP 连接表（全面支持 Mihomo 核心、SSH 隧道与 HTTP/SOCKS5 桥接会话）。
- **指定网口双模式批量测速 + Google 地区复核**
  - 支持通过指定网卡对订阅节点并发批量测速，提供 **快速（HTTP `gstatic/generate_204` + `unified-delay`）** 与 **严格（Google HTTPS）** 双口径切换，自动继承订阅 `proxy-server-nameserver` 防国内 DNS 抢跑污染。
  - 内置 **Google 归属地与服务校验**（YouTube `INNERTUBE_CONTEXT_GL`、Google Search 地区跳转、Gemini 可用性、OAuth2 延迟、IPv6 直连泄露检测），并支持 **最快 3 个一键进中继池** 与 **批量测 Google 地区**。
- **应用防泄漏隔离 & 桌面隔离快捷方式**
  - 支持应用级专属节点绑定、Chromium/Electron 防 WebRTC/DNS 泄露参数、Fail-Closed 严格 PAC/TUN 模式、全局共享网站域名列表，以及 `--launch` 无窗口桌面隔离快捷方式。
- **Windows 11 原生桌面体验**
  - 纯 Win32 `ctypes` 系统托盘（动态状态色标、资源管理器重启自动重挂）+ 单实例防重开唤醒。
  - 一键切换浅色 / 深色主题（同步 Win11 沉浸式标题栏 `DwmSetWindowAttribute`），凭据采用本机 Windows **DPAPI** 加密存储，支持 5 种界面语言（中 / 英 / 日 / 韩 / 西）。

---

## 快速开始

### 环境要求
- Windows 10 / 11 (x64)
- Python 3.11+
- [Mihomo](https://github.com/MetaCubeX/mihomo)（`mihomo.exe`，用于 VLESS / VMess / Trojan / SS / Hysteria2 / Mieru / AnyTLS / TUN 及批量测速）

### 源码运行
```powershell
pip install -r requirements.txt
python proxypilot.py
```

### 运行单元测试
```powershell
python -m unittest discover -v
```

### 打包为独立 `.exe`
```powershell
pip install pyinstaller
python -m PyInstaller --noconfirm --clean --onefile --windowed --name ProxyPilot `
  --icon proxypilot.ico --add-data "proxypilot.ico;." proxypilot.py
```

---

## 安全与隐私说明
- 所有保存的 SSH 与代理密码均通过 Windows **DPAPI**（`CryptProtectData`）按当前 Windows 用户加密存储，不写明文。
- 无任何遥测、统计或自动云端同步；本地订阅节点浏览为纯只读模式。
- 本项目仅用于合法的网络工程调试、多网口流量隔离与隐私保护。

## 开源协议
[MIT](LICENSE)
