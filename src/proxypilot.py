from __future__ import annotations

import argparse
import ctypes
import http.server
import json
import logging
import os
import queue
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
import winreg
from dataclasses import dataclass, field
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk
from concurrent.futures import ThreadPoolExecutor
import tkinter as tk

from app_updater import (
    APP_RELEASES_PAGE,
    APP_VERSION,
    AppReleaseInfo,
    download_app_update,
    fetch_latest_app_release,
    is_newer_version,
    launch_windows_self_update,
)
from credential_store import is_protected_secret, protect_secret, unprotect_secret
from exit_guard import (
    ExitInfo,
    FullExitReport,
    GoogleGeoInfo,
    Ipv6Status,
    allocate_free_local_port,
    build_chromium_isolation_args,
    build_isolated_env,
    detect_conflicting_tun_adapters,
    expand_app_process_names,
    is_chromium_app,
    normalize_app_entry,
    probe_exit_info,
    probe_full_exit_report,
    probe_google_geo,
    probe_ipv6_status,
    verify_exit_consistency,
)
from i18n import LANGUAGES, detect_system_language, normalize_language, translate
from mihomo_downloader import default_mihomo_install_path, download_mihomo_core
from process_guard import register_managed_process
from tray_helper import SingleInstanceGuard, SystemTrayController
from proxy_protocols import (
    BRIDGE_PROTOCOL_TYPES,
    CONNECTION_TYPES,
    MIHOMO_PROTOCOL_TYPES,
    LocalProxyBridge,
    apply_windows_firewall_nic_lock,
    batch_check_google_via_mihomo,
    batch_test_nodes_via_mihomo,
    build_chained_mihomo_proxies,
    build_mihomo_core_config,
    build_mihomo_proxy_dict,
    build_pipeline_mihomo_proxies,
    clash_proxy_to_pilot_entry,
    default_proxy_node,
    dump_yaml_value,
    extract_clash_proxy_server_nameservers,
    find_local_clash_profile_yaml,
    get_windows_firewall_nic_lock_status,
    is_windows_admin,
    inspect_process_outbound_ips,
    is_private_or_loopback_host,
    list_windows_default_routes,
    list_windows_ipv4_interfaces,
    load_local_custom_nodes,
    normalize_connection_type,
    normalize_proxy_node,
    parse_clash_yaml_proxies,
    parse_proxy_input,
    remove_windows_firewall_nic_lock,
)
from ssh_password_tunnel import PasswordSshTunnel


APP_NAME = "ProxyPilot"
CONFIG_DIR = Path(os.environ.get("APPDATA", Path.home())) / APP_NAME
CONFIG_FILE = CONFIG_DIR / "profiles.json"
PROXY_BACKUP_FILE = CONFIG_DIR / "system_proxy_backup.json"
INTERNET_SETTINGS = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
PROXY_VALUES = ("ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL")
DEFAULT_TEST_URL = "https://www.google.com/generate_204"
PAC_DOMAINS = (
    "openai.com",
    "openai.org",
    "chatgpt.com",
    "chatgpt.site",
    "chatgpt-team.site",
    "oaistatic.com",
    "oaiusercontent.com",
    "chatgpt.livekit.cloud",
)
DEFAULT_WEBSITES = PAC_DOMAINS
PAC_PORT = 17891
CORE_CONFIG_FILE = CONFIG_DIR / "mihomo-core.yaml"
CORE_LOG_FILE = CONFIG_DIR / "mihomo-core.log"
TUN_CONFIG_FILE = CONFIG_DIR / "mihomo-tun.yaml"
TUN_LOG_FILE = CONFIG_DIR / "mihomo-tun.log"
PROXY_MODES = ("pac", "full", "tun", "external")


def _powershell_lines(script: str) -> list[str]:
    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                script,
            ],
            capture_output=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            timeout=6,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if result.returncode != 0:
        return []
    output = result.stdout.decode("mbcs", errors="ignore")
    return [line.strip() for line in output.splitlines() if line.strip()]


def is_codex_app_path(path: str) -> bool:
    normalized = path.replace("/", "\\").lower()
    return "\\windowsapps\\openai.codex_" in normalized and normalized.endswith(
        "\\app\\chatgpt.exe"
    )


def _find_chatgpt_app() -> str | None:
    script = (
        "$paths = @(); "
        "$paths += Get-Process -Name ChatGPT -ErrorAction SilentlyContinue | "
        "ForEach-Object { $_.Path }; "
        "$paths += Get-AppxPackage -Name OpenAI.Codex -ErrorAction SilentlyContinue | "
        "ForEach-Object { Join-Path $_.InstallLocation 'app\\ChatGPT.exe' }; "
        "$paths | Where-Object { $_ } | Select-Object -Unique"
    )
    for candidate in _powershell_lines(script):
        if is_codex_app_path(candidate) and Path(candidate).is_file():
            return str(Path(candidate))

    program_files = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
    try:
        candidates = sorted(
            (program_files / "WindowsApps").glob("OpenAI.Codex_*/app/ChatGPT.exe"),
            reverse=True,
        )
    except OSError:
        return None
    return str(candidates[0]) if candidates else None


def sync_codex_app(
    apps: list[dict], detected_path: str | None
) -> tuple[list[dict], bool]:
    if not detected_path:
        return [dict(app) for app in apps], False

    codex_apps = [app for app in apps if is_codex_app_path(str(app.get("path", "")))]
    changed = len(codex_apps) != 1 or codex_apps[0]["path"].lower() != detected_path.lower()
    result = [
        dict(app)
        for app in apps
        if not is_codex_app_path(str(app.get("path", "")))
    ]
    if codex_apps:
        updated = dict(codex_apps[0])
        updated["path"] = detected_path
    else:
        updated = {"path": detected_path, "args": ""}
    result.append(updated)
    return result, changed


def _find_claude_app() -> str | None:
    local_app_data = Path(os.environ.get("LOCALAPPDATA", Path.home()))
    candidates = (
        local_app_data / "AnthropicClaude" / "claude.exe",
        local_app_data / "Programs" / "Claude" / "Claude.exe",
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Claude" / "Claude.exe",
    )
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    return None


def _find_antigravity_app() -> str | None:
    running = _powershell_lines(
        "Get-Process -Name Antigravity -ErrorAction SilentlyContinue | "
        "ForEach-Object { $_.Path } | Where-Object { $_ } | Select-Object -Unique"
    )
    for candidate in running:
        if Path(candidate).is_file():
            return str(Path(candidate))

    local_app_data = Path(os.environ.get("LOCALAPPDATA", Path.home()))
    program_files = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
    candidates = (
        local_app_data / "Programs" / "antigravity" / "Antigravity.exe",
        local_app_data / "Antigravity" / "Antigravity.exe",
        program_files / "Antigravity" / "Antigravity.exe",
    )
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    return None


def _find_gemini_cli() -> str | None:
    candidates = (
        shutil.which("gemini.cmd"),
        str(Path(os.environ.get("APPDATA", Path.home())) / "npm" / "gemini.cmd"),
        shutil.which("gemini"),
    )
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return str(Path(candidate))
    return None


APP_FINDERS = {
    "chatgpt": _find_chatgpt_app,
    "claude": _find_claude_app,
    "antigravity": _find_antigravity_app,
    "gemini_cli": _find_gemini_cli,
}

PRESETS = (
    {
        "name": "OpenAI",
        "websites": PAC_DOMAINS,
        "app_finders": ("chatgpt",),
    },
    {
        "name": "Claude",
        "websites": ("claude.ai", "anthropic.com", "claudeusercontent.com"),
        "app_finders": ("claude",),
    },
    {
        "name": "Gemini",
        "websites": (
            "google.com",
            "googleapis.com",
            "googleusercontent.com",
            "gstatic.com",
            "google.dev",
            "ai.dev",
            "withgoogle.com",
            "deepmind.google",
            "antigravity.google",
            "run.app",
            "gvt1.com",
            "gvt2.com",
            "gvt3.com",
            "1e100.net",
            "pki.goog",
            "recaptcha.net",
            "gemini.google.com",
            "aistudio.google.com",
            "generativelanguage.googleapis.com",
            "daily-cloudcode-pa.googleapis.com",
            "oauth2.googleapis.com",
            "accounts.google.com",
            "lh3.googleusercontent.com",
        ),
        "app_finders": ("antigravity", "gemini_cli"),
    },
    {
        "name": "Grok",
        "websites": (
            "grok.com",
            "x.ai",
        ),
        "app_finders": (),
    },
    {
        "name": "GitHub Copilot",
        "websites": (
            "github.com",
            "githubusercontent.com",
            "githubcopilot.com",
            "github.dev",
        ),
        "app_finders": (),
    },
)
PRESET_NAMES = tuple(preset["name"] for preset in PRESETS)


def preset_apps(preset: dict) -> list[dict]:
    apps = []
    for key in preset.get("app_finders", ()):
        finder = APP_FINDERS.get(key)
        path = finder() if finder else None
        if path:
            entry = normalize_app_entry({"path": path, "args": ""})
            if entry is not None:
                apps.append(entry)
    return apps


AUTH_MODES = ("key", "password")
LEGACY_AUTH_MODES = {
    "Windows OpenSSH key/agent": "key",
    "SSH key / agent": "key",
    "SSH password (prompt)": "password",
}
DEFAULTS = {
    "ssh_host": "",
    "ssh_user": "",
    "ssh_port": "22",
    "auth_mode": "key",
    "remote_proxy_host": "127.0.0.1",
    "remote_proxy_port": "7890",
    "local_proxy_port": "17890",
    "test_url": DEFAULT_TEST_URL,
}


def validate_port(value: str, label: str, message: str | None = None) -> int:
    def error() -> str:
        if message:
            return message.format(label=label)
        return f"{label} must be a number from 1 to 65535."

    try:
        port = int(value)
    except ValueError as exc:
        raise ValueError(error()) from exc
    if not 1 <= port <= 65535:
        raise ValueError(error())
    return port


def normalize_auth_mode(value: str) -> str:
    if value in AUTH_MODES:
        return value
    return LEGACY_AUTH_MODES.get(value, "key")


def is_valid_http_url(value: str) -> bool:
    try:
        parsed = urllib.parse.urlsplit(value.strip())
    except ValueError:
        return False
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


def normalize_website(value: str) -> str | None:
    value = value.strip()
    if not value:
        return None
    if "://" not in value:
        value = "http://" + value
    try:
        host = urllib.parse.urlsplit(value).hostname or ""
    except ValueError:
        return None
    host = host.lower().strip(".")
    if host.startswith("*."):
        host = host[2:]
    if not host or "." not in host or any(char.isspace() for char in host):
        return None
    return host


def normalize_websites(values) -> list[str]:
    websites = []
    for value in values:
        website = normalize_website(str(value))
        if website and website not in websites:
            websites.append(website)
    return websites


def parse_local_system_proxy(proxy_enable, proxy_server) -> tuple[str, int] | None:
    if not proxy_enable or not isinstance(proxy_server, str):
        return None
    entries = [entry.strip() for entry in proxy_server.split(";") if entry.strip()]
    keyed: dict[str, str] = {}
    plain = ""
    for entry in entries:
        if "=" in entry:
            key, value = entry.split("=", 1)
            keyed[key.strip().lower()] = value.strip()
        elif not plain:
            plain = entry
    value = keyed.get("https") or keyed.get("http") or plain
    if not value:
        return None
    if "://" not in value:
        value = "http://" + value
    try:
        parsed = urllib.parse.urlsplit(value)
        host = (parsed.hostname or "").lower()
        port = parsed.port
    except ValueError:
        return None
    if host not in ("127.0.0.1", "localhost", "::1") or port is None:
        return None
    return "127.0.0.1", port


def build_launch_command(executable: str, args: list[str]) -> tuple[list[str], int, str]:
    suffix = Path(executable).suffix.lower()
    if suffix in (".cmd", ".bat"):
        command = [os.environ.get("COMSPEC", "cmd.exe"), "/d", "/c", executable, *args]
        creationflags = getattr(subprocess, "CREATE_NEW_CONSOLE", 0)
        cwd = str(Path.home())
    else:
        command = [executable, *args]
        creationflags = 0
        cwd = str(Path(executable).parent)
    return command, creationflags, cwd


def build_pac_script(local_port: int, domains=None, *, fail_closed: bool = False) -> str:
    websites = normalize_websites(domains if domains is not None else PAC_DOMAINS)
    domain_literal = ", ".join(f'"{website}"' for website in websites)
    proxy_return = (
        f'return "PROXY 127.0.0.1:{local_port}; PROXY 127.0.0.1:0";'
        if fail_closed
        else f'return "PROXY 127.0.0.1:{local_port}; DIRECT";'
    )
    return (
        "function FindProxyForURL(url, host) {\n"
        "  host = host.toLowerCase();\n"
        f"  var domains = [{domain_literal}];\n"
        "  for (var i = 0; i < domains.length; i++) {\n"
        "    var d = domains[i];\n"
        '    if (host === d || host.slice(-(d.length + 1)) === "." + d) {\n'
        f"      {proxy_return}\n"
        "    }\n"
        "  }\n"
        '  return "DIRECT";\n'
        "}\n"
    )


def find_mihomo_core(saved_path: str = "") -> str | None:
    if getattr(sys, "frozen", False):
        app_dirs = (Path(sys.executable).resolve().parent,)
    else:
        src_dir = Path(__file__).resolve().parent
        app_dirs = (src_dir.parent, src_dir)
    candidates = [saved_path]
    for app_dir in app_dirs:
        candidates.append(str(app_dir / "mihomo.exe"))
        candidates.append(str(app_dir / "bin" / "mihomo.exe"))
    candidates.extend(
        (
            str(CONFIG_DIR / "bin" / "mihomo.exe"),
            shutil.which("mihomo.exe") or "",
            shutil.which("mihomo") or "",
            str(Path(os.environ.get("LOCALAPPDATA", Path.home())) / "Programs" / "FlClash" / "mihomo.exe"),
        )
    )
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return str(Path(candidate))
    return None


def tun_process_names(apps: list[dict]) -> list[str]:
    names: list[str] = []
    seen: set[str] = set()
    for app in apps:
        for proc in expand_app_process_names(str(app.get("path", ""))):
            if proc.lower() not in seen:
                seen.add(proc.lower())
                names.append(proc)
    return names


def _is_ip_address(value: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET, value)
        return True
    except OSError:
        pass
    try:
        socket.inet_pton(socket.AF_INET6, value)
        return True
    except OSError:
        return False


def build_mihomo_tun_config(
    local_port: int,
    websites: list[str],
    apps: list[dict],
    *,
    strict_anti_leak: bool = False,
    primary_proxy: dict | None = None,
    extra_proxies: list[dict] | None = None,
    app_upstreams: dict[str, str] | None = None,
    include_mixed_port: bool = False,
    bypass_hosts: list[str] | None = None,
) -> str:
    domains = normalize_websites(websites)
    main_proxy = dict(primary_proxy) if primary_proxy else {
        "name": "ProxyPilot-SSH",
        "type": "http",
        "server": "127.0.0.1",
        "port": int(local_port),
    }
    primary_name = str(main_proxy["name"])
    proxies = [main_proxy, *(extra_proxies or [])]

    rules = [
        "PROCESS-NAME,mihomo.exe,DIRECT",
        "PROCESS-NAME,ssh.exe,DIRECT",
        "PROCESS-NAME,ProxyPilot.exe,DIRECT",
    ]
    for host in bypass_hosts or ():
        clean = str(host).strip()
        if not clean or clean.lower() in ("127.0.0.1", "localhost", "::1"):
            continue
        if _is_ip_address(clean):
            suffix = "/128" if ":" in clean else "/32"
            rule_type = "IP-CIDR6" if ":" in clean else "IP-CIDR"
            rules.append(f"{rule_type},{clean}{suffix},DIRECT,no-resolve")
        else:
            rules.append(f"DOMAIN,{clean},DIRECT")

    seen_procs: set[str] = set()
    for app in apps:
        path = str(app.get("path", ""))
        target = (app_upstreams or {}).get(path.lower(), primary_name)
        app_strict = strict_anti_leak or bool(app.get("strict_mode", False))
        for proc in expand_app_process_names(path):
            if proc.lower() in seen_procs:
                continue
            seen_procs.add(proc.lower())
            if app_strict:
                rules.append(f"AND,((PROCESS-NAME,{proc}),(IP-CIDR6,::/0)),REJECT")
            rules.append(f"AND,((PROCESS-NAME,{proc}),(NETWORK,UDP)),REJECT")
            rules.append(f"PROCESS-NAME,{proc},{target}")

    for domain in domains:
        rules.append(f"AND,((DOMAIN-SUFFIX,{domain}),(NETWORK,UDP)),REJECT")
        rules.append(f"DOMAIN-SUFFIX,{domain},{primary_name}")

    if strict_anti_leak:
        rules.append("IP-CIDR6,::/0,REJECT,no-resolve")
    rules.append("MATCH,DIRECT")

    mixed_block = ""
    if include_mixed_port:
        mixed_block = f"mixed-port: {int(local_port)}\nbind-address: 127.0.0.1\n"

    if strict_anti_leak:
        ipv6_line = "ipv6: true\n"
        tun_inet6 = "  inet6-address:\n    - fdfe:dcba:9876::1/126\n"
        dns_block = (
            "dns:\n"
            "  enable: true\n"
            "  ipv6: false\n"
            "  enhanced-mode: fake-ip\n"
            "  fake-ip-range: 198.19.0.1/16\n"
            "  respect-rules: true\n"
            "  default-nameserver:\n"
            "    - 223.5.5.5\n"
            "    - 119.29.29.29\n"
            "  proxy-server-nameserver:\n"
            "    - 223.5.5.5\n"
            "    - 119.29.29.29\n"
            "  direct-nameserver:\n"
            "    - 223.5.5.5\n"
            "    - 119.29.29.29\n"
            "  nameserver:\n"
            f"    - {json.dumps(f'https://1.1.1.1/dns-query#{primary_name}')}\n"
            f"    - {json.dumps(f'https://8.8.8.8/dns-query#{primary_name}')}\n"
        )
    else:
        ipv6_line = "ipv6: false\n"
        tun_inet6 = ""
        dns_block = (
            "dns:\n"
            "  enable: true\n"
            "  ipv6: false\n"
            "  enhanced-mode: fake-ip\n"
            "  fake-ip-range: 198.18.0.1/16\n"
            "  nameserver:\n"
            "    - 223.5.5.5\n"
            "    - 119.29.29.29\n"
        )

    quoted_rules = "\n".join(f"  - {json.dumps(rule)}" for rule in rules)
    return (
        f"{mixed_block}"
        "mode: rule\n"
        "log-level: info\n"
        f"{ipv6_line}"
        "find-process-mode: strict\n"
        "tun:\n"
        "  enable: true\n"
        "  stack: mixed\n"
        "  device: ProxyPilot\n"
        "  auto-route: true\n"
        "  auto-detect-interface: true\n"
        "  strict-route: false\n"
        f"{tun_inet6}"
        "  dns-hijack:\n"
        "    - any:53\n"
        "    - tcp://any:53\n"
        f"{dns_block}"
        "proxies:\n"
        f"{dump_yaml_value(proxies, 2)}\n"
        "rules:\n"
        f"{quoted_rules}\n"
    )


@dataclass
class ManagedSession:
    profile_name: str
    connection_type: str
    local_port: int
    server_host: str = ""
    process: subprocess.Popen | None = None
    log_handle: object | None = None
    password_tunnel: PasswordSshTunnel | None = None
    bridge: LocalProxyBridge | None = None
    is_mihomo_core: bool = False
    mihomo_proxy: dict | None = None
    config_path: Path | None = None
    event_queue: queue.Queue = field(default_factory=queue.Queue)

    def is_running(self) -> bool:
        if self.process is not None:
            return self.process.poll() is None
        if self.password_tunnel is not None:
            return self.password_tunnel.is_alive
        if self.bridge is not None:
            return self.bridge.is_alive
        return False

    def is_ready(self, port_open_fn) -> bool:
        if self.password_tunnel is not None:
            return self.password_tunnel.is_ready
        if self.bridge is not None:
            return self.bridge.is_ready
        if self.process is not None and self.process.poll() is None:
            return bool(port_open_fn(self.local_port))
        return False

    def stop(self) -> None:
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=4)
            except subprocess.TimeoutExpired:
                self.process.kill()
        self.process = None
        if self.password_tunnel is not None:
            self.password_tunnel.stop()
            self.password_tunnel = None
        if self.bridge is not None:
            self.bridge.stop()
            self.bridge = None
        if self.log_handle is not None:
            try:
                self.log_handle.close()
            except OSError:
                pass
            self.log_handle = None


class _PacHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path.split("?", 1)[0] != "/proxy.pac":
            self.send_error(404)
            return
        body = self.server.pac_script.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ns-proxy-autoconfig")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args) -> None:
        pass


class _PacServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = False
    daemon_threads = True

    def __init__(self, address, pac_script: str) -> None:
        self.pac_script = pac_script
        super().__init__(address, _PacHandler)


def read_registry_value(key, name: str):
    try:
        value, value_type = winreg.QueryValueEx(key, name)
        return {"value": value, "type": value_type}
    except FileNotFoundError:
        return None


def notify_windows_proxy_changed() -> None:
    try:
        internet_set_option = ctypes.windll.Wininet.InternetSetOptionW
        internet_set_option(None, 39, None, 0)  # INTERNET_OPTION_SETTINGS_CHANGED
        internet_set_option(None, 37, None, 0)  # INTERNET_OPTION_REFRESH
    except (AttributeError, OSError):
        pass


def _safe_slug(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "_", name).strip("_")
    return cleaned or "profile"


def _open_rotating_log(path: Path, max_bytes: int = 5 * 1024 * 1024):
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = "a"
    try:
        if path.exists() and path.stat().st_size > max_bytes:
            mode = "w"
    except OSError:
        pass
    return open(path, mode, encoding="utf-8")


def compute_reconnect_delay(attempt: int, *, base: int = 1, cap: int = 60) -> int:
    """Compute exponential backoff delay in seconds (1, 2, 4, 8, 16, 32, 60...)."""
    n = max(1, int(attempt))
    return min(int(cap), int(base) * (2 ** (n - 1)))


def load_json_settings_safe(config_file: Path) -> tuple[dict, str | None]:
    """Load JSON settings safely; quarantine corrupt files and recover from .bak if valid."""
    if not config_file.exists():
        return {"profiles": {}}, None
    try:
        data = json.loads(config_file.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            data.setdefault("profiles", {})
            return data, None
        raise json.JSONDecodeError("Settings root must be a JSON object", "", 0)
    except (OSError, json.JSONDecodeError) as exc:
        ts = time.strftime("%Y%m%d-%H%M%S")
        quarantine = config_file.with_name(f"{config_file.name}.corrupt-{ts}")
        try:
            os.replace(config_file, quarantine)
        except OSError:
            quarantine = config_file

        bak_file = config_file.with_name(f"{config_file.name}.bak")
        if bak_file.is_file():
            try:
                bak_data = json.loads(bak_file.read_text(encoding="utf-8"))
                if isinstance(bak_data, dict):
                    bak_data.setdefault("profiles", {})
                    return (
                        bak_data,
                        f"Config file was corrupted ({exc}) and quarantined to {quarantine.name}. "
                        f"Recovered settings from {bak_file.name}.",
                    )
            except (OSError, json.JSONDecodeError):
                pass
        return (
            {"profiles": {}},
            f"Config file was corrupted ({exc}) and quarantined to {quarantine.name}. "
            f"Started with an empty profile list so your original file is preserved.",
        )


def save_json_settings_atomic(config_file: Path, data: dict) -> None:
    """Atomically write settings JSON via temp file + fsync + os.replace, keeping a .bak copy."""
    config_file.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8")

    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{config_file.name}.",
        suffix=".tmp",
        dir=str(config_file.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        if config_file.is_file() and config_file.stat().st_size > 0:
            bak_file = config_file.with_name(f"{config_file.name}.bak")
            try:
                shutil.copy2(config_file, bak_file)
            except OSError:
                pass
        os.replace(tmp_path, config_file)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


class ProxyPilot(tk.Tk):
    def __init__(
        self,
        *,
        enable_tray: bool = True,
        instance_guard: SingleInstanceGuard | None = None,
        start_minimized: bool = False,
    ) -> None:
        super().__init__()
        self.title(f"{APP_NAME} v{APP_VERSION}")
        self.geometry("1040x800")
        self.minsize(920, 680)

        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        self._config_load_warning: str | None = None
        self.settings = self._load_settings()
        self.settings.setdefault("profiles", {})
        self.theme_mode = "dark" if str(self.settings.get("theme", "light")).lower() == "dark" else "light"
        self._apply_modern_theme()
        self._apply_window_icon()
        self.language = normalize_language(
            self.settings.get("language") or detect_system_language()
        )
        self._enable_tray = enable_tray
        self._instance_guard = instance_guard
        self.tray: SystemTrayController | None = None
        self._hidden_to_tray = False
        self._tray_balloon_shown = False
        self._batch_test_stop: threading.Event | None = None
        self.close_to_tray_var = tk.BooleanVar(
            value=bool(self.settings.get("close_to_tray", True))
        )
        self.auto_check_updates_var = tk.BooleanVar(
            value=bool(self.settings.get("auto_check_updates", True))
        )
        self._available_update: AppReleaseInfo | None = None
        self.update_btn: ttk.Button | None = None
        self.main_session: ManagedSession | None = None
        self.bound_sessions: dict[str, ManagedSession] = {}
        self.mihomo: subprocess.Popen | None = None
        self.mihomo_log = None
        self.active_local_port: int | None = None
        self.tunnel_events = queue.Queue()
        self.test_events = queue.Queue()
        self.tunnel_status = "disconnected"
        self._connect_generation = 0
        self._connect_in_progress = False
        self._manual_disconnect = False
        self._last_connect_params: dict | None = None
        self._reconnect_attempt = 0
        self._reconnect_after_id: str | None = None
        self.profile_names = sorted(self.settings["profiles"])
        saved_last = str(self.settings.get("last_profile", "")).strip()
        initial_profile = (
            saved_last
            if saved_last in self.profile_names
            else (self.profile_names[0] if self.profile_names else "Default")
        )
        self.current_profile = tk.StringVar(value=initial_profile)

        self.vars = {key: tk.StringVar(value=value) for key, value in DEFAULTS.items()}
        self.connection_type_var = tk.StringVar(value="ssh")
        self.conn_type_display = tk.StringVar()
        self.ssh_password_var = tk.StringVar()
        self.save_ssh_password_var = tk.BooleanVar(value=True)
        self.import_text_var = tk.StringVar()

        default_node = default_proxy_node()
        self.node_vars = {
            "server": tk.StringVar(value=default_node["server"]),
            "port": tk.StringVar(value=default_node["port"]),
            "port_range": tk.StringVar(value=default_node["port_range"]),
            "username": tk.StringVar(value=default_node["username"]),
            "password": tk.StringVar(value=default_node["password"]),
            "uuid": tk.StringVar(value=default_node["uuid"]),
            "alter_id": tk.StringVar(value=default_node["alter_id"]),
            "cipher": tk.StringVar(value=default_node["cipher"]),
            "security": tk.StringVar(value=default_node["security"]),
            "sni": tk.StringVar(value=default_node["sni"]),
            "fingerprint": tk.StringVar(value=default_node["fingerprint"]),
            "flow": tk.StringVar(value=default_node["flow"]),
            "network": tk.StringVar(value=default_node["network"]),
            "ws_path": tk.StringVar(value=default_node["ws_path"]),
            "ws_host": tk.StringVar(value=default_node["ws_host"]),
            "grpc_service_name": tk.StringVar(value=default_node["grpc_service_name"]),
            "alpn": tk.StringVar(value=default_node["alpn"]),
            "reality_public_key": tk.StringVar(value=default_node["reality_public_key"]),
            "reality_short_id": tk.StringVar(value=default_node["reality_short_id"]),
            "obfs": tk.StringVar(value=default_node["obfs"]),
            "obfs_password": tk.StringVar(value=default_node["obfs_password"]),
            "transport": tk.StringVar(value=default_node["transport"]),
            "multiplexing": tk.StringVar(value=default_node["multiplexing"]),
            "handshake_mode": tk.StringVar(value=default_node["handshake_mode"]),
        }
        self.node_tls_var = tk.BooleanVar(value=True)
        self.node_skip_cert_var = tk.BooleanVar(value=False)
        self.node_plugin = ""
        self.node_plugin_opts: dict = {}
        self.node_traffic_pattern = ""
        self.node_raw_mihomo: dict = {}

        self.chain_hops: list[str] = []
        self.chain_entry_var = tk.StringVar(value="")
        self.chain_relays: list[str] = []
        self.chain_relay_strategy_var = tk.StringVar(value="fallback")
        self.pipe_strategy_display = tk.StringVar()
        self.pipe_entry_label_var = tk.StringVar()
        self.pipe_exit_label_var = tk.StringVar()
        self.pipe_relays_listbox: tk.Listbox | None = None
        self.chain_add_var = tk.StringVar()
        self.chain_summary_var = tk.StringVar()
        self.chain_add_box: ttk.Combobox | None = None

        self.outbound_interface_var = tk.StringVar(value="")
        self.outbound_iface_display = tk.StringVar()
        self.outbound_iface_hint_var = tk.StringVar()
        self.detected_interfaces: list[dict[str, str]] = []
        self.outbound_iface_box: ttk.Combobox | None = None

        self.expected_country_var = tk.StringVar()
        self.expected_ip_var = tk.StringVar()
        self.fail_closed_var = tk.BooleanVar(value=bool(self.settings.get("fail_closed", True)))
        self.exit_status_var = tk.StringVar()
        self.google_status_var = tk.StringVar()
        self.last_exit_info: ExitInfo | None = None

        self.status_var = tk.StringVar(value=self.t("status_ready"))
        self.auth_display: tk.StringVar | None = None
        self.tunnel_state: ttk.Label | None = None
        self.root_frame: ttk.Frame | None = None
        self.language_box: ttk.Combobox | None = None
        self.profile_box: ttk.Combobox | None = None
        self.preset_box: ttk.Combobox | None = None
        self.notebook: ttk.Notebook | None = None
        self.websites_listbox: tk.Listbox | None = None
        self.apps_tree: ttk.Treeview | None = None
        self.conn_detail_host: ttk.Frame | None = None
        self.ssh_frame: ttk.Frame | None = None
        self.bridge_frame: ttk.Frame | None = None
        self.mihomo_frame: ttk.Frame | None = None
        self.mieru_frame: ttk.Frame | None = None
        self.ssh_pw_entry: ttk.Entry | None = None
        self.app_profile_box: ttk.Combobox | None = None

        self.websites: list[str] = []
        self.apps: list[dict] = []
        self.preset_var = tk.StringVar(value=PRESET_NAMES[0])
        self.website_entry_var = tk.StringVar()
        self.app_path_var = tk.StringVar()
        self.app_args_var = tk.StringVar()
        self.app_profile_var = tk.StringVar()
        self.app_strict_var = tk.BooleanVar(value=True)
        self.app_chromium_var = tk.BooleanVar(value=True)
        self.app_expected_country_var = tk.StringVar()
        self.app_expected_ip_var = tk.StringVar()
        self.app_block_mismatch_var = tk.BooleanVar(value=True)

        self.pac_server: _PacServer | None = None
        self.pac_thread: threading.Thread | None = None
        self.pac_url: str | None = None
        self.external_proxy_url: str | None = None
        saved_mode = str(self.settings.get("proxy_mode", ""))
        if saved_mode not in PROXY_MODES:
            saved_mode = "pac" if bool(self.settings.get("pac_mode", True)) else "full"
        self.proxy_mode_var = tk.StringVar(value=saved_mode)

        # Websites/domains are global (shared across all profiles, never reset on profile switch)
        raw_global_sites = self.settings.get("websites")
        if isinstance(raw_global_sites, list):
            self.websites = normalize_websites(raw_global_sites)
        else:
            merged_sites: list[str] = []
            profs = self.settings.get("profiles", {})
            order = []
            for preferred in (self.current_profile.get(), "Default"):
                if preferred in profs and preferred not in order:
                    order.append(preferred)
            for pname in sorted(profs):
                if pname not in order:
                    order.append(pname)
            for pname in order:
                psites = profs.get(pname, {}).get("websites") if isinstance(profs.get(pname), dict) else None
                if isinstance(psites, list):
                    for s in normalize_websites(psites):
                        if s not in merged_sites:
                            merged_sites.append(s)
            self.websites = merged_sites if merged_sites else list(DEFAULT_WEBSITES)
            self.settings["websites"] = list(self.websites)

        if self.profile_names:
            self._apply_profile(self.current_profile.get())
        self.exit_status_var.set(self.t("exit_unknown"))
        self.google_status_var.set(self.t("google_unknown"))

        self.auto_firewall_nic_lock_var = tk.BooleanVar(
            value=bool(self.settings.get("auto_firewall_nic_lock", False))
        )
        self.firewall_badge_var = tk.StringVar()
        self._firewall_badge = ("fw_off", {})
        self._firewall_worker = ThreadPoolExecutor(max_workers=1, thread_name_prefix="nic-guard")
        self._firewall_future = None
        self._firewall_pending_apply = False
        self._firewall_applied = None  # Worker-owned (interface, executable, IPv4).
        self._firewall_auto_target = None
        self._firewall_next_check = 0.0
        self._build_ui()
        self._apply_win11_titlebar()
        self._queue_firewall_guard()
        self._cleanup_stale_firewall_on_startup()
        self._start_tray()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(500, self._poll_tunnel)
        if PROXY_BACKUP_FILE.exists():
            self.status_var.set(self.t("backup_exists"))
        if self._config_load_warning:
            warn_msg = self._config_load_warning
            self.after(200, lambda m=warn_msg: messagebox.showwarning(APP_NAME, m))
        if self.auto_check_updates_var.get():
            self.after(3500, self._background_check_for_updates)
        if start_minimized:
            self.after(50, lambda: self._minimize_to_tray(show_balloon=False))

    def _apply_window_icon(self) -> None:
        candidates = []
        if getattr(sys, "frozen", False):
            meipass = getattr(sys, "_MEIPASS", "")
            if meipass:
                candidates.append(Path(meipass) / "proxypilot.ico")
            candidates.append(Path(sys.executable).resolve().parent / "proxypilot.ico")
        candidates.append(Path(__file__).resolve().parent.parent / "assets" / "proxypilot.ico")
        candidates.append(Path(__file__).resolve().parent / "proxypilot.ico")
        for ico in candidates:
            if ico.is_file():
                try:
                    self.iconbitmap(default=str(ico))
                    return
                except tk.TclError:
                    pass

    def _apply_win11_titlebar(self) -> None:
        if sys.platform != "win32":
            return
        try:
            self.update_idletasks()
            hwnd = ctypes.windll.user32.GetParent(self.winfo_id()) or self.winfo_id()
            val = ctypes.c_int(1 if self.theme_mode == "dark" else 0)
            # DWMWA_USE_IMMERSIVE_DARK_MODE = 20 (Win11 / Win10 20H1+), fallback 19
            for attr in (20, 19):
                ctypes.windll.dwmapi.DwmSetWindowAttribute(
                    hwnd, attr, ctypes.byref(val), ctypes.sizeof(val)
                )
        except Exception:
            pass

    def _toggle_theme(self) -> None:
        self.theme_mode = "light" if self.theme_mode == "dark" else "dark"
        self._save_settings()
        self._apply_modern_theme()
        self._rebuild_ui()
        self._apply_win11_titlebar()

    def _apply_modern_theme(self) -> None:
        dark = getattr(self, "theme_mode", "light") == "dark"
        if dark:
            bg = "#0F172A"
            card = "#1E293B"
            card_alt = "#263349"
            border = "#334155"
            text_main = "#F1F5F9"
            text_muted = "#94A3B8"
            accent = "#3B82F6"
            accent_hover = "#2563EB"
            teal = "#0D9488"
            teal_hover = "#0F766E"
            danger_bg = "#3B1820"
            danger_hover = "#4C1D24"
            danger_fg = "#FCA5A5"
            danger_border = "#7F1D1D"
            btn_active = "#334155"
            btn_pressed = "#1E3A8A"
            btn_disabled = "#1E293B"
            tab_bg = "#1E293B"
            head_bg = "#172033"
            sel_bg = "#1E3A8A"
            sel_fg = "#EFF6FF"
            scroll_bg = "#334155"
        else:
            bg = "#F4F6FA"
            card = "#FFFFFF"
            card_alt = "#F8FAFC"
            border = "#DCE3EE"
            text_main = "#0F172A"
            text_muted = "#475569"
            accent = "#2563EB"
            accent_hover = "#1D4ED8"
            teal = "#0F766E"
            teal_hover = "#115E59"
            danger_bg = "#FEF2F2"
            danger_hover = "#FEE2E2"
            danger_fg = "#DC2626"
            danger_border = "#FECACA"
            btn_active = "#EFF6FF"
            btn_pressed = "#DBEAFE"
            btn_disabled = "#F1F5F9"
            tab_bg = "#E2E8F0"
            head_bg = "#F1F5F9"
            sel_bg = "#DBEAFE"
            sel_fg = "#1E3A8A"
            scroll_bg = "#CBD5E1"

        self.configure(bg=bg)
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure(".", background=bg, foreground=text_main, font=("Segoe UI", 9))
        style.configure("TFrame", background=bg)
        style.configure("Card.TFrame", background=card)
        style.configure("TLabel", background=bg, foreground=text_main, font=("Segoe UI", 9))
        style.configure("Card.TLabel", background=card, foreground=text_main, font=("Segoe UI", 9))
        style.configure("Muted.TLabel", background=bg, foreground=text_muted, font=("Segoe UI", 9))

        style.configure(
            "TLabelframe",
            background=card,
            bordercolor=border,
            lightcolor=border,
            darkcolor=border,
            relief="solid",
            borderwidth=1,
        )
        style.configure(
            "TLabelframe.Label",
            background=card,
            foreground=text_main,
            font=("Segoe UI", 9, "bold"),
        )
        style.configure("TLabelframe.TFrame", background=card)

        style.configure(
            "TButton",
            background=card,
            foreground=text_main,
            bordercolor=border,
            lightcolor=card,
            darkcolor=border,
            padding=(9, 4),
            relief="solid",
            borderwidth=1,
            font=("Segoe UI", 9),
        )
        style.map(
            "TButton",
            background=[("active", btn_active), ("pressed", btn_pressed), ("disabled", btn_disabled)],
            bordercolor=[("active", accent)],
            foreground=[("disabled", text_muted)],
        )

        style.configure(
            "Primary.TButton",
            background=accent,
            foreground="#FFFFFF",
            bordercolor=accent,
            lightcolor=accent,
            darkcolor=accent_hover,
            padding=(11, 4),
            relief="flat",
            borderwidth=0,
            font=("Segoe UI", 9, "bold"),
        )
        style.map(
            "Primary.TButton",
            background=[("active", accent_hover), ("pressed", "#1E40AF"), ("disabled", "#64748B")],
            foreground=[("active", "#FFFFFF"), ("disabled", "#CBD5E1")],
        )

        style.configure(
            "Teal.TButton",
            background=teal,
            foreground="#FFFFFF",
            bordercolor=teal,
            padding=(11, 4),
            relief="flat",
            borderwidth=0,
            font=("Segoe UI", 9, "bold"),
        )
        style.map(
            "Teal.TButton",
            background=[("active", teal_hover), ("pressed", "#134E4A")],
            foreground=[("active", "#FFFFFF")],
        )

        style.configure(
            "Danger.TButton",
            background=danger_bg,
            foreground=danger_fg,
            bordercolor=danger_border,
            padding=(9, 4),
            relief="solid",
            borderwidth=1,
            font=("Segoe UI", 9),
        )
        style.map(
            "Danger.TButton",
            background=[("active", danger_hover), ("pressed", danger_border)],
            foreground=[("active", danger_fg)],
        )

        style.configure(
            "TEntry",
            fieldbackground=card_alt if dark else card,
            foreground=text_main,
            insertcolor=text_main,
            bordercolor=border,
            lightcolor=card,
            darkcolor=border,
            padding=(6, 4),
        )
        style.map("TEntry", bordercolor=[("focus", accent)])

        style.configure(
            "TCombobox",
            fieldbackground=card_alt if dark else card,
            background=card_alt,
            foreground=text_main,
            bordercolor=border,
            arrowcolor=text_muted,
            padding=(6, 4),
        )
        style.map(
            "TCombobox",
            fieldbackground=[("readonly", card_alt if dark else card)],
            foreground=[("readonly", text_main)],
            bordercolor=[("focus", accent)],
        )

        style.configure("TRadiobutton", background=card, foreground=text_main, font=("Segoe UI", 9))
        style.map("TRadiobutton", background=[("active", card)])
        style.configure("TCheckbutton", background=card, foreground=text_main, font=("Segoe UI", 9))
        style.map("TCheckbutton", background=[("active", card)])

        style.configure("TNotebook", background=bg, borderwidth=0, tabmargins=(2, 4, 2, 0))
        style.configure(
            "TNotebook.Tab",
            background=tab_bg,
            foreground=text_muted,
            padding=(15, 6),
            borderwidth=0,
            font=("Segoe UI", 9, "bold"),
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", card), ("active", btn_active)],
            foreground=[("selected", accent), ("active", accent)],
            expand=[("selected", (0, 2, 0, 0))],
        )

        style.configure(
            "Treeview",
            background=card,
            fieldbackground=card,
            foreground=text_main,
            bordercolor=border,
            borderwidth=1,
            rowheight=26,
            font=("Segoe UI", 9),
        )
        style.configure(
            "Treeview.Heading",
            background=head_bg,
            foreground=text_main,
            bordercolor=border,
            relief="flat",
            padding=(8, 5),
            font=("Segoe UI", 9, "bold"),
        )
        style.map(
            "Treeview",
            background=[("selected", sel_bg)],
            foreground=[("selected", sel_fg)],
        )
        style.configure("TSeparator", background=border)
        style.configure("Vertical.TScrollbar", background=scroll_bg, troughcolor=card_alt, bordercolor=card_alt, arrowcolor=text_muted)

    def t(self, key: str, **params) -> str:
        return translate(self.language, key, **params)

    def _load_settings(self) -> dict:
        data, warning = load_json_settings_safe(CONFIG_FILE)
        self._config_load_warning = warning
        return data

    def _save_settings(self) -> None:
        self.settings.setdefault("profiles", {})
        self.settings["language"] = self.language
        self.settings["proxy_mode"] = self.proxy_mode_var.get()
        self.settings["pac_mode"] = self.proxy_mode_var.get() == "pac"
        self.settings["fail_closed"] = bool(self.fail_closed_var.get())
        self.settings["close_to_tray"] = bool(self.close_to_tray_var.get())
        self.settings["auto_check_updates"] = bool(self.auto_check_updates_var.get())
        self.settings["theme"] = self.theme_mode
        self.settings["websites"] = list(self.websites)
        save_json_settings_atomic(CONFIG_FILE, self.settings)

    def _conn_type_label(self, ctype: str) -> str:
        return self.t(f"conn_{normalize_connection_type(ctype)}")

    def _conn_type_from_label(self, label: str) -> str:
        for ctype in CONNECTION_TYPES:
            if self.t(f"conn_{ctype}") == label:
                return ctype
        return "ssh"

    def _build_ui(self) -> None:
        root = ttk.Frame(self, padding=10)
        root.pack(fill="both", expand=True)
        self.root_frame = root

        # --- Compact always-visible top action bar ---
        header_row = ttk.Frame(root)
        header_row.pack(fill="x", pady=(0, 6))

        ttk.Label(
            header_row,
            text=APP_NAME,
            font=("Segoe UI", 16, "bold"),
            foreground="#F8FAFC" if self.theme_mode == "dark" else "#0F172A",
        ).pack(
            side="left", padx=(0, 10)
        )
        self.tunnel_state = tk.Label(
            header_row,
            text=f"● {self.t(f'state_{self.tunnel_status}')}",
            font=("Segoe UI", 9, "bold"),
            bg="#E2E8F0",
            fg="#475569",
            padx=10,
            pady=3,
        )
        self.tunnel_state.pack(side="left", padx=(0, 12))
        ttk.Button(
            header_row, text=self.t("connect_tunnel"), style="Primary.TButton", command=self._start_tunnel
        ).pack(side="left", padx=(0, 5))
        ttk.Button(
            header_row, text=self.t("disconnect"), style="Danger.TButton", command=self._stop_tunnel
        ).pack(side="left", padx=(0, 10))
        ttk.Separator(header_row, orient="vertical").pack(side="left", fill="y", padx=(0, 10), pady=2)
        ttk.Button(
            header_row, text=self.t("enable_system_proxy"), style="Teal.TButton", command=self._enable_system_proxy
        ).pack(side="left", padx=(0, 5))
        ttk.Button(header_row, text=self.t("restore_system_proxy"), command=self._disable_proxy_mode).pack(
            side="left"
        )

        language_frame = ttk.Frame(header_row)
        language_frame.pack(side="right")
        theme_label = (
            f"☀ {self.t('theme_light')}" if self.theme_mode == "dark" else f"🌙 {self.t('theme_dark')}"
        )
        ttk.Button(
            language_frame,
            text=theme_label,
            command=self._toggle_theme,
        ).pack(side="left", padx=(0, 6))
        ttk.Button(
            language_frame,
            text=self.t("minimize_to_tray"),
            command=self._minimize_to_tray,
        ).pack(side="left", padx=(0, 6))
        ttk.Label(language_frame, text=self.t("language")).pack(side="left", padx=(0, 4))
        self.language_box = ttk.Combobox(
            language_frame,
            state="readonly",
            width=10,
            values=[name for _, name in LANGUAGES],
        )
        self.language_box.set(self._language_name())
        self.language_box.pack(side="left")
        self.language_box.bind("<<ComboboxSelected>>", self._on_language_selected)

        profile_row = ttk.Frame(root)
        profile_row.pack(fill="x", pady=(0, 6))
        ttk.Label(profile_row, text=self.t("profile")).pack(side="left")
        self.profile_box = ttk.Combobox(
            profile_row,
            textvariable=self.current_profile,
            values=self.profile_names,
            width=26,
        )
        self.profile_box.pack(side="left", padx=6)
        self.profile_box.bind("<<ComboboxSelected>>", lambda _e: self._load_selected_profile())
        ttk.Button(profile_row, text=self.t("save"), command=self._save_selected_profile).pack(side="left", padx=2)
        ttk.Button(profile_row, text=self.t("delete"), command=self._delete_selected_profile).pack(side="left", padx=2)
        ttk.Button(profile_row, text=self.t("test_proxy"), command=self._test_proxy).pack(side="right")
        ttk.Button(profile_row, text=self.t("mihomo_core_btn"), command=self._open_mihomo_core_dialog).pack(
            side="right", padx=(0, 6)
        )
        update_label = (
            f"⬆ {self._available_update.tag}"
            if self._available_update is not None
            else self.t("update_btn")
        )
        self.update_btn = ttk.Button(
            profile_row,
            text=update_label,
            command=lambda: self._open_update_dialog(self._available_update),
        )
        self.update_btn.pack(side="right", padx=(0, 6))
        ttk.Checkbutton(
            profile_row,
            text=self.t("close_to_tray"),
            variable=self.close_to_tray_var,
            command=self._save_settings,
        ).pack(side="right", padx=(0, 10))

        # Pack status bar FIRST at bottom so it is never clipped when the window is resized
        ttk.Label(root, textvariable=self.status_var, style="Muted.TLabel", wraplength=920).pack(
            side="bottom", anchor="w", fill="x", pady=(4, 0)
        )

        notebook = ttk.Notebook(root)
        notebook.pack(fill="both", expand=True, pady=(0, 2))
        self.notebook = notebook

        # ==================== TAB 1: Nodes & Chain Dashboard ====================
        nodes_tab = ttk.Frame(notebook, padding=6)
        notebook.add(nodes_tab, text=self.t("tab_nodes"))

        chain_mode = ttk.LabelFrame(nodes_tab, text=self.t("chain_mode_frame"), padding=6)
        chain_mode.pack(fill="x", pady=(0, 6))

        iface_row = ttk.Frame(chain_mode, style="Card.TFrame")
        iface_row.pack(fill="x", pady=(0, 8))
        ttk.Label(iface_row, text=self.t("outbound_iface_label"), style="Card.TLabel").pack(side="left", padx=(0, 6))
        self.outbound_iface_box = ttk.Combobox(
            iface_row,
            textvariable=self.outbound_iface_display,
            state="readonly",
            width=21,
        )
        self.outbound_iface_box.pack(side="left", padx=(0, 4))
        self.outbound_iface_box.bind("<<ComboboxSelected>>", self._on_outbound_iface_selected)
        ttk.Button(
            iface_row, text=self.t("outbound_iface_refresh"), width=4, command=lambda: self._refresh_interfaces(force=True)
        ).pack(side="left", padx=(0, 4))
        ttk.Button(iface_row, text=self.t("outbound_iface_verify"), command=self._verify_outbound_interface).pack(
            side="left", padx=(0, 4)
        )
        ttk.Button(
            iface_row, text=self.t("audit_btn"), style="Teal.TButton", command=self._open_nic_audit_dialog
        ).pack(side="left", padx=(0, 10))
        ttk.Checkbutton(
            iface_row,
            text=self.t("fw_auto"),
            variable=self.auto_firewall_nic_lock_var,
            command=self._on_auto_firewall_toggled,
        ).pack(side="left", padx=(0, 8))
        ttk.Label(iface_row, textvariable=self.firewall_badge_var, style="Card.TLabel").pack(side="left")
        self._set_firewall_badge(*self._firewall_badge)
        ttk.Label(
            chain_mode,
            textvariable=self.outbound_iface_hint_var,
            style="Card.TLabel",
            foreground="#0F766E",
            font=("Segoe UI", 9, "bold"),
        ).pack(fill="x", pady=(0, 6))
        self._refresh_interfaces()

        # Visual 3-Stage Left-to-Right Pipeline: ① Entry -> ② Relay Pool -> ③ Exit
        pipe_row = ttk.Frame(chain_mode, style="Card.TFrame")
        pipe_row.pack(fill="x", pady=(0, 8))

        # Box 1: ① Entry
        box_entry = ttk.LabelFrame(pipe_row, text=self.t("pipe_entry_title"), padding=8)
        box_entry.pack(side="left", fill="both", expand=True)
        ttk.Label(
            box_entry,
            textvariable=self.pipe_entry_label_var,
            style="Card.TLabel",
            foreground="#0F766E",
            font=("Segoe UI", 9, "bold"),
            wraplength=190,
        ).pack(anchor="w", pady=(2, 6))
        ttk.Button(box_entry, text=self.t("chain_clear"), command=self._clear_pipe_entry).pack(anchor="w")

        ttk.Label(pipe_row, text="➜", style="Card.TLabel", font=("Segoe UI", 14, "bold"), foreground="#94A3B8").pack(
            side="left", padx=6
        )

        # Box 2: ② Relay Pool (multi-node failover / url-test)
        box_relay = ttk.LabelFrame(pipe_row, text=self.t("pipe_relay_title"), padding=8)
        box_relay.pack(side="left", fill="both", expand=True)
        relay_top = ttk.Frame(box_relay, style="Card.TFrame")
        relay_top.pack(fill="x", pady=(0, 4))
        self.pipe_strategy_display.set(self._relay_strategy_label(self.chain_relay_strategy_var.get()))
        strat_box = ttk.Combobox(
            relay_top,
            textvariable=self.pipe_strategy_display,
            values=[self.t("pipe_strategy_fallback"), self.t("pipe_strategy_urltest")],
            state="readonly",
            width=12,
        )
        strat_box.pack(side="left", padx=(0, 6))
        strat_box.bind("<<ComboboxSelected>>", self._on_relay_strategy_selected)
        ttk.Button(relay_top, text=self.t("pipe_remove"), command=self._remove_selected_pipe_relay).pack(
            side="left", padx=(0, 4)
        )
        ttk.Button(relay_top, text=self.t("chain_clear"), command=self._clear_pipe_relays).pack(side="left")

        relay_list_row = ttk.Frame(box_relay, style="Card.TFrame")
        relay_list_row.pack(fill="both", expand=True)
        self.pipe_relays_listbox = tk.Listbox(
            relay_list_row,
            height=3,
            selectmode="extended",
            exportselection=False,
            activestyle="none",
            bg="#F8FAFC",
            fg="#1E293B",
            selectbackground="#DBEAFE",
            selectforeground="#1E3A8A",
            relief="solid",
            bd=1,
            highlightthickness=0,
            font=("Segoe UI", 9),
        )
        self.pipe_relays_listbox.pack(side="left", fill="both", expand=True)
        relay_sb = ttk.Scrollbar(relay_list_row, orient="vertical", command=self.pipe_relays_listbox.yview)
        relay_sb.pack(side="right", fill="y")
        self.pipe_relays_listbox.configure(yscrollcommand=relay_sb.set)

        ttk.Label(pipe_row, text="➜", style="Card.TLabel", font=("Segoe UI", 14, "bold"), foreground="#94A3B8").pack(
            side="left", padx=6
        )

        # Box 3: ③ Final Exit (current node)
        box_exit = ttk.LabelFrame(pipe_row, text=self.t("pipe_exit_title"), padding=8)
        box_exit.pack(side="left", fill="both", expand=True)
        ttk.Label(
            box_exit,
            textvariable=self.pipe_exit_label_var,
            style="Card.TLabel",
            foreground="#2563EB",
            font=("Segoe UI", 9, "bold"),
            wraplength=200,
        ).pack(anchor="w", pady=(2, 4))

        self._refresh_pipeline_ui()

        mode_buttons = ttk.Frame(chain_mode, style="Card.TFrame")
        mode_buttons.pack(fill="x", pady=(0, 6))
        ttk.Radiobutton(
            mode_buttons,
            text=self.t("pac_mode"),
            variable=self.proxy_mode_var,
            value="pac",
            command=self._save_settings,
        ).pack(side="left", padx=(0, 12))
        ttk.Radiobutton(
            mode_buttons,
            text=self.t("global_mode"),
            variable=self.proxy_mode_var,
            value="full",
            command=self._save_settings,
        ).pack(side="left", padx=(0, 12))
        ttk.Radiobutton(
            mode_buttons,
            text=self.t("tun_mode"),
            variable=self.proxy_mode_var,
            value="tun",
            command=self._save_settings,
        ).pack(side="left", padx=(0, 12))
        ttk.Radiobutton(
            mode_buttons,
            text=self.t("external_mode"),
            variable=self.proxy_mode_var,
            value="external",
            command=self._save_settings,
        ).pack(side="left", padx=(0, 14))
        ttk.Checkbutton(
            mode_buttons,
            text=self.t("fail_closed"),
            variable=self.fail_closed_var,
            command=self._on_fail_closed_toggled,
        ).pack(side="left")

        guard_bar = ttk.Frame(chain_mode, style="Card.TFrame")
        guard_bar.pack(fill="x")
        ttk.Button(guard_bar, text=self.t("check_exit_ip"), command=self._check_exit_ip).pack(side="left", padx=(0, 4))
        ttk.Button(guard_bar, text=self.t("check_google"), command=self._check_google_only).pack(side="left", padx=(0, 4))
        ttk.Button(guard_bar, text=self.t("check_ipv6"), command=self._check_ipv6_only).pack(side="left", padx=(0, 4))
        ttk.Button(guard_bar, text=self.t("lock_current_exit"), command=self._lock_current_exit).pack(side="left", padx=(0, 10))
        ttk.Label(guard_bar, textvariable=self.exit_status_var, style="Card.TLabel").pack(side="left", fill="x", expand=True)
        ttk.Label(chain_mode, textvariable=self.google_status_var, style="Card.TLabel", wraplength=920, foreground="#475569").pack(
            anchor="w", pady=(3, 0)
        )

        # Embedded Clash / Mihomo YAML Node Browser
        nodes_frame = ttk.LabelFrame(nodes_tab, text=self.t("quick_nodes_frame"), padding=8)
        nodes_frame.pack(fill="both", expand=True)

        self._build_embedded_node_browser(nodes_frame)

        # ==================== TAB 2: Node Editor & Import (Scrollable) ====================
        connection_tab = ttk.Frame(notebook, padding=4)
        notebook.add(connection_tab, text=self.t("tab_connection"))

        conn_canvas = tk.Canvas(connection_tab, highlightthickness=0)
        conn_vsb = ttk.Scrollbar(connection_tab, orient="vertical", command=conn_canvas.yview)
        conn_inner = ttk.Frame(conn_canvas, padding=6)
        conn_inner_id = conn_canvas.create_window((0, 0), window=conn_inner, anchor="nw")
        conn_canvas.configure(yscrollcommand=conn_vsb.set)
        conn_canvas.pack(side="left", fill="both", expand=True)
        conn_vsb.pack(side="right", fill="y")

        conn_inner.bind("<Configure>", lambda _e: conn_canvas.configure(scrollregion=conn_canvas.bbox("all")))
        conn_canvas.bind("<Configure>", lambda e: conn_canvas.itemconfigure(conn_inner_id, width=e.width))

        def _on_conn_mousewheel(event) -> None:
            if conn_canvas.winfo_exists():
                conn_canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")

        conn_canvas.bind("<Enter>", lambda _e: conn_canvas.bind_all("<MouseWheel>", _on_conn_mousewheel))
        conn_canvas.bind("<Leave>", lambda _e: conn_canvas.unbind_all("<MouseWheel>"))

        import_row = ttk.Frame(conn_inner)
        import_row.pack(fill="x", pady=(0, 8))
        ttk.Label(import_row, text=self.t("import_uri")).pack(side="left")
        ttk.Entry(import_row, textvariable=self.import_text_var).pack(
            side="left", fill="x", expand=True, padx=8
        )
        ttk.Button(import_row, text=self.t("import_btn"), command=self._import_inline).pack(side="left", padx=(0, 4))
        ttk.Button(import_row, text=self.t("import_yaml_btn"), command=self._open_import_dialog).pack(side="left", padx=(0, 4))
        ttk.Button(import_row, text=self.t("pick_gm_nodes_btn"), command=self._open_subscription_picker_dialog).pack(side="left")

        connection = ttk.LabelFrame(conn_inner, text=self.t("connection_frame"), padding=10)
        connection.pack(fill="x", pady=(0, 8))

        top_conn = ttk.Frame(connection)
        top_conn.pack(fill="x", pady=(0, 6))
        ttk.Label(top_conn, text=self.t("conn_type")).pack(side="left", padx=(0, 8))
        self.conn_type_display.set(self._conn_type_label(self.connection_type_var.get()))
        conn_box = ttk.Combobox(
            top_conn,
            textvariable=self.conn_type_display,
            values=[self._conn_type_label(c) for c in CONNECTION_TYPES],
            state="readonly",
            width=22,
        )
        conn_box.pack(side="left", padx=(0, 16))
        conn_box.bind("<<ComboboxSelected>>", self._on_conn_type_selected)

        ttk.Label(top_conn, text=self.t("local_port")).pack(side="left", padx=(0, 6))
        ttk.Entry(top_conn, textvariable=self.vars["local_proxy_port"], width=10).pack(side="left")

        self.conn_detail_host = ttk.Frame(connection)
        self.conn_detail_host.pack(fill="x")

        self._build_ssh_subframe()
        self._build_bridge_subframe()
        self._build_mihomo_subframe()
        self._build_mieru_subframe()
        self._show_connection_subframe()

        guard_frame = ttk.LabelFrame(conn_inner, text=self.t("exit_guard_frame"), padding=8)
        guard_frame.pack(fill="x", pady=(0, 8))
        guard_row1 = ttk.Frame(guard_frame)
        guard_row1.pack(fill="x")
        ttk.Label(guard_row1, text=self.t("expected_country")).pack(side="left")
        ttk.Entry(guard_row1, textvariable=self.expected_country_var, width=8).pack(side="left", padx=(6, 12))
        ttk.Label(guard_row1, text=self.t("expected_ip")).pack(side="left")
        ttk.Entry(guard_row1, textvariable=self.expected_ip_var, width=18).pack(side="left", padx=(6, 12))
        ttk.Label(guard_row1, text=self.t("test_url")).pack(side="left")
        ttk.Entry(guard_row1, textvariable=self.vars["test_url"]).pack(
            side="left", fill="x", expand=True, padx=(6, 0)
        )

        # ==================== TAB 3: Routing & Apps ====================
        routing_tab = ttk.Frame(notebook, padding=8)
        notebook.add(routing_tab, text=self.t("tab_routing"))

        preset_frame = ttk.LabelFrame(routing_tab, text=self.t("preset"), padding=8)
        preset_frame.pack(fill="x", pady=(0, 8))
        preset_row = ttk.Frame(preset_frame)
        preset_row.pack(fill="x")
        if self.preset_var.get() not in PRESET_NAMES:
            self.preset_var.set(PRESET_NAMES[0])
        self.preset_box = ttk.Combobox(
            preset_row,
            textvariable=self.preset_var,
            values=PRESET_NAMES,
            state="readonly",
            width=18,
        )
        self.preset_box.pack(side="left", padx=(0, 8))
        ttk.Button(preset_row, text=self.t("apply_preset"), command=self._apply_preset).pack(side="left")
        ttk.Label(preset_frame, text=self.t("preset_hint"), wraplength=820).pack(
            anchor="w", pady=(4, 0)
        )

        websites_frame = ttk.LabelFrame(routing_tab, text=self.t("websites_frame"), padding=8)
        websites_frame.pack(fill="x", pady=(0, 8))
        site_row = ttk.Frame(websites_frame)
        site_row.pack(fill="x")
        ttk.Label(site_row, text=self.t("website")).pack(side="left")
        ttk.Entry(site_row, textvariable=self.website_entry_var).pack(
            side="left", fill="x", expand=True, padx=8
        )
        ttk.Button(site_row, text="+", width=3, command=self._add_website).pack(side="left")
        site_list_row = ttk.Frame(websites_frame)
        site_list_row.pack(fill="x", pady=(6, 0))
        self.websites_listbox = tk.Listbox(
            site_list_row,
            height=3,
            selectmode="extended",
            exportselection=False,
            activestyle="none",
        )
        self.websites_listbox.pack(side="left", fill="both", expand=True)
        site_scroll = ttk.Scrollbar(site_list_row, orient="vertical", command=self.websites_listbox.yview)
        site_scroll.pack(side="right", fill="y")
        self.websites_listbox.configure(yscrollcommand=site_scroll.set)
        ttk.Button(
            websites_frame,
            text=self.t("remove_selected"),
            command=self._remove_websites,
        ).pack(anchor="w", pady=(6, 0))

        apps_frame = ttk.LabelFrame(routing_tab, text=self.t("apps_frame"), padding=8)
        apps_frame.pack(fill="both", expand=True, pady=(0, 6))
        app_row = ttk.Frame(apps_frame)
        app_row.pack(fill="x")
        ttk.Label(app_row, text=self.t("application")).pack(side="left")
        ttk.Entry(app_row, textvariable=self.app_path_var).pack(
            side="left", fill="x", expand=True, padx=8
        )
        ttk.Button(app_row, text=self.t("browse"), command=self._browse_app).pack(side="left")
        ttk.Button(app_row, text="+", width=3, command=self._add_app).pack(side="left", padx=(6, 0))

        args_row = ttk.Frame(apps_frame)
        args_row.pack(fill="x", pady=(5, 0))
        ttk.Label(args_row, text=self.t("arguments")).pack(side="left")
        ttk.Entry(args_row, textvariable=self.app_args_var).pack(
            side="left", fill="x", expand=True, padx=(8, 12)
        )
        ttk.Label(args_row, text=self.t("bind_profile")).pack(side="left")
        self.app_profile_box = ttk.Combobox(
            args_row,
            textvariable=self.app_profile_var,
            state="readonly",
            width=18,
            values=self._app_profile_options(),
        )
        self.app_profile_box.pack(side="left", padx=(6, 0))
        if not self.app_profile_var.get():
            self.app_profile_var.set(self.t("active_connection_option"))

        spec_row = ttk.Frame(apps_frame)
        spec_row.pack(fill="x", pady=(5, 0))
        ttk.Label(spec_row, text=self.t("expected_country")).pack(side="left")
        ttk.Entry(spec_row, textvariable=self.app_expected_country_var, width=6).pack(side="left", padx=(4, 10))
        ttk.Label(spec_row, text=self.t("expected_ip")).pack(side="left")
        ttk.Entry(spec_row, textvariable=self.app_expected_ip_var, width=15).pack(side="left", padx=(4, 10))
        ttk.Checkbutton(spec_row, text=self.t("strict_app_isolation"), variable=self.app_strict_var).pack(
            side="left", padx=(0, 8)
        )
        ttk.Checkbutton(spec_row, text=self.t("chromium_isolation"), variable=self.app_chromium_var).pack(
            side="left", padx=(0, 8)
        )
        ttk.Checkbutton(spec_row, text=self.t("block_on_mismatch"), variable=self.app_block_mismatch_var).pack(
            side="left"
        )

        tree_row = ttk.Frame(apps_frame)
        tree_row.pack(fill="both", expand=True, pady=(6, 0))
        self.apps_tree = ttk.Treeview(
            tree_row,
            columns=("app", "profile", "guard", "args"),
            show="headings",
            height=4,
            selectmode="extended",
        )
        self.apps_tree.heading("app", text=self.t("application"))
        self.apps_tree.heading("profile", text=self.t("col_profile"))
        self.apps_tree.heading("guard", text=self.t("col_guard"))
        self.apps_tree.heading("args", text=self.t("arguments"))
        self.apps_tree.column("app", width=330, anchor="w")
        self.apps_tree.column("profile", width=130, anchor="w")
        self.apps_tree.column("guard", width=210, anchor="w")
        self.apps_tree.column("args", width=130, anchor="w")
        self.apps_tree.pack(side="left", fill="both", expand=True)
        app_scroll = ttk.Scrollbar(tree_row, orient="vertical", command=self.apps_tree.yview)
        app_scroll.pack(side="right", fill="y")
        self.apps_tree.configure(yscrollcommand=app_scroll.set)
        self.apps_tree.bind("<<TreeviewSelect>>", self._on_app_select)

        app_buttons = ttk.Frame(apps_frame)
        app_buttons.pack(fill="x", pady=(6, 0))
        ttk.Button(app_buttons, text=self.t("remove_selected"), command=self._remove_apps).pack(side="left")
        ttk.Button(app_buttons, text=self.t("lock_app_exit"), command=self._lock_app_exit).pack(
            side="left", padx=(8, 0)
        )
        ttk.Button(app_buttons, text=self.t("verify_app_exit"), command=self._verify_app_exit).pack(
            side="left", padx=(8, 0)
        )
        ttk.Button(
            app_buttons,
            text=self.t("launch_selected"),
            command=self._launch_selected_apps,
        ).pack(side="left", padx=(8, 0))
        ttk.Button(
            app_buttons,
            text=self.t("create_shortcut"),
            command=self._create_app_shortcut,
        ).pack(side="left", padx=(8, 0))

        self._refresh_websites()
        self._refresh_apps()
        self._refresh_pac_script()

    def _build_ssh_subframe(self) -> None:
        frame = ttk.Frame(self.conn_detail_host)
        self.ssh_frame = frame
        self._field(frame, self.t("ssh_host"), "ssh_host", 0, 0)
        self._field(frame, self.t("ssh_user"), "ssh_user", 0, 2)
        self._field(frame, self.t("ssh_port"), "ssh_port", 1, 0)
        self._field(frame, self.t("remote_proxy_host"), "remote_proxy_host", 1, 2)
        self._field(frame, self.t("remote_proxy_port"), "remote_proxy_port", 2, 0)

        ttk.Label(frame, text=self.t("authentication")).grid(
            row=2, column=2, sticky="w", padx=(0, 6), pady=4
        )
        self.auth_display = tk.StringVar(value=self._auth_label(self.vars["auth_mode"].get()))
        self.auth_box = ttk.Combobox(
            frame,
            textvariable=self.auth_display,
            values=(self.t("auth_key"), self.t("auth_password")),
            state="readonly",
            width=22,
        )
        self.auth_box.grid(row=2, column=3, sticky="ew", padx=(0, 6), pady=4)
        self.auth_box.bind("<<ComboboxSelected>>", lambda _e: self._sync_ssh_pw_state())

        ttk.Label(frame, text=self.t("ssh_password")).grid(
            row=3, column=0, sticky="w", padx=(0, 6), pady=4
        )
        self.ssh_pw_entry = ttk.Entry(frame, textvariable=self.ssh_password_var, show="*", width=22)
        self.ssh_pw_entry.grid(row=3, column=1, sticky="ew", padx=(0, 14), pady=4)

        pw_opts = ttk.Frame(frame)
        pw_opts.grid(row=3, column=2, columnspan=2, sticky="w", pady=4)
        ttk.Checkbutton(
            pw_opts,
            text=self.t("save_ssh_password"),
            variable=self.save_ssh_password_var,
        ).pack(side="left", padx=(0, 8))
        ttk.Button(pw_opts, text=self.t("clear_password"), command=self._clear_saved_ssh_password).pack(
            side="left"
        )
        self._sync_ssh_pw_state()

    def _build_bridge_subframe(self) -> None:
        frame = ttk.Frame(self.conn_detail_host)
        self.bridge_frame = frame
        self._node_field(frame, self.t("proxy_server"), "server", 0, 0)
        self._node_field(frame, self.t("proxy_port"), "port", 0, 2)
        self._node_field(frame, self.t("proxy_username"), "username", 1, 0)
        self._node_field(frame, self.t("proxy_password"), "password", 1, 2, show="*")
        self._node_field(frame, self.t("proxy_sni"), "sni", 2, 0)
        opts = ttk.Frame(frame)
        opts.grid(row=2, column=2, columnspan=2, sticky="w", pady=4)
        ttk.Checkbutton(opts, text=self.t("proxy_tls"), variable=self.node_tls_var).pack(side="left", padx=(0, 10))
        ttk.Checkbutton(opts, text=self.t("proxy_skip_cert"), variable=self.node_skip_cert_var).pack(side="left")

    def _build_mihomo_subframe(self) -> None:
        frame = ttk.Frame(self.conn_detail_host)
        self.mihomo_frame = frame
        self._node_field(frame, self.t("proxy_server"), "server", 0, 0)
        self._node_field(frame, self.t("proxy_port"), "port", 0, 2)
        self._node_field(frame, self.t("proxy_uuid"), "uuid", 1, 0)
        self._node_field(frame, self.t("proxy_password"), "password", 1, 2, show="*")
        self._node_combo(frame, self.t("proxy_security"), "security", ("none", "tls", "reality"), 2, 0)
        self._node_combo(
            frame,
            self.t("proxy_network"),
            "network",
            ("tcp", "ws", "grpc", "httpupgrade", "xhttp"),
            2,
            2,
        )
        self._node_field(frame, self.t("proxy_sni"), "sni", 3, 0)
        self._node_field(frame, self.t("proxy_fingerprint"), "fingerprint", 3, 2)
        self._node_field(frame, self.t("proxy_flow"), "flow", 4, 0)
        self._node_field(frame, self.t("proxy_cipher"), "cipher", 4, 2)
        self._node_field(frame, self.t("proxy_ws_path"), "ws_path", 5, 0)
        self._node_field(frame, self.t("proxy_ws_host"), "ws_host", 5, 2)
        self._node_field(frame, self.t("proxy_pbk"), "reality_public_key", 6, 0)
        self._node_field(frame, self.t("proxy_sid"), "reality_short_id", 6, 2)
        self._node_field(frame, self.t("proxy_alpn"), "alpn", 7, 0)
        extra = ttk.Frame(frame)
        extra.grid(row=7, column=2, columnspan=2, sticky="w", pady=4)
        ttk.Checkbutton(extra, text=self.t("proxy_skip_cert"), variable=self.node_skip_cert_var).pack(side="left")

    def _build_mieru_subframe(self) -> None:
        frame = ttk.Frame(self.conn_detail_host)
        self.mieru_frame = frame
        self._node_field(frame, self.t("proxy_server"), "server", 0, 0)
        self._node_field(frame, self.t("proxy_port"), "port", 0, 2)
        self._node_field(frame, self.t("proxy_port_range"), "port_range", 1, 0)
        self._node_combo(frame, self.t("proxy_network"), "transport", ("TCP", "UDP"), 1, 2)
        self._node_field(frame, self.t("proxy_username"), "username", 2, 0)
        self._node_field(frame, self.t("proxy_password"), "password", 2, 2, show="*")
        self._node_combo(
            frame,
            self.t("proxy_multiplexing"),
            "multiplexing",
            ("MULTIPLEXING_OFF", "MULTIPLEXING_LOW", "MULTIPLEXING_MIDDLE", "MULTIPLEXING_HIGH"),
            3,
            0,
        )
        self._node_combo(
            frame,
            self.t("proxy_handshake"),
            "handshake_mode",
            ("HANDSHAKE_STANDARD", "HANDSHAKE_NO_WAIT"),
            3,
            2,
        )

    def _show_connection_subframe(self) -> None:
        for sub in (self.ssh_frame, self.bridge_frame, self.mihomo_frame, self.mieru_frame):
            if sub is not None:
                sub.pack_forget()
        ctype = normalize_connection_type(self.connection_type_var.get())
        if ctype == "ssh" and self.ssh_frame is not None:
            self.ssh_frame.pack(fill="x")
        elif ctype in BRIDGE_PROTOCOL_TYPES and self.bridge_frame is not None:
            self.bridge_frame.pack(fill="x")
        elif ctype == "mieru" and self.mieru_frame is not None:
            self.mieru_frame.pack(fill="x")
        elif self.mihomo_frame is not None:
            self.mihomo_frame.pack(fill="x")

    def _sync_ssh_pw_state(self) -> None:
        if self.ssh_pw_entry is None:
            return
        state = "normal" if self._current_auth_mode() == "password" else "disabled"
        self.ssh_pw_entry.configure(state=state)

    def _on_conn_type_selected(self, _event=None) -> None:
        ctype = self._conn_type_from_label(self.conn_type_display.get())
        self.connection_type_var.set(ctype)
        if ctype == "ssh":
            if not self.vars["ssh_host"].get().strip() and self.node_vars["server"].get().strip():
                self.vars["ssh_host"].set(self.node_vars["server"].get().strip())
        elif ctype in (*BRIDGE_PROTOCOL_TYPES, *MIHOMO_PROTOCOL_TYPES):
            if not self.node_vars["server"].get().strip() and self.vars["ssh_host"].get().strip():
                self.node_vars["server"].set(self.vars["ssh_host"].get().strip())
            cur_port = self.node_vars["port"].get().strip()
            if not cur_port or cur_port in ("22", "8080", "1080", "443", "8388", "2999"):
                defaults = {"http": "8080", "socks5": "1080", "ss": "8388", "mieru": "2999"}
                self.node_vars["port"].set(defaults.get(ctype, "443"))
            if ctype == "ss" and self.node_vars["cipher"].get() == "auto":
                self.node_vars["cipher"].set("aes-256-gcm")
        self._show_connection_subframe()

    def _field(self, parent, label: str, key: str, row: int, column: int) -> None:
        ttk.Label(parent, text=label).grid(row=row, column=column, sticky="w", padx=(0, 6), pady=4)
        ttk.Entry(parent, textvariable=self.vars[key], width=22).grid(
            row=row, column=column + 1, sticky="ew", padx=(0, 14), pady=4
        )
        parent.columnconfigure(column + 1, weight=1)

    def _node_field(
        self, parent, label: str, key: str, row: int, column: int, show: str = ""
    ) -> None:
        ttk.Label(parent, text=label).grid(row=row, column=column, sticky="w", padx=(0, 6), pady=3)
        ttk.Entry(parent, textvariable=self.node_vars[key], width=22, show=show).grid(
            row=row, column=column + 1, sticky="ew", padx=(0, 14), pady=3
        )
        parent.columnconfigure(column + 1, weight=1)

    def _node_combo(
        self, parent, label: str, key: str, values: tuple[str, ...], row: int, column: int
    ) -> None:
        ttk.Label(parent, text=label).grid(row=row, column=column, sticky="w", padx=(0, 6), pady=3)
        ttk.Combobox(
            parent,
            textvariable=self.node_vars[key],
            values=values,
            state="readonly",
            width=20,
        ).grid(row=row, column=column + 1, sticky="ew", padx=(0, 14), pady=3)
        parent.columnconfigure(column + 1, weight=1)

    def _language_name(self) -> str:
        return dict(LANGUAGES).get(self.language, "English")

    def _auth_label(self, mode: str) -> str:
        return self.t("auth_password" if normalize_auth_mode(mode) == "password" else "auth_key")

    def _current_auth_mode(self) -> str:
        if self.auth_display is None:
            return normalize_auth_mode(self.vars["auth_mode"].get())
        return "password" if self.auth_display.get() == self.t("auth_password") else "key"

    def _app_profile_options(self) -> list[str]:
        return [self.t("active_connection_option"), *self.profile_names]

    def _selected_app_profile_code(self) -> str:
        val = self.app_profile_var.get().strip()
        if not val or val == self.t("active_connection_option"):
            return ""
        return val

    def _on_language_selected(self, _event=None) -> None:
        if self.language_box is None:
            return
        code = next(
            (code for code, name in LANGUAGES if name == self.language_box.get()),
            None,
        )
        if not code or code == self.language:
            return
        self.vars["auth_mode"].set(self._current_auth_mode())
        bound_profile = self._selected_app_profile_code()
        self.language = code
        self.settings["language"] = code
        self._save_settings()
        self._rebuild_ui()
        self.app_profile_var.set(bound_profile or self.t("active_connection_option"))
        self.status_var.set(self.t("status_ready"))

    def _rebuild_ui(self) -> None:
        if self.root_frame is not None:
            self.root_frame.destroy()
            self.root_frame = None
        self._build_ui()
        self._set_firewall_badge(*self._firewall_badge)

    def _on_fail_closed_toggled(self) -> None:
        self._save_settings()
        self._refresh_pac_script()

    def _import_inline(self) -> None:
        raw = self.import_text_var.get().strip()
        if not raw:
            self._open_import_dialog()
            return
        self._apply_imported_text(raw)

    def _open_import_dialog(self) -> None:
        dlg = tk.Toplevel(self)
        dlg.title(self.t("import_dialog_title"))
        dlg.geometry("580x320")
        dlg.transient(self)
        dlg.grab_set()

        ttk.Label(dlg, text=self.t("import_dialog_hint"), wraplength=540).pack(
            anchor="w", padx=12, pady=(10, 6)
        )
        txt = tk.Text(dlg, height=11, wrap="word")
        txt.pack(fill="both", expand=True, padx=12, pady=4)
        if self.import_text_var.get().strip():
            txt.insert("1.0", self.import_text_var.get().strip())

        btns = ttk.Frame(dlg)
        btns.pack(fill="x", padx=12, pady=(6, 10))

        def do_import() -> None:
            content = txt.get("1.0", "end").strip()
            if self._apply_imported_text(content):
                dlg.destroy()

        ttk.Button(btns, text=self.t("import_btn"), command=do_import).pack(side="right")

    def _save_imported_entry_as_profile(self, entry: dict, *, persist: bool = True) -> str:
        ctype = normalize_connection_type(str(entry.get("connection_type", "vless")))
        node = normalize_proxy_node(entry.get("node"), ctype)
        name = str(entry.get("profile_name") or node.get("name") or f"{ctype.upper()}-{node.get('server', '')}").strip()
        if not name:
            name = f"{ctype.upper()}-Node"
        node_pw = str(node.get("password", ""))
        node_to_store = dict(node)
        if isinstance(node_to_store.get("raw_mihomo"), dict) and node_to_store["raw_mihomo"]:
            raw_copy = dict(node_to_store["raw_mihomo"])
            if node_pw:
                raw_copy.pop("password", None)
            node_to_store["raw_mihomo"] = raw_copy
        if node_pw:
            pw_enc = protect_secret(node_pw)
            node_to_store["password"] = ""
        else:
            pw_enc = ""
        base_profile = dict(DEFAULTS)
        base_profile.update(
            {
                "connection_type": ctype,
                "proxy_node": node_to_store,
                "proxy_password_enc": pw_enc,
                "save_ssh_password": False,
                "ssh_password_enc": "",
                "chain_hops": [],
                "websites": list(self.websites),
                "apps": [dict(a) for a in self.apps],
                "preset": self.preset_var.get(),
            }
        )
        self.settings.setdefault("profiles", {})[name] = base_profile
        if persist:
            self._save_settings()
            self._refresh_profile_comboboxes()
        return name

    def _open_subscription_picker_dialog(self) -> None:
        yaml_path = find_local_clash_profile_yaml()
        dlg = tk.Toplevel(self)
        dlg.title(self.t("gm_picker_title"))
        dlg.geometry("760x500")
        dlg.transient(self)
        dlg.grab_set()

        source_var = tk.StringVar(value=str(yaml_path) if yaml_path else self.t("gm_picker_not_found"))
        filter_var = tk.StringVar()
        parsed_entries: list[dict] = []

        top = ttk.Frame(dlg, padding=(12, 10, 12, 4))
        top.pack(fill="x")
        ttk.Label(top, text=self.t("gm_picker_source")).pack(side="left")
        ttk.Entry(top, textvariable=source_var, state="readonly").pack(side="left", fill="x", expand=True, padx=6)

        search_row = ttk.Frame(dlg, padding=(12, 4, 12, 4))
        search_row.pack(fill="x")
        ttk.Label(search_row, text=self.t("gm_picker_filter")).pack(side="left")
        filter_entry = ttk.Entry(search_row, textvariable=filter_var)
        filter_entry.pack(side="left", fill="x", expand=True, padx=6)
        count_var = tk.StringVar(value="")
        ttk.Label(search_row, textvariable=count_var).pack(side="left")

        tree_frame = ttk.Frame(dlg, padding=(12, 4, 12, 4))
        tree_frame.pack(fill="both", expand=True)
        cols = ("name", "type", "endpoint")
        tree = ttk.Treeview(tree_frame, columns=cols, show="headings", selectmode="extended")
        tree.heading("name", text=self.t("gm_picker_col_name"))
        tree.heading("type", text=self.t("gm_picker_col_type"))
        tree.heading("endpoint", text=self.t("gm_picker_col_endpoint"))
        tree.column("name", width=260)
        tree.column("type", width=90, anchor="center")
        tree.column("endpoint", width=340)
        vsb = ttk.Scrollbar(tree_frame, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=vsb.set)
        tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

        visible_indices: list[int] = []

        def refresh_tree(*_args) -> None:
            tree.delete(*tree.get_children())
            visible_indices.clear()
            kw = filter_var.get().strip().lower()
            for idx, entry in enumerate(parsed_entries):
                node = entry["node"]
                name = str(entry["profile_name"])
                ctype = str(entry["connection_type"]).upper()
                endpoint = f"{node['server']}:{node['port']}"
                hay = f"{name} {ctype} {endpoint}".lower()
                if kw and kw not in hay:
                    continue
                visible_indices.append(idx)
                tree.insert("", "end", iid=str(idx), values=(name, ctype, endpoint))
            count_var.set(self.t("gm_picker_count", shown=len(visible_indices), total=len(parsed_entries)))

        def load_yaml_file(path: Path | None) -> None:
            parsed_entries.clear()
            for item in load_local_custom_nodes():
                e = clash_proxy_to_pilot_entry(item)
                e["source_tag"] = "★ 自定义"
                parsed_entries.append(e)
            if path is not None and path.is_file():
                try:
                    raw_proxies = parse_clash_yaml_proxies(path.read_text(encoding="utf-8", errors="replace"))
                    for item in raw_proxies:
                        e = clash_proxy_to_pilot_entry(item)
                        e["source_tag"] = "本地订阅"
                        parsed_entries.append(e)
                    source_var.set(str(path))
                except Exception as exc:
                    messagebox.showerror(APP_NAME, str(exc), parent=dlg)
            elif not parsed_entries:
                source_var.set(self.t("gm_picker_not_found"))
            refresh_tree()

        def browse_yaml() -> None:
            chosen = filedialog.askopenfilename(
                parent=dlg,
                title=self.t("gm_picker_browse"),
                filetypes=[("YAML", "*.yaml;*.yml"), (self.t("filetype_all"), "*.*")],
            )
            if chosen:
                load_yaml_file(Path(chosen))

        ttk.Button(top, text=self.t("gm_picker_browse"), command=browse_yaml).pack(side="left")

        def selected_entries() -> list[dict]:
            return [parsed_entries[int(iid)] for iid in tree.selection() if int(iid) < len(parsed_entries)]

        def load_as_current(_event=None) -> None:
            chosen = selected_entries()
            if not chosen:
                return
            entry = chosen[0]
            ctype = normalize_connection_type(entry["connection_type"])
            self.connection_type_var.set(ctype)
            self.conn_type_display.set(self._conn_type_label(ctype))
            self._load_node_into_vars(entry["node"])
            self._show_connection_subframe()
            self.current_profile.set(entry["profile_name"])
            self._refresh_pipeline_ui()
            self.status_var.set(self.t("msg_imported_node", name=entry["profile_name"], type=ctype.upper()))
            dlg.destroy()

        def add_as_chain_hop() -> None:
            chosen = selected_entries()
            if not chosen:
                return
            added: list[str] = []
            cur = self.current_profile.get().strip()
            for entry in chosen:
                saved_name = self._save_imported_entry_as_profile(entry)
                if saved_name != cur and saved_name not in self.chain_hops:
                    self.chain_hops.append(saved_name)
                    added.append(saved_name)
            self._refresh_chain_summary()
            if added:
                self.status_var.set(self.t("msg_gm_added_chain", count=len(added)))
            dlg.destroy()

        def batch_save_profiles() -> None:
            chosen = selected_entries()
            if not chosen:
                return
            for entry in chosen:
                self._save_imported_entry_as_profile(entry)
            self.status_var.set(self.t("msg_gm_saved_profiles", count=len(chosen)))
            dlg.destroy()

        tree.bind("<Double-1>", load_as_current)
        filter_var.trace_add("write", refresh_tree)

        btns = ttk.Frame(dlg, padding=(12, 6, 12, 10))
        btns.pack(fill="x")
        ttk.Button(btns, text=self.t("gm_picker_load_current"), command=load_as_current).pack(side="left", padx=(0, 6))
        ttk.Button(btns, text=self.t("gm_picker_add_chain"), command=add_as_chain_hop).pack(side="left", padx=(0, 6))
        ttk.Button(btns, text=self.t("gm_picker_save_profiles"), command=batch_save_profiles).pack(side="left")
        ttk.Button(btns, text=self.t("gm_picker_close"), command=dlg.destroy).pack(side="right")

        load_yaml_file(yaml_path)
        filter_entry.focus_set()

    def _build_embedded_node_browser(self, parent: ttk.Frame) -> None:
        filter_var = tk.StringVar()
        only_usable_var = tk.BooleanVar(value=False)
        count_var = tk.StringVar(value="")
        parsed_entries: list[dict] = []
        list_gen: list[int] = [0]
        current_yaml_path: list[Path | None] = [find_local_clash_profile_yaml()]
        sort_by_latency: list[bool] = [False]
        batch_running: list[bool] = [False]

        bar = ttk.Frame(parent, style="Card.TFrame")
        bar.pack(fill="x", pady=(0, 6))
        ttk.Label(bar, text=self.t("gm_picker_filter"), style="Card.TLabel").pack(side="left")
        ttk.Entry(bar, textvariable=filter_var).pack(side="left", fill="x", expand=True, padx=(6, 8))
        ttk.Label(bar, textvariable=count_var, style="Card.TLabel", foreground="#64748b").pack(side="left", padx=(0, 8))

        # Pack bottom actions BEFORE tree_frame so buttons are NEVER clipped at smaller window heights
        actions = ttk.Frame(parent, style="Card.TFrame")
        actions.pack(side="bottom", fill="x", pady=(6, 0))

        tree_frame = ttk.Frame(parent, style="Card.TFrame")
        tree_frame.pack(fill="both", expand=True)
        cols = ("name", "type", "endpoint", "latency")
        tree = ttk.Treeview(tree_frame, columns=cols, show="headings", selectmode="extended", height=6)
        if self.theme_mode == "dark":
            tree.tag_configure("odd", background="#243147")
            tree.tag_configure("even", background="#1E293B")
            tree.tag_configure("lat_fast", foreground="#4ADE80")
            tree.tag_configure("lat_mid", foreground="#FBBF24")
            tree.tag_configure("lat_slow", foreground="#FB923C")
            tree.tag_configure("lat_fail", foreground="#F87171")
        else:
            tree.tag_configure("odd", background="#F8FAFC")
            tree.tag_configure("even", background="#FFFFFF")
            tree.tag_configure("lat_fast", foreground="#15803D")
            tree.tag_configure("lat_mid", foreground="#B45309")
            tree.tag_configure("lat_slow", foreground="#C2410C")
            tree.tag_configure("lat_fail", foreground="#B91C1C")
        tree.heading("name", text=self.t("gm_picker_col_name"))
        tree.heading("type", text=self.t("gm_picker_col_type"))
        tree.heading("endpoint", text=self.t("gm_picker_col_endpoint"))
        tree.heading("latency", text=self.t("gm_picker_col_latency"))
        tree.column("name", width=275)
        tree.column("type", width=80, anchor="center")
        tree.column("endpoint", width=305)
        tree.column("latency", width=145, anchor="center")
        vsb = ttk.Scrollbar(tree_frame, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=vsb.set)
        tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

        last_rendered_key: list[tuple] = []
        debounce_job: list[str | None] = [None]

        def _format_latency(entry: dict) -> tuple[str, str]:
            st = entry.get("_latency_state", "idle")
            ms = entry.get("_latency_ms")
            gtag = str(entry.get("_google_tag", "") or "")
            gsuf = f" · {gtag}" if gtag else ""
            if st == "testing":
                return f"⏳ {self.t('batch_test_testing')}", ""
            if st == "ok" and isinstance(ms, int) and ms > 0:
                if "⚠" in gtag:
                    return f"● {ms} ms{gsuf}", "lat_fail"
                if ms < 300:
                    return f"● {ms} ms{gsuf}", "lat_fast"
                if ms < 800:
                    return f"● {ms} ms{gsuf}", "lat_mid"
                return f"● {ms} ms{gsuf}", "lat_slow"
            if st == "fail":
                return f"✕ {self.t('batch_test_failed')}", "lat_fail"
            if gtag:
                return gtag, ("lat_fail" if "⚠" in gtag else "lat_fast")
            return "-", ""

        def _latency_sort_key(item: tuple[int, dict]) -> tuple[int, int, int]:
            idx, e = item
            st = e.get("_latency_state", "idle")
            ms = e.get("_latency_ms")
            if st == "ok" and isinstance(ms, int) and ms > 0:
                return (0, ms, idx)
            if st == "testing":
                return (1, 0, idx)
            if st == "idle":
                return (2, 0, idx)
            return (3, 0, idx)

        def refresh_tree(*_args, force: bool = False) -> None:
            if not tree.winfo_exists():
                return
            kw = filter_var.get().strip().lower()
            only_ok = bool(only_usable_var.get())
            matched: list[tuple[int, dict]] = []
            for idx, entry in enumerate(parsed_entries):
                if kw and kw not in entry["_search"]:
                    continue
                if only_ok and entry.get("_latency_state") != "ok":
                    continue
                matched.append((idx, entry))
            if sort_by_latency[0]:
                matched.sort(key=_latency_sort_key)
            rows_to_show: list[tuple[str, str, str, str, str, str]] = []
            for idx, entry in matched:
                lat_txt, lat_tag = _format_latency(entry)
                rows_to_show.append(
                    (str(idx), entry["_display"], entry["_ctype_up"], entry["_endpoint"], lat_txt, lat_tag)
                )
            render_key = (
                kw,
                only_ok,
                sort_by_latency[0],
                len(rows_to_show),
                rows_to_show[0][0] if rows_to_show else "",
                rows_to_show[-1][0] if rows_to_show else "",
            )
            if (
                not force
                and last_rendered_key
                and last_rendered_key[0] == render_key
                and len(tree.get_children()) == len(rows_to_show)
            ):
                return
            last_rendered_key[:] = [render_key]
            tree.delete(*tree.get_children())
            for shown, (iid, display_name, ctype_up, endpoint, lat_txt, lat_tag) in enumerate(rows_to_show):
                base_tag = "odd" if shown % 2 else "even"
                tags = (base_tag, lat_tag) if lat_tag else (base_tag,)
                tree.insert("", "end", iid=iid, values=(display_name, ctype_up, endpoint, lat_txt), tags=tags)
            count_var.set(self.t("gm_picker_count", shown=len(rows_to_show), total=len(parsed_entries)))

        def _update_single_row(idx: int) -> None:
            if not tree.winfo_exists() or idx >= len(parsed_entries):
                return
            iid = str(idx)
            entry = parsed_entries[idx]
            if only_usable_var.get():
                refresh_tree(force=True)
                return
            if not tree.exists(iid):
                return
            lat_txt, lat_tag = _format_latency(entry)
            tree.set(iid, "latency", lat_txt)
            cur_tags = tree.item(iid, "tags")
            base_tag = "odd" if "odd" in cur_tags else "even"
            tree.item(iid, tags=(base_tag, lat_tag) if lat_tag else (base_tag,))

        def schedule_refresh_tree(*_args) -> None:
            if debounce_job[0] is not None:
                try:
                    self.after_cancel(debounce_job[0])
                except tk.TclError:
                    pass
            debounce_job[0] = self.after(180, refresh_tree)

        def trigger_sort_by_latency() -> None:
            sort_by_latency[0] = True
            refresh_tree(force=True)

        tree.heading("latency", text=self.t("gm_picker_col_latency"), command=trigger_sort_by_latency)

        def _collect_entries_sync(path: Path | None, profiles_snapshot: dict) -> list[dict]:
            collected: list[dict] = []
            # 1) Saved local ProxyPilot profiles (metadata only — no DPAPI decrypt on list render!)
            for pname in sorted(profiles_snapshot):
                prof = profiles_snapshot[pname]
                pctype = normalize_connection_type(str(prof.get("connection_type", "ssh")))
                if pctype == "ssh":
                    ssh_host = str(prof.get("ssh_host", "")).strip()
                    if not ssh_host:
                        continue
                    pnode = normalize_proxy_node(
                        {
                            "type": "ssh",
                            "name": pname,
                            "server": ssh_host,
                            "port": str(prof.get("ssh_port", "22")),
                            "username": str(prof.get("ssh_user", "")),
                        },
                        "vless",
                    )
                    collected.append(
                        {"connection_type": "ssh", "profile_name": pname, "node": pnode, "source_tag": "本机配置", "saved_profile": pname}
                    )
                else:
                    node_raw = dict(prof.get("proxy_node") or {})
                    pnode = normalize_proxy_node(node_raw, pctype)
                    if not pnode["server"]:
                        continue
                    collected.append(
                        {"connection_type": pctype, "profile_name": pname, "node": pnode, "source_tag": "本机配置", "saved_profile": pname}
                    )
            # 2) Local custom proxy nodes (optional custom_nodes.json)
            for item in load_local_custom_nodes():
                raw_type = str(item.get("type", "")).strip().lower()
                if raw_type == "ssh":
                    pnode = normalize_proxy_node(
                        {
                            "type": "vless",
                            "name": str(item.get("name", "")),
                            "server": str(item.get("server", "")),
                            "port": str(item.get("port", "22")),
                            "username": str(item.get("username", "")),
                            "password": str(item.get("password", "")),
                        },
                        "vless",
                    )
                    collected.append(
                        {
                            "connection_type": "ssh",
                            "profile_name": str(item.get("name", "")) or f"SSH-{item.get('server', '')}",
                            "node": pnode,
                            "source_tag": "★ 自定义",
                        }
                    )
                else:
                    e = clash_proxy_to_pilot_entry(item)
                    e["source_tag"] = "★ 自定义"
                    collected.append(e)
            # 3) Local Clash / Mihomo YAML subscription nodes
            if path is not None and path.is_file():
                try:
                    raw_proxies = parse_clash_yaml_proxies(path.read_text(encoding="utf-8", errors="replace"))
                    for item in raw_proxies:
                        e = clash_proxy_to_pilot_entry(item)
                        e["source_tag"] = "本地订阅"
                        collected.append(e)
                except Exception:
                    pass
            # Precompute display & search fields once off the UI thread
            for e in collected:
                node = e["node"]
                tag = e.get("source_tag", "")
                raw_name = str(e["profile_name"])
                disp = f"[{tag}] {raw_name}" if tag else raw_name
                ct_up = str(e["connection_type"]).upper()
                ep = f"{node['server']}:{node['port']}"
                e["_display"] = disp
                e["_ctype_up"] = ct_up
                e["_endpoint"] = ep
                e["_search"] = f"{disp} {ct_up} {ep}".lower()
            return collected

        def load_yaml_async(path: Path | None) -> None:
            current_yaml_path[0] = path
            profiles_snap = {k: dict(v) for k, v in self.settings.get("profiles", {}).items() if isinstance(v, dict)}

            def _worker() -> None:
                items = _collect_entries_sync(path, profiles_snap)

                def _apply() -> None:
                    if not tree.winfo_exists():
                        return
                    list_gen[0] += 1
                    if self._batch_test_stop is not None:
                        self._batch_test_stop.set()
                    parsed_entries[:] = items
                    last_rendered_key.clear()
                    refresh_tree()

                self.after(0, _apply)

            threading.Thread(target=_worker, daemon=True).start()

        def refresh_gm() -> None:
            load_yaml_async(find_local_clash_profile_yaml())

        def browse_yaml() -> None:
            chosen = filedialog.askopenfilename(
                parent=self,
                title=self.t("gm_picker_browse"),
                filetypes=[("YAML", "*.yaml;*.yml"), (self.t("filetype_all"), "*.*")],
            )
            if chosen:
                load_yaml_async(Path(chosen))

        batch_btn_var = tk.StringVar(value=self.t("batch_test_btn"))
        batch_mode_var = tk.StringVar(value=self.t("batch_mode_fast"))

        def toggle_batch_test() -> None:
            if batch_running[0]:
                if self._batch_test_stop is not None:
                    self._batch_test_stop.set()
                return
            sel_iids = list(tree.selection())
            if len(sel_iids) >= 2:
                target_indices = [int(iid) for iid in sel_iids if int(iid) < len(parsed_entries)]
            else:
                target_indices = [int(iid) for iid in tree.get_children() if int(iid) < len(parsed_entries)]
            if not target_indices:
                self.status_var.set(self.t("batch_test_no_nodes"))
                return

            has_non_ssh = any(
                normalize_connection_type(str(parsed_entries[i].get("connection_type", "ssh"))) != "ssh"
                for i in target_indices
            )
            mihomo_exe = self._choose_mihomo_core() if has_non_ssh else None
            if has_non_ssh and not mihomo_exe:
                messagebox.showwarning(APP_NAME, self.t("msg_mihomo_missing"))
                return

            locked_iface = self.outbound_interface_var.get().strip()
            iface_label = locked_iface or self.t("outbound_iface_auto")
            is_strict = batch_mode_var.get() == self.t("batch_mode_strict")
            if is_strict:
                test_url = (self.vars["test_url"].get() or "").strip() or "https://www.google.com/generate_204"
                unified_delay = False
                timeout_ms = 7000
            else:
                test_url = "http://www.gstatic.com/generate_204"
                unified_delay = True
                timeout_ms = 5000
            yaml_path_snap = current_yaml_path[0]
            profiles_snap = {
                k: dict(v) for k, v in self.settings.get("profiles", {}).items() if isinstance(v, dict)
            }

            stop_evt = threading.Event()
            self._batch_test_stop = stop_evt
            my_gen = list_gen[0]
            batch_running[0] = True
            batch_btn_var.set(self.t("batch_test_stop"))

            for idx in target_indices:
                parsed_entries[idx]["_latency_state"] = "testing"
                parsed_entries[idx]["_latency_ms"] = None
                parsed_entries[idx]["_latency_err"] = ""
                _update_single_row(idx)

            total = len(target_indices)
            progress = {"done": 0, "ok": 0}
            self.status_var.set(
                self.t("batch_test_progress", iface=iface_label, done=0, total=total, ok=0)
            )

            def _worker() -> None:
                src_ip = ""
                if locked_iface:
                    try:
                        src_ip = self._resolve_interface_ip(locked_iface)
                    except ValueError as exc:
                        def _iface_err(msg=str(exc)) -> None:
                            batch_running[0] = False
                            batch_btn_var.set(self.t("batch_test_btn"))
                            for idx in target_indices:
                                parsed_entries[idx]["_latency_state"] = "idle"
                                _update_single_row(idx)
                            self.status_var.set(msg)
                        if tree.winfo_exists():
                            self.after(0, _iface_err)
                        return

                prepared: list[tuple[int, dict]] = []
                for idx in target_indices:
                    src_entry = parsed_entries[idx]
                    e_copy = dict(src_entry)
                    node_copy = dict(src_entry.get("node") or {})
                    saved_name = str(src_entry.get("saved_profile", "")).strip()
                    if saved_name and saved_name in profiles_snap:
                        enc_pw = str(profiles_snap[saved_name].get("proxy_password_enc", "")).strip()
                        if enc_pw and not node_copy.get("password"):
                            try:
                                node_copy["password"] = unprotect_secret(enc_pw)
                            except Exception:
                                pass
                    e_copy["node"] = node_copy
                    prepared.append((idx, e_copy))

                def _on_res(idx: int, delay_ms: int | None, err: str) -> None:
                    def _apply_one() -> None:
                        if not tree.winfo_exists() or list_gen[0] != my_gen or idx >= len(parsed_entries):
                            return
                        progress["done"] += 1
                        if delay_ms is not None and delay_ms > 0:
                            progress["ok"] += 1
                            parsed_entries[idx]["_latency_state"] = "ok"
                            parsed_entries[idx]["_latency_ms"] = delay_ms
                            parsed_entries[idx]["_latency_err"] = ""
                        else:
                            parsed_entries[idx]["_latency_state"] = "fail"
                            parsed_entries[idx]["_latency_ms"] = None
                            parsed_entries[idx]["_latency_err"] = err
                        _update_single_row(idx)
                        self.status_var.set(
                            self.t(
                                "batch_test_progress",
                                iface=iface_label,
                                done=progress["done"],
                                total=total,
                                ok=progress["ok"],
                            )
                        )

                    if tree.winfo_exists():
                        self.after(0, _apply_one)

                extra_dns: list[str] = []
                if yaml_path_snap is not None and yaml_path_snap.is_file():
                    try:
                        extra_dns = extract_clash_proxy_server_nameservers(
                            yaml_path_snap.read_text(encoding="utf-8", errors="replace")
                        )
                    except OSError:
                        pass

                try:
                    batch_test_nodes_via_mihomo(
                        mihomo_exe,
                        prepared,
                        interface_name=locked_iface,
                        source_ip=src_ip,
                        test_url=test_url,
                        timeout_ms=timeout_ms,
                        max_workers=8,
                        unified_delay=unified_delay,
                        extra_proxy_dns=extra_dns,
                        stop_event=stop_evt,
                        on_result=_on_res,
                    )
                finally:
                    cancelled = stop_evt.is_set()

                    def _finish() -> None:
                        batch_running[0] = False
                        batch_btn_var.set(self.t("batch_test_btn"))
                        if list_gen[0] != my_gen:
                            return
                        for idx in target_indices:
                            if idx < len(parsed_entries) and parsed_entries[idx].get("_latency_state") == "testing":
                                parsed_entries[idx]["_latency_state"] = "idle"
                        sort_by_latency[0] = True
                        refresh_tree(force=True)
                        if cancelled:
                            self.status_var.set(
                                self.t(
                                    "batch_test_stopped",
                                    iface=iface_label,
                                    ok=progress["ok"],
                                    done=progress["done"],
                                )
                            )
                        else:
                            self.status_var.set(
                                self.t(
                                    "batch_test_done",
                                    iface=iface_label,
                                    ok=progress["ok"],
                                    total=total,
                                )
                            )

                    if tree.winfo_exists():
                        self.after(0, _finish)

            threading.Thread(target=_worker, name="ProxyPilot-BatchTest", daemon=True).start()

        ttk.Checkbutton(
            bar,
            text=self.t("batch_test_only_ok"),
            variable=only_usable_var,
            command=lambda: refresh_tree(force=True),
        ).pack(side="left", padx=(0, 6))
        ttk.Combobox(
            bar,
            textvariable=batch_mode_var,
            values=[self.t("batch_mode_fast"), self.t("batch_mode_strict")],
            state="readonly",
            width=15,
        ).pack(side="left", padx=(0, 4))
        ttk.Button(
            bar,
            textvariable=batch_btn_var,
            style="Primary.TButton",
            command=toggle_batch_test,
        ).pack(side="left", padx=(0, 4))
        ttk.Button(bar, text=self.t("batch_test_sort"), command=trigger_sort_by_latency).pack(
            side="left", padx=(0, 4)
        )
        ttk.Button(bar, text=self.t("refresh_gm_btn"), command=refresh_gm).pack(side="left", padx=(0, 4))
        ttk.Button(bar, text=self.t("gm_picker_browse"), command=browse_yaml).pack(side="left")

        def selected_entries() -> list[dict]:
            return [parsed_entries[int(iid)] for iid in tree.selection() if int(iid) < len(parsed_entries)]

        def load_as_current(_event=None) -> None:
            chosen = selected_entries()
            if not chosen:
                return
            entry = chosen[0]
            if entry.get("saved_profile"):
                pname = str(entry["saved_profile"])
                self.current_profile.set(pname)
                self._apply_profile(pname)
                self.status_var.set(self.t("msg_imported_node", name=pname, type=str(entry["connection_type"]).upper()))
                return
            ctype = normalize_connection_type(entry["connection_type"])
            self.connection_type_var.set(ctype)
            self.conn_type_display.set(self._conn_type_label(ctype))
            if ctype == "ssh":
                n = entry["node"]
                self.vars["ssh_host"].set(str(n.get("server", "")))
                self.vars["ssh_port"].set(str(n.get("port", "22") or "22"))
                self.vars["ssh_user"].set(str(n.get("username", "")))
                if n.get("password"):
                    self.vars["auth_mode"].set("password")
                    if self.auth_display is not None:
                        self.auth_display.set(self._auth_label("password"))
                    self.ssh_password_var.set(str(n["password"]))
                self._sync_ssh_pw_state()
            else:
                self._load_node_into_vars(entry["node"])
            self._show_connection_subframe()
            self.current_profile.set(entry["profile_name"])
            self._refresh_pipeline_ui()
            self.status_var.set(self.t("msg_imported_node", name=entry["profile_name"], type=ctype.upper()))

        def set_as_entry() -> None:
            chosen = selected_entries()
            if not chosen:
                return
            entry = chosen[0]
            if normalize_connection_type(entry["connection_type"]) == "ssh":
                messagebox.showwarning(
                    APP_NAME, self.t("msg_chain_ssh_unsupported", name=entry["profile_name"])
                )
                return
            saved_name = (
                str(entry["saved_profile"])
                if entry.get("saved_profile")
                else self._save_imported_entry_as_profile(entry)
            )
            cur = self.current_profile.get().strip()
            if saved_name == cur:
                messagebox.showwarning(APP_NAME, self.t("msg_chain_self_loop"))
                return
            self.chain_entry_var.set(saved_name)
            self._refresh_pipeline_ui()
            self.status_var.set(self.t("msg_pipe_set_entry", name=saved_name))

        def add_to_relay_pool() -> None:
            chosen = selected_entries()
            if not chosen:
                return
            added = 0
            mutated = False
            cur = self.current_profile.get().strip()
            entry_name = self.chain_entry_var.get().strip()
            for entry in chosen:
                if normalize_connection_type(entry["connection_type"]) == "ssh":
                    messagebox.showwarning(
                        APP_NAME, self.t("msg_chain_ssh_unsupported", name=entry["profile_name"])
                    )
                    continue
                if entry.get("saved_profile"):
                    saved_name = str(entry["saved_profile"])
                else:
                    saved_name = self._save_imported_entry_as_profile(entry, persist=False)
                    mutated = True
                if saved_name in (cur, entry_name) or saved_name in self.chain_relays:
                    continue
                self.chain_relays.append(saved_name)
                added += 1
            if mutated:
                self._save_settings()
                self._refresh_profile_comboboxes()
            self._refresh_pipeline_ui()
            if added:
                self.status_var.set(self.t("msg_pipe_added_relay", count=added))

        def batch_save() -> None:
            chosen = [e for e in selected_entries() if not e.get("saved_profile")]
            if not chosen:
                return
            for entry in chosen:
                self._save_imported_entry_as_profile(entry, persist=False)
            self._save_settings()
            self._refresh_profile_comboboxes()
            self.status_var.set(self.t("msg_gm_saved_profiles", count=len(chosen)))

        def add_top3_to_relay() -> None:
            usable = [
                (idx, e)
                for idx, e in enumerate(parsed_entries)
                if e.get("_latency_state") == "ok"
                and isinstance(e.get("_latency_ms"), int)
                and normalize_connection_type(str(e.get("connection_type", "ssh"))) != "ssh"
            ]
            if not usable:
                messagebox.showinfo(APP_NAME, self.t("msg_top3_no_usable"))
                return
            usable.sort(key=lambda item: (1 if "⚠" in str(item[1].get("_google_tag", "")) else 0, item[1]["_latency_ms"]))
            added = 0
            mutated = False
            cur = self.current_profile.get().strip()
            entry_name = self.chain_entry_var.get().strip()
            for _idx, entry in usable:
                if added >= 3:
                    break
                if entry.get("saved_profile"):
                    saved_name = str(entry["saved_profile"])
                else:
                    saved_name = self._save_imported_entry_as_profile(entry, persist=False)
                    mutated = True
                if saved_name in (cur, entry_name) or saved_name in self.chain_relays:
                    continue
                self.chain_relays.append(saved_name)
                added += 1
            if mutated:
                self._save_settings()
                self._refresh_profile_comboboxes()
            self._refresh_pipeline_ui()
            if added:
                self.status_var.set(self.t("msg_pipe_added_relay", count=added))

        def check_google_selected() -> None:
            sel_iids = [int(iid) for iid in tree.selection() if int(iid) < len(parsed_entries)]
            if sel_iids:
                targets = [
                    i for i in sel_iids
                    if normalize_connection_type(str(parsed_entries[i].get("connection_type", "ssh"))) != "ssh"
                ][:5]
            else:
                usable = [
                    i for i, e in enumerate(parsed_entries)
                    if e.get("_latency_state") == "ok"
                    and isinstance(e.get("_latency_ms"), int)
                    and normalize_connection_type(str(e.get("connection_type", "ssh"))) != "ssh"
                ]
                usable.sort(key=lambda i: parsed_entries[i]["_latency_ms"])
                targets = usable[:3]
            if not targets:
                messagebox.showinfo(APP_NAME, self.t("msg_top3_no_usable"))
                return
            mihomo_exe = self._choose_mihomo_core()
            if not mihomo_exe:
                messagebox.showwarning(APP_NAME, self.t("msg_mihomo_missing"))
                return
            locked_iface = self.outbound_interface_var.get().strip()
            yaml_path_snap = current_yaml_path[0]
            profiles_snap = {
                k: dict(v) for k, v in self.settings.get("profiles", {}).items() if isinstance(v, dict)
            }
            for idx in targets:
                parsed_entries[idx]["_google_tag"] = "G…"
                _update_single_row(idx)
            total = len(targets)
            my_gen = list_gen[0]
            prog = {"done": 0, "clean": 0}
            self.status_var.set(self.t("msg_batch_google_progress", done=0, total=total))

            def _worker() -> None:
                prepared: list[tuple[int, dict]] = []
                for idx in targets:
                    src = parsed_entries[idx]
                    e_copy = dict(src)
                    n_copy = dict(src.get("node") or {})
                    saved_name = str(src.get("saved_profile", "")).strip()
                    if saved_name and saved_name in profiles_snap:
                        enc_pw = str(profiles_snap[saved_name].get("proxy_password_enc", "")).strip()
                        if enc_pw and not n_copy.get("password"):
                            try:
                                n_copy["password"] = unprotect_secret(enc_pw)
                            except Exception:
                                pass
                    e_copy["node"] = n_copy
                    prepared.append((idx, e_copy))

                extra_dns = self._get_subscription_proxy_dns(yaml_path_snap)

                def _on_g(idx: int, ginfo) -> None:
                    def _apply() -> None:
                        if not tree.winfo_exists() or list_gen[0] != my_gen or idx >= len(parsed_entries):
                            return
                        prog["done"] += 1
                        region = (ginfo.youtube_gl or ginfo.search_region or "?").upper()
                        if ginfo.is_restricted or not ginfo.gemini_ok:
                            tag = f"{region}⚠"
                        else:
                            prog["clean"] += 1
                            tag = f"{region}✓"
                        parsed_entries[idx]["_google_tag"] = tag
                        _update_single_row(idx)
                        self.status_var.set(
                            self.t("msg_batch_google_progress", done=prog["done"], total=total)
                        )
                    if tree.winfo_exists():
                        self.after(0, _apply)

                batch_check_google_via_mihomo(
                    mihomo_exe,
                    prepared,
                    interface_name=locked_iface,
                    extra_proxy_dns=extra_dns,
                    on_result=_on_g,
                )
                if tree.winfo_exists():
                    self.after(
                        0,
                        lambda: self.status_var.set(
                            self.t("msg_batch_google_done", clean=prog["clean"], total=total)
                        ),
                    )

            threading.Thread(target=_worker, name="ProxyPilot-BatchGoogle", daemon=True).start()

        tree.bind("<Double-1>", load_as_current)
        filter_var.trace_add("write", schedule_refresh_tree)

        ttk.Button(actions, text=self.t("pipe_set_entry"), style="Teal.TButton", command=set_as_entry).pack(
            side="left", padx=(0, 6)
        )
        ttk.Button(actions, text=self.t("pipe_add_relay"), style="Primary.TButton", command=add_to_relay_pool).pack(
            side="left", padx=(0, 6)
        )
        ttk.Button(actions, text=self.t("pipe_add_top3_relay"), command=add_top3_to_relay).pack(
            side="left", padx=(0, 6)
        )
        ttk.Button(actions, text=self.t("batch_google_btn"), command=check_google_selected).pack(
            side="left", padx=(0, 6)
        )
        ttk.Button(actions, text=self.t("pipe_set_exit"), command=load_as_current).pack(side="left", padx=(0, 6))
        ttk.Button(actions, text=self.t("gm_picker_save_profiles"), command=batch_save).pack(side="right")

        self.after(30, lambda: load_yaml_async(current_yaml_path[0]))

    def _apply_imported_text(self, raw: str) -> bool:
        try:
            parsed = parse_proxy_input(raw)
        except ValueError as exc:
            messagebox.showerror(APP_NAME, self.t("msg_import_failed", error=exc))
            return False

        ctype = parsed["connection_type"]
        node = parsed["node"]
        name = parsed["profile_name"]
        self.connection_type_var.set(ctype)
        self.conn_type_display.set(self._conn_type_label(ctype))
        self._load_node_into_vars(node)
        if name:
            self.current_profile.set(name)
        self.import_text_var.set("")
        self._show_connection_subframe()
        self.status_var.set(self.t("msg_imported_node", type=ctype.upper(), name=name or ctype))
        return True

    def _load_node_into_vars(self, node: dict) -> None:
        n = normalize_proxy_node(node, self.connection_type_var.get())
        for key, var in self.node_vars.items():
            var.set(str(n.get(key, "")))
        self.node_tls_var.set(bool(n.get("tls", False)))
        self.node_skip_cert_var.set(bool(n.get("skip_cert_verify", False)))
        self.node_plugin = str(n.get("plugin", ""))
        self.node_plugin_opts = dict(n.get("plugin_opts", {}))
        self.node_traffic_pattern = str(n.get("traffic_pattern", ""))
        self.node_raw_mihomo = dict(n.get("raw_mihomo") or {})

    def _collect_node_from_vars(self) -> dict:
        ctype = normalize_connection_type(self.connection_type_var.get())
        raw = {key: var.get().strip() for key, var in self.node_vars.items()}
        raw["password"] = self.node_vars["password"].get()
        raw["obfs_password"] = self.node_vars["obfs_password"].get()
        if ctype in BRIDGE_PROTOCOL_TYPES:
            raw["tls"] = bool(self.node_tls_var.get())
            raw["security"] = "tls" if raw["tls"] else "none"
        else:
            raw["tls"] = raw.get("security") in ("tls", "reality") or ctype in ("trojan", "hysteria2", "anytls")
        raw["skip_cert_verify"] = bool(self.node_skip_cert_var.get())
        raw["plugin"] = self.node_plugin
        raw["plugin_opts"] = dict(self.node_plugin_opts)
        raw["traffic_pattern"] = self.node_traffic_pattern
        raw["raw_mihomo"] = dict(self.node_raw_mihomo)
        if raw.get("network") == "grpc" and raw.get("ws_path") and not raw.get("grpc_service_name"):
            raw["grpc_service_name"] = raw["ws_path"]
        return normalize_proxy_node(raw, ctype)

    def _clear_saved_ssh_password(self) -> None:
        self.ssh_password_var.set("")
        name = self.current_profile.get().strip()
        profile = self.settings.get("profiles", {}).get(name)
        if isinstance(profile, dict) and "ssh_password_enc" in profile:
            profile.pop("ssh_password_enc", None)
            self._save_settings()
        self.status_var.set(self.t("msg_password_cleared"))

    def _decrypt_profile_secret(self, token: str) -> str:
        if not token:
            return ""
        if is_protected_secret(token):
            try:
                return unprotect_secret(token)
            except ValueError:
                self.status_var.set(self.t("msg_password_decrypt_failed"))
                return ""
        return token

    def _apply_profile(self, name: str) -> None:
        profile = self.settings.get("profiles", {}).get(name, {})
        for key, variable in self.vars.items():
            value = profile.get(key)
            if value is None:
                value = DEFAULTS[key]
            if key == "auth_mode":
                value = normalize_auth_mode(str(value))
            variable.set(str(value))

        ctype = normalize_connection_type(str(profile.get("connection_type", "ssh")))
        self.connection_type_var.set(ctype)
        self.conn_type_display.set(self._conn_type_label(ctype))

        self.save_ssh_password_var.set(bool(profile.get("save_ssh_password", True)))
        enc_pw = str(profile.get("ssh_password_enc", ""))
        self.ssh_password_var.set(self._decrypt_profile_secret(enc_pw))

        node_raw = dict(profile.get("proxy_node") or {})
        enc_node_pw = str(profile.get("proxy_password_enc", ""))
        if enc_node_pw and not node_raw.get("password"):
            node_raw["password"] = self._decrypt_profile_secret(enc_node_pw)
        self._load_node_into_vars(normalize_proxy_node(node_raw, ctype if ctype != "ssh" else "vless"))

        self.expected_country_var.set(str(profile.get("expected_country", "")).strip().upper())
        self.expected_ip_var.set(str(profile.get("expected_exit_ip", "")).strip())
        self.outbound_interface_var.set(str(profile.get("outbound_interface", "")).strip())
        self._sync_outbound_iface_display()
        raw_entry = str(profile.get("chain_entry", "")).strip()
        raw_relays = profile.get("chain_relays")
        raw_hops = profile.get("chain_hops")
        if raw_entry or isinstance(raw_relays, list):
            self.chain_entry_var.set(raw_entry if raw_entry != name else "")
            self.chain_relays = [
                str(r).strip()
                for r in (raw_relays or [])
                if str(r).strip() and str(r).strip() != name
            ]
        elif isinstance(raw_hops, list) and raw_hops:
            clean_hops = [str(h).strip() for h in raw_hops if str(h).strip() and str(h).strip() != name]
            self.chain_entry_var.set(clean_hops[0] if clean_hops else "")
            self.chain_relays = clean_hops[1:] if len(clean_hops) > 1 else []
        else:
            self.chain_entry_var.set("")
            self.chain_relays = []
        strat = str(profile.get("chain_relay_strategy", "fallback")).strip().lower()
        self.chain_relay_strategy_var.set(strat if strat in ("fallback", "url-test") else "fallback")
        self.pipe_strategy_display.set(self._relay_strategy_label(self.chain_relay_strategy_var.get()))
        self._refresh_pipeline_ui()

        self.apps = []
        seen_paths = set()
        raw_apps = profile.get("apps")
        if isinstance(raw_apps, list):
            for item in raw_apps:
                entry = normalize_app_entry(item)
                if entry and entry["path"].lower() not in seen_paths:
                    seen_paths.add(entry["path"].lower())
                    self.apps.append(entry)
        else:
            legacy_path = str(profile.get("app_path", "")).strip()
            if legacy_path:
                entry = normalize_app_entry(
                    {"path": legacy_path, "args": str(profile.get("app_args", ""))}
                )
                if entry:
                    self.apps.append(entry)

        preset = str(profile.get("preset", PRESET_NAMES[0]))
        self.preset_var.set(preset if preset in PRESET_NAMES else PRESET_NAMES[0])
        if self.preset_var.get() == "OpenAI":
            self.apps, _ = sync_codex_app(self.apps, _find_chatgpt_app())
            self.apps = [e for e in (normalize_app_entry(a) for a in self.apps) if e]
        if self.auth_display is not None:
            self.auth_display.set(self._auth_label(self.vars["auth_mode"].get()))
        self._sync_ssh_pw_state()
        self._show_connection_subframe()
        self._refresh_websites()
        self._refresh_apps()
        self._refresh_pac_script()

    def _profile_data(self) -> dict:
        data = {key: variable.get().strip() for key, variable in self.vars.items()}
        data["auth_mode"] = self._current_auth_mode()
        data["test_url"] = data["test_url"] or DEFAULT_TEST_URL
        data["connection_type"] = normalize_connection_type(self.connection_type_var.get())
        data["save_ssh_password"] = bool(self.save_ssh_password_var.get())
        if data["save_ssh_password"] and self.ssh_password_var.get():
            data["ssh_password_enc"] = protect_secret(self.ssh_password_var.get())
        else:
            data["ssh_password_enc"] = ""

        node = self._collect_node_from_vars()
        node_pw = str(node.get("password", ""))
        node_to_store = dict(node)
        if isinstance(node_to_store.get("raw_mihomo"), dict) and node_to_store["raw_mihomo"]:
            raw_copy = dict(node_to_store["raw_mihomo"])
            if node_pw:
                raw_copy.pop("password", None)
            node_to_store["raw_mihomo"] = raw_copy
        if node_pw:
            data["proxy_password_enc"] = protect_secret(node_pw)
            node_to_store["password"] = ""
        else:
            data["proxy_password_enc"] = ""
        data["proxy_node"] = node_to_store

        data["expected_country"] = self.expected_country_var.get().strip().upper()
        data["expected_exit_ip"] = self.expected_ip_var.get().strip()
        data["outbound_interface"] = self.outbound_interface_var.get().strip()
        data["chain_entry"] = self.chain_entry_var.get().strip()
        data["chain_relays"] = list(self.chain_relays)
        data["chain_relay_strategy"] = self.chain_relay_strategy_var.get().strip() or "fallback"
        data["chain_hops"] = ([data["chain_entry"]] if data["chain_entry"] else []) + list(self.chain_relays)
        data["websites"] = list(self.websites)
        data["apps"] = [dict(app) for app in self.apps]
        data["preset"] = self.preset_var.get()
        data["app_path"] = self.apps[0]["path"] if self.apps else ""
        data["app_args"] = self.apps[0]["args"] if self.apps else ""
        return data

    def _refresh_websites(self) -> None:
        if self.websites_listbox is None:
            return
        self.websites_listbox.delete(0, tk.END)
        for website in self.websites:
            self.websites_listbox.insert(tk.END, website)

    def _app_guard_summary(self, app: dict) -> str:
        tags = []
        if app.get("strict_mode", True):
            tags.append("Strict")
        if app.get("chromium_isolation"):
            tags.append("Chromium")
        if app.get("expected_country"):
            tags.append(app["expected_country"])
        if app.get("expected_exit_ip"):
            tags.append(app["expected_exit_ip"])
        return " · ".join(tags) or "-"

    def _refresh_apps(self) -> None:
        if self.apps_tree is None:
            return
        self.apps_tree.delete(*self.apps_tree.get_children())
        for index, app in enumerate(self.apps):
            profile_label = app.get("profile") or self.t("active_connection_option")
            self.apps_tree.insert(
                "",
                "end",
                iid=str(index),
                values=(
                    app["path"],
                    profile_label,
                    self._app_guard_summary(app),
                    app["args"],
                ),
            )
        if self.apps:
            self.apps_tree.selection_set(self.apps_tree.get_children())

    def _refresh_profile_comboboxes(self) -> None:
        self.profile_names = sorted(self.settings["profiles"])
        if self.profile_box is not None:
            self.profile_box.configure(values=self.profile_names)
        if self.app_profile_box is not None:
            self.app_profile_box.configure(values=self._app_profile_options())
        if self.chain_add_box is not None:
            self.chain_add_box.configure(values=self.profile_names)

    def _refresh_chain_summary(self) -> None:
        if not self.chain_hops:
            self.chain_summary_var.set(self.t("chain_none"))
        else:
            path = " → ".join([*self.chain_hops, self.t("chain_current_node")])
            self.chain_summary_var.set(path)

    def _add_chain_hop(self) -> None:
        hop = self.chain_add_var.get().strip()
        if not hop:
            return
        cur = self.current_profile.get().strip()
        if hop == cur:
            messagebox.showwarning(APP_NAME, self.t("msg_chain_self_loop"))
            return
        if hop in self.chain_hops:
            return
        prof = self.settings.get("profiles", {}).get(hop, {})
        hop_ctype = normalize_connection_type(str(prof.get("connection_type", "ssh")))
        if hop_ctype == "ssh":
            messagebox.showwarning(APP_NAME, self.t("msg_chain_ssh_unsupported", name=hop))
            return
        self.chain_hops.append(hop)
        self._refresh_chain_summary()

    def _pop_chain_hop(self) -> None:
        if self.chain_hops:
            self.chain_hops.pop()
            self._refresh_chain_summary()

    def _clear_chain_hops(self) -> None:
        if self.chain_hops:
            self.chain_hops.clear()
            self._refresh_chain_summary()

    def _relay_strategy_label(self, code: str) -> str:
        return self.t("pipe_strategy_urltest") if code == "url-test" else self.t("pipe_strategy_fallback")

    def _on_relay_strategy_selected(self, _event=None) -> None:
        chosen = self.pipe_strategy_display.get().strip()
        if chosen == self.t("pipe_strategy_urltest"):
            self.chain_relay_strategy_var.set("url-test")
        else:
            self.chain_relay_strategy_var.set("fallback")

    def _clear_pipe_entry(self) -> None:
        self.chain_entry_var.set("")
        self._refresh_pipeline_ui()

    def _remove_selected_pipe_relay(self) -> None:
        if self.pipe_relays_listbox is None:
            return
        sel = sorted(self.pipe_relays_listbox.curselection(), reverse=True)
        for idx in sel:
            if 0 <= idx < len(self.chain_relays):
                self.chain_relays.pop(idx)
        self._refresh_pipeline_ui()

    def _clear_pipe_relays(self) -> None:
        self.chain_relays.clear()
        self._refresh_pipeline_ui()

    def _refresh_pipeline_ui(self) -> None:
        ent = self.chain_entry_var.get().strip()
        if ent:
            prof = self.settings.get("profiles", {}).get(ent, {})
            n = prof.get("proxy_node") or {}
            ep = f"{n.get('server', '')}:{n.get('port', '')}" if n.get("server") else ""
            self.pipe_entry_label_var.set(f"{ent}\n{ep}" if ep else ent)
        else:
            self.pipe_entry_label_var.set(self.t("pipe_entry_none"))

        if self.pipe_relays_listbox is not None:
            self.pipe_relays_listbox.delete(0, tk.END)
            if not self.chain_relays:
                self.pipe_relays_listbox.insert(tk.END, self.t("pipe_relay_empty"))
            else:
                for r in self.chain_relays:
                    self.pipe_relays_listbox.insert(tk.END, f"• {r}")

        cur_name = self.current_profile.get().strip() or self.t("chain_current_node")
        ctype = normalize_connection_type(self.connection_type_var.get())
        if ctype == "ssh":
            ep = f"SSH · {self.vars['ssh_host'].get().strip()}:{self.vars['ssh_port'].get().strip()}"
        else:
            srv = self.node_vars["server"].get().strip()
            prt = self.node_vars["port"].get().strip()
            ep = f"{ctype.upper()} · {srv}:{prt}" if srv else ctype.upper()
        self.pipe_exit_label_var.set(f"{cur_name}\n{ep}")

    def _resolve_single_profile_proxy(
        self,
        hop_name: str,
        mihomo_name: str,
        *,
        current_profile_name: str = "",
    ) -> dict:
        clean = str(hop_name or "").strip()
        if current_profile_name and clean == current_profile_name:
            raise ValueError(self.t("msg_chain_self_loop"))
        prof = self.settings.get("profiles", {}).get(clean)
        if not isinstance(prof, dict):
            raise ValueError(self.t("msg_chain_hop_missing", name=clean))
        hop_ctype = normalize_connection_type(str(prof.get("connection_type", "ssh")))
        if hop_ctype == "ssh":
            raise ValueError(self.t("msg_chain_ssh_unsupported", name=clean))
        node_raw = dict(prof.get("proxy_node") or {})
        enc_pw = str(prof.get("proxy_password_enc", ""))
        if enc_pw and not node_raw.get("password"):
            node_raw["password"] = self._decrypt_profile_secret(enc_pw)
        hop_node = normalize_proxy_node(node_raw, hop_ctype)
        if not hop_node["server"]:
            raise ValueError(self.t("msg_chain_hop_missing", name=clean))
        return build_mihomo_proxy_dict(mihomo_name, hop_ctype, node=hop_node)

    def _iface_display_label(self, item: dict[str, str]) -> str:
        prefix = f"/{item['prefix']}" if item.get("prefix") else ""
        return f"{item['name']} ({item['ip']}{prefix})"

    def _refresh_interfaces(self, *, force: bool = False) -> None:
        self._sync_outbound_iface_display()

        def _worker() -> None:
            ifaces = list_windows_ipv4_interfaces(force_refresh=force)

            def _apply() -> None:
                self.detected_interfaces = ifaces
                values = [self.t("outbound_iface_auto")] + [
                    self._iface_display_label(it) for it in self.detected_interfaces
                ]
                cur_name = self.outbound_interface_var.get().strip()
                if cur_name and not any(it["name"] == cur_name for it in self.detected_interfaces):
                    values.append(f"{cur_name} (offline)")
                if self.outbound_iface_box is not None and self.outbound_iface_box.winfo_exists():
                    self.outbound_iface_box.configure(values=values)
                self._sync_outbound_iface_display()

            try:
                self.after(0, _apply)
            except tk.TclError:
                pass

        threading.Thread(target=_worker, daemon=True).start()

    def _sync_outbound_iface_display(self) -> None:
        cur_name = self.outbound_interface_var.get().strip()
        if not cur_name:
            self.outbound_iface_display.set(self.t("outbound_iface_auto"))
            self.outbound_iface_hint_var.set(self.t("outbound_iface_unlocked_hint"))
            return
        matched = next((it for it in self.detected_interfaces if it["name"] == cur_name), None)
        if matched:
            self.outbound_iface_display.set(self._iface_display_label(matched))
            self.outbound_iface_hint_var.set(
                self.t("outbound_iface_locked_hint", name=matched["name"], ip=matched["ip"])
            )
        else:
            self.outbound_iface_display.set(f"{cur_name} (offline)")
            self.outbound_iface_hint_var.set(self.t("msg_iface_offline", name=cur_name))

    def _on_outbound_iface_selected(self, _event=None) -> None:
        chosen = self.outbound_iface_display.get().strip()
        if not chosen or chosen == self.t("outbound_iface_auto"):
            new_iface = ""
        else:
            matched = next(
                (it for it in self.detected_interfaces if self._iface_display_label(it) == chosen),
                None,
            )
            new_iface = matched["name"] if matched else chosen.split(" (", 1)[0].strip()
        self.outbound_interface_var.set(new_iface)
        self._sync_outbound_iface_display()
        if new_iface:
            self._poll_firewall_guard(force=True)
        else:
            self._clear_firewall_guard()

    def _resolve_interface_ip(self, iface_name: str, *, force_refresh: bool = False) -> str:
        clean = str(iface_name or "").strip()
        if not clean:
            return ""
        if not self.detected_interfaces or force_refresh:
            self.detected_interfaces = list_windows_ipv4_interfaces(force_refresh=force_refresh)
        matched = next((it for it in self.detected_interfaces if it["name"] == clean), None)
        if not matched and not force_refresh:
            self.detected_interfaces = list_windows_ipv4_interfaces(force_refresh=True)
            matched = next((it for it in self.detected_interfaces if it["name"] == clean), None)
        if not matched:
            raise ValueError(self.t("msg_iface_offline", name=clean))
        return matched["ip"]

    def _active_outbound_process_info(self) -> tuple[int, str, str] | None:
        """Return (pid, exe_path, display_label) for whichever outbound engine is currently active."""
        if self._tun_is_running() and self.mihomo is not None:
            exe = str(Path(self.mihomo.args[0]).resolve())
            return self.mihomo.pid, exe, f"{Path(exe).name} (TUN)"
        sess = self.main_session
        if sess is not None and sess.is_running():
            if sess.process is not None and sess.process.poll() is None:
                raw_exe = str(sess.process.args[0])
                resolved = shutil.which(raw_exe) or raw_exe
                exe = str(Path(resolved).resolve()) if Path(resolved).exists() else resolved
                return sess.process.pid, exe, Path(exe).name
            if sess.bridge is not None and sess.bridge.is_alive:
                exe = str(Path(sys.executable).resolve())
                return os.getpid(), exe, f"{Path(exe).name} ({sess.connection_type.upper()})"
            if sess.password_tunnel is not None and sess.password_tunnel.is_alive:
                exe = str(Path(sys.executable).resolve())
                return os.getpid(), exe, f"{Path(exe).name} (SSH)"
        return None

    def _verify_outbound_interface(self) -> None:
        locked = self.outbound_interface_var.get().strip()
        if not locked:
            self.outbound_iface_hint_var.set(self.t("outbound_iface_unlocked_hint"))
            return
        info = self._active_outbound_process_info()
        if info is None:
            self.outbound_iface_hint_var.set(self.t("msg_iface_verify_not_running"))
            return
        pid, _exe, _label = info

        def _worker() -> None:
            try:
                expected_ip = self._resolve_interface_ip(locked)
            except ValueError as exc:
                self.after(0, lambda m=str(exc): self.outbound_iface_hint_var.set(m))
                return
            conns = inspect_process_outbound_ips(pid)
            if not conns:
                msg = self.t("msg_iface_verify_idle", name=locked, ip=expected_ip)
            else:
                leaked = [f"{lip}->{rip}:{rport}" for lip, rip, rport in conns if lip != expected_ip]
                if leaked:
                    msg = self.t("msg_iface_verify_leak", count=len(leaked), sample=leaked[0])
                else:
                    msg = self.t("msg_iface_verify_ok", count=len(conns), name=locked, ip=expected_ip)
            self.after(0, lambda m=msg: self.outbound_iface_hint_var.set(m))

        threading.Thread(target=_worker, daemon=True).start()

    def _set_firewall_badge(self, key: str, params: dict) -> None:
        self._firewall_badge = (key, params)
        self.firewall_badge_var.set(self.t(key, **params))

    def _on_auto_firewall_toggled(self) -> None:
        enabled = bool(self.auto_firewall_nic_lock_var.get())
        if enabled and not is_windows_admin():
            self.auto_firewall_nic_lock_var.set(False)
            self._set_firewall_badge("fw_admin", {})
            if messagebox.askyesno(APP_NAME, self.t("fw_admin_prompt"), parent=self):
                if self._restart_for_firewall_admin():
                    return
                self.status_var.set(self.t("fw_restart_failed"))
            enabled = False
        self.settings["auto_firewall_nic_lock"] = enabled
        self._save_settings()
        if enabled:
            self._poll_firewall_guard(force=True)
        elif is_windows_admin():
            self._clear_firewall_guard()

    def _restart_for_firewall_admin(self) -> bool:
        args = [] if getattr(sys, "frozen", False) else [str(Path(__file__).resolve())]
        args.extend(["--fw-restart-from", str(os.getpid())])
        shell_execute = ctypes.windll.shell32.ShellExecuteW
        shell_execute.restype = ctypes.c_void_p
        result = shell_execute(None, "runas", sys.executable, subprocess.list2cmdline(args), None, 1)
        if not result or result <= 32:
            return False
        self.settings["auto_firewall_nic_lock"] = True
        self._save_settings()
        self._exit_completely()
        return True

    def _firewall_core_path(self) -> str:
        info = self._active_outbound_process_info()
        if info is None:
            return ""
        _pid, exe, _label = info
        return exe if exe and Path(exe).is_file() else ""

    def _reconcile_firewall_guard(self, iface: str, core: str) -> tuple[str, dict, str, bool]:
        """Run only on the firewall worker. Return the badge, detail and DHCP change flag."""
        if not is_windows_admin():
            residual = not iface and get_windows_firewall_nic_lock_status()["active"]
            if residual:
                logging.warning("ProxyPilot firewall rules require administrator rights for cleanup")
            return ("fw_admin" if iface or residual else "fw_off"), {}, "", False
        if not iface:
            ok, detail = remove_windows_firewall_nic_lock()
            if ok:
                self._firewall_applied = None
            return ("fw_off" if ok else "fw_error"), {}, "" if ok else detail, False

        interfaces = list_windows_ipv4_interfaces(force_refresh=True)
        ip = next((item["ip"] for item in interfaces if item["name"] == iface), "")
        if not ip:
            return "fw_error", {}, self.t("msg_iface_offline", name=iface), False
        previous = self._firewall_applied
        target = (iface, core, ip)
        if target == previous:
            return "fw_locked", {"name": iface}, "", False
        ok, detail = apply_windows_firewall_nic_lock([core], ip)
        if not ok:
            return "fw_error", {}, detail, False
        self._firewall_applied = target
        ip_changed = bool(previous and previous[:2] == target[:2])
        return "fw_locked", {"name": iface}, "", ip_changed

    def _queue_firewall_guard(self, iface: str = "", core: str = "") -> None:
        # Preserve queued cleanup across rapid disconnect/reconnect and cancel stale writes.
        if self._firewall_pending_apply and self._firewall_future is not None:
            self._firewall_future.cancel()
        self._firewall_pending_apply = bool(iface)
        self._firewall_future = self._firewall_worker.submit(self._reconcile_firewall_guard, iface, core)

    def _clear_firewall_guard(self) -> None:
        self._firewall_auto_target = None
        self._queue_firewall_guard()

    def _poll_firewall_guard(self, *, force: bool = False) -> None:
        future = self._firewall_future
        if future is not None and future.done():
            self._firewall_future = None
            key, params, detail, ip_changed = future.result()
            if key != "fw_off" or self._firewall_badge[0] != "fw_admin":
                self._set_firewall_badge(key, params)
            if detail:
                logging.warning("ProxyPilot firewall guard: %s", detail)
            if ip_changed:
                self.status_var.set(self.t("fw_ip_changed", **params))

        target = None
        if self.settings.get("auto_firewall_nic_lock"):
            iface = self.outbound_interface_var.get().strip()
            core = self._firewall_core_path()
            if iface and core:
                target = (iface, core)
        if target is None:
            if self._firewall_auto_target is not None:
                self._clear_firewall_guard()
            return

        now = time.monotonic()
        if force or target != self._firewall_auto_target or (
            self._firewall_future is None and now >= self._firewall_next_check
        ):
            if self._tunnel_is_connected():
                self._firewall_auto_target = target
                self._firewall_next_check = now + 25.0
                self._queue_firewall_guard(*target)
            elif self._firewall_auto_target is not None:
                self._clear_firewall_guard()

    def _open_nic_audit_dialog(self) -> None:
        dlg = tk.Toplevel(self)
        dlg.title(self.t("audit_title"))
        dlg.geometry("880x660")
        dlg.minsize(760, 560)
        dlg.transient(self)

        auto_refresh_var = tk.BooleanVar(value=True)
        audit_running = [False]
        closed = [False]

        # --- Top: Windows Firewall Hard Lock ---
        fw_frame = ttk.LabelFrame(dlg, text=self.t("audit_fw_frame"), padding=8)
        fw_frame.pack(fill="x", padx=10, pady=(10, 6))
        fw_row = ttk.Frame(fw_frame)
        fw_row.pack(fill="x")
        ttk.Label(fw_row, textvariable=self.firewall_badge_var, font=("Segoe UI", 9, "bold"), foreground="#0f766e").pack(
            side="left", fill="x", expand=True
        )

        # --- Middle: Live Audit Log ---
        log_frame = ttk.LabelFrame(dlg, text=self.t("audit_log_frame"), padding=8)
        log_frame.pack(fill="both", expand=True, padx=10, pady=6)
        log_ctrl = ttk.Frame(log_frame)
        log_ctrl.pack(fill="x", pady=(0, 6))

        log_box_frame = ttk.Frame(log_frame)
        log_box_frame.pack(fill="both", expand=True)
        log_text = tk.Text(log_box_frame, height=13, wrap="word", font=("Consolas", 9), state="disabled", bg="#0f172a", fg="#e2e8f0")
        log_sb = ttk.Scrollbar(log_box_frame, orient="vertical", command=log_text.yview)
        log_text.configure(yscrollcommand=log_sb.set)
        log_text.pack(side="left", fill="both", expand=True)
        log_sb.pack(side="right", fill="y")
        log_text.tag_configure("step", foreground="#38bdf8", font=("Consolas", 9, "bold"))
        log_text.tag_configure("ok", foreground="#4ade80", font=("Consolas", 9, "bold"))
        log_text.tag_configure("warn", foreground="#fbbf24")
        log_text.tag_configure("err", foreground="#f87171", font=("Consolas", 9, "bold"))

        def append_log(msg: str, tag: str = "") -> None:
            if closed[0] or not log_text.winfo_exists():
                return
            ts = time.strftime("%H:%M:%S")
            log_text.configure(state="normal")
            if tag:
                log_text.insert(tk.END, f"[{ts}] {msg}\n", tag)
            else:
                log_text.insert(tk.END, f"[{ts}] {msg}\n")
            log_text.see(tk.END)
            log_text.configure(state="disabled")

        # --- Bottom: Live Active Connections Table ---
        conn_frame = ttk.LabelFrame(dlg, text=self.t("audit_conn_frame"), padding=8)
        conn_frame.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        cols = ("src", "nic", "dst", "verdict")
        conn_tree = ttk.Treeview(conn_frame, columns=cols, show="headings", height=7)
        conn_tree.heading("src", text=self.t("audit_col_src"))
        conn_tree.heading("nic", text=self.t("audit_col_nic"))
        conn_tree.heading("dst", text=self.t("audit_col_dst"))
        conn_tree.heading("verdict", text=self.t("audit_col_verdict"))
        conn_tree.column("src", width=150)
        conn_tree.column("nic", width=170)
        conn_tree.column("dst", width=250)
        conn_tree.column("verdict", width=230)
        csb = ttk.Scrollbar(conn_frame, orient="vertical", command=conn_tree.yview)
        conn_tree.configure(yscrollcommand=csb.set)
        conn_tree.pack(side="left", fill="both", expand=True)
        csb.pack(side="right", fill="y")

        table_busy = [False]
        last_table_rows: list[tuple[str, str, str, str]] = []

        def enable_fw() -> None:
            iface = self.outbound_interface_var.get().strip()
            if not iface:
                messagebox.showwarning(APP_NAME, self.t("fw_select_iface"), parent=dlg)
                return
            if not is_windows_admin():
                self._set_firewall_badge("fw_admin", {})
                if messagebox.askyesno(APP_NAME, self.t("fw_admin_prompt"), parent=dlg):
                    if not self._restart_for_firewall_admin():
                        self.status_var.set(self.t("fw_restart_failed"))
                return
            core = self._firewall_core_path() or find_mihomo_core(str(self.settings.get("mihomo_core", "")))
            if not core:
                messagebox.showwarning(APP_NAME, self.t("msg_mihomo_missing"), parent=dlg)
                return
            self._queue_firewall_guard(iface, core)

        def disable_fw() -> None:
            self.auto_firewall_nic_lock_var.set(False)
            self.settings["auto_firewall_nic_lock"] = False
            self._save_settings()
            self._clear_firewall_guard()

        ttk.Button(fw_row, text=self.t("audit_fw_enable"), style="Primary.TButton", command=enable_fw).pack(side="left", padx=(8, 4))
        ttk.Button(fw_row, text=self.t("audit_fw_disable"), style="Danger.TButton", command=disable_fw).pack(side="left")

        def render_connections_rows(rows: list[tuple[str, str, str, str]]) -> None:
            if closed[0] or not conn_tree.winfo_exists():
                return
            if rows == last_table_rows:
                return
            last_table_rows[:] = rows
            conn_tree.delete(*conn_tree.get_children())
            for r in rows:
                conn_tree.insert("", "end", values=r)

        def refresh_connections_table_async() -> None:
            if table_busy[0] or closed[0]:
                return
            info = self._active_outbound_process_info()
            if info is None:
                render_connections_rows([])
                return
            table_busy[0] = True
            pid, _exe, _label = info
            locked = self.outbound_interface_var.get().strip()

            def _w() -> None:
                try:
                    ifaces = list_windows_ipv4_interfaces()
                    ip_to_nic = {it["ip"]: it["name"] for it in ifaces}
                    expected_ip = next((it["ip"] for it in ifaces if it["name"] == locked), "")
                    conns = inspect_process_outbound_ips(pid)
                    rows: list[tuple[str, str, str, str]] = []
                    for lip, rip, rport in conns:
                        nic = ip_to_nic.get(lip, "未知/其他")
                        if not locked:
                            verdict = "未锁定网口"
                        elif lip == expected_ip:
                            verdict = f"✅ 严格命中 {locked}"
                        else:
                            verdict = f"❌ 泄露！偏离 {locked}"
                        rows.append((lip, nic, f"{rip}:{rport}", verdict))
                    if not closed[0]:
                        self.after(0, lambda r=rows: render_connections_rows(r))
                finally:
                    table_busy[0] = False

            threading.Thread(target=_w, daemon=True).start()

        def run_full_audit() -> None:
            if audit_running[0]:
                return
            audit_running[0] = True
            log_text.configure(state="normal")
            log_text.delete("1.0", tk.END)
            log_text.configure(state="disabled")

            def worker() -> None:
                def ui(fn):
                    if not closed[0]:
                        self.after(0, fn)

                try:
                    locked = self.outbound_interface_var.get().strip()
                    ui(lambda: append_log("=== 开始 5 步全链路网口隔离审查 ===", "step"))

                    # Step 1: NICs & Default Routes
                    ui(lambda: append_log("[1/5] 扫描本机在线网口与默认路由跃点数 (0.0.0.0/0)...", "step"))
                    ifaces = list_windows_ipv4_interfaces()
                    routes = list_windows_default_routes()
                    ip_to_nic = {it["ip"]: it["name"] for it in ifaces}
                    expected_ip = next((it["ip"] for it in ifaces if it["name"] == locked), "")
                    for it in ifaces:
                        mark = "  <-- 当前锁定目标" if it["name"] == locked else ""
                        line = f"    网口: {it['name']} | IP: {it['ip']}/{it.get('prefix', '')}{mark}"
                        ui(lambda s=line, t="ok" if mark else "": append_log(s, t))
                    for rt in routes:
                        line = f"    默认路由 0.0.0.0/0 -> 网关 {rt.get('nexthop')} | 网口: {rt.get('iface')} | 跃点数: {rt.get('metric')}"
                        ui(lambda s=line: append_log(s))

                    # Step 2: Windows Firewall
                    ui(lambda: append_log("[2/5] 审查 Windows 防火墙硬锁规则 (ProxyPilot-NIC-Guard)...", "step"))
                    fw = get_windows_firewall_nic_lock_status()
                    ui(lambda s=fw: apply_fw_status(s))
                    if fw.get("active"):
                        for r in fw.get("rules") or []:
                            line = f"    ✅ 规则生效: {r.get('name')} | 程序: {r.get('program')} | 拦截源段: {r.get('local')}"
                            ui(lambda s=line: append_log(s, "ok"))
                    else:
                        ui(lambda: append_log("    ⚠️ 未开启 Windows 防火墙硬锁（仅依赖 Mihomo IP_UNICAST_IF 钢印，建议点上方按钮开启防火墙双保险）", "warn"))

                    # Step 3: Core process & YAML check
                    ui(lambda: append_log("[3/5] 核验运行中的出站进程与绑定配置...", "step"))
                    proc_info = self._active_outbound_process_info()
                    if proc_info is None:
                        ui(lambda: append_log("    ❌ 当前未运行代理隧道，请先点主界面「连接隧道」启动！", "err"))
                        return
                    active_pid, active_exe, active_label = proc_info
                    ui(lambda lbl=active_label, pid=active_pid: append_log(f"    ✅ {lbl} 正在运行 (PID={pid})，本地端口 127.0.0.1:{self.active_local_port}", "ok"))
                    if self.main_session and self.main_session.is_mihomo_core and CORE_CONFIG_FILE.is_file():
                        cfg_txt = CORE_CONFIG_FILE.read_text(encoding="utf-8", errors="ignore")
                        iface_lines = [l.strip() for l in cfg_txt.splitlines() if "interface-name:" in l]
                        ui(lambda ls=iface_lines: append_log(f"    配置中 interface-name 绑定 ({len(ls)} 处): {', '.join(ls[:4])}", "ok" if ls else "warn"))

                    def _to_table_rows(conn_list):
                        rows_out = []
                        for lip, rip, rport in conn_list:
                            nic = ip_to_nic.get(lip, "未知/其他")
                            v = "未锁定网口" if not locked else (f"✅ 严格命中 {locked}" if lip == expected_ip else f"❌ 泄露！偏离 {locked}")
                            rows_out.append((lip, nic, f"{rip}:{rport}", v))
                        return rows_out

                    # Step 4: Inspect live TCP connections before probe
                    ui(lambda lbl=active_label: append_log(f"[4/5] 实时抓查 {lbl} 当前全量 TCP 连接...", "step"))
                    conns = inspect_process_outbound_ips(active_pid)
                    ui(lambda r=_to_table_rows(conns): render_connections_rows(r))
                    leaked_before = [c for c in conns if expected_ip and c[0] != expected_ip]
                    if leaked_before:
                        ui(lambda lb=leaked_before: append_log(f"    ❌ 发现非锁定网口连接: {lb}", "err"))
                    else:
                        ui(lambda n=len(conns): append_log(f"    ✅ 当前 {n} 条连接均无偏离（源 IP 均匹配 {locked or '未锁定'} {expected_ip}）", "ok"))

                    # Step 5: Live HTTP probe & re-inspect connections
                    ui(lambda: append_log("[5/5] 通过 127.0.0.1 代理发起真实探测 (api.ipify.org) 并二次核验连接表...", "step"))
                    port = self.active_local_port or 17890
                    try:
                        opener = urllib.request.build_opener(
                            urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{port}", "https": f"http://127.0.0.1:{port}"})
                        )
                        t0 = time.monotonic()
                        with opener.open("https://api.ipify.org", timeout=15) as resp:
                            exit_ip = resp.read().decode("utf-8", errors="ignore").strip()
                        dt = int((time.monotonic() - t0) * 1000)
                        ui(lambda ip=exit_ip, ms=dt: append_log(f"    ✅ 实测落地出口 IP: {ip} (耗时 {ms}ms)", "ok"))
                    except Exception as exc:
                        ui(lambda e=exc: append_log(f"    ❌ 探测失败: {e}", "err"))
                        return

                    conns2 = inspect_process_outbound_ips(active_pid)
                    ui(lambda r=_to_table_rows(conns2): render_connections_rows(r))
                    for lip, rip, rport in conns2:
                        nic = ip_to_nic.get(lip, "未知")
                        ok_flag = (not expected_ip) or (lip == expected_ip)
                        line = f"    {'✅' if ok_flag else '❌'} {lip} ({nic})  -->  {rip}:{rport}"
                        ui(lambda s=line, t="ok" if ok_flag else "err": append_log(s, t))

                    leaked_after = [c for c in conns2 if expected_ip and c[0] != expected_ip]
                    if leaked_after:
                        ui(lambda n=len(leaked_after): append_log(f"❌ 最终审查结论：发现 {n} 条泄露连接，请立即开启上方 Windows 防火墙硬锁！", "err"))
                    else:
                        ui(lambda n=len(conns2): append_log(f"🎉 最终审查结论：全部通过！落地 IP={exit_ip}，{n} 条活跃外连 100% 走 {locked} ({expected_ip})，其他网口 0 泄露！", "ok"))
                finally:
                    audit_running[0] = False

            threading.Thread(target=worker, daemon=True).start()

        ttk.Button(log_ctrl, text=self.t("audit_run_btn"), style="Primary.TButton", command=run_full_audit).pack(side="left", padx=(0, 12))
        ttk.Checkbutton(log_ctrl, text=self.t("audit_auto_refresh"), variable=auto_refresh_var).pack(side="left")

        def poll_live_table() -> None:
            if closed[0] or not dlg.winfo_exists():
                return
            if auto_refresh_var.get() and not audit_running[0]:
                refresh_connections_table_async()
            dlg.after(2000, poll_live_table)

        def on_close() -> None:
            closed[0] = True
            dlg.destroy()

        dlg.protocol("WM_DELETE_WINDOW", on_close)
        run_full_audit()
        dlg.after(2000, poll_live_table)

    def _resolve_chain_hop_proxies(
        self,
        hop_names: list[str],
        *,
        current_profile_name: str = "",
    ) -> tuple[list[dict], str | None]:
        profiles = self.settings.get("profiles", {})
        resolved: list[dict] = []
        seen: set[str] = set()
        for idx, raw_name in enumerate(hop_names):
            hop_name = str(raw_name).strip()
            if not hop_name or hop_name in seen:
                continue
            if current_profile_name and hop_name == current_profile_name:
                raise ValueError(self.t("msg_chain_self_loop"))
            seen.add(hop_name)
            prof = profiles.get(hop_name)
            if not isinstance(prof, dict):
                raise ValueError(self.t("msg_chain_hop_missing", name=hop_name))
            hop_ctype = normalize_connection_type(str(prof.get("connection_type", "ssh")))
            if hop_ctype == "ssh":
                raise ValueError(self.t("msg_chain_ssh_unsupported", name=hop_name))
            node_raw = dict(prof.get("proxy_node") or {})
            enc_pw = str(prof.get("proxy_password_enc", ""))
            if enc_pw and not node_raw.get("password"):
                node_raw["password"] = self._decrypt_profile_secret(enc_pw)
            hop_node = normalize_proxy_node(node_raw, hop_ctype)
            if not hop_node["server"]:
                raise ValueError(self.t("msg_chain_hop_missing", name=hop_name))
            mihomo_name = f"ProxyPilot-Hop-{idx + 1}-{_safe_slug(hop_name)}"
            resolved.append(build_mihomo_proxy_dict(mihomo_name, hop_ctype, node=hop_node))
        chain_entry_proxy: str | None = None
        if resolved and is_private_or_loopback_host(str(resolved[0].get("server", ""))):
            chain_entry_proxy = str(resolved[0]["name"])
        return resolved, chain_entry_proxy

    def _on_app_select(self, _event=None) -> None:
        if self.apps_tree is None:
            return
        selection = self.apps_tree.selection()
        if not selection:
            return
        index = int(selection[0])
        if 0 <= index < len(self.apps):
            app = self.apps[index]
            self.app_path_var.set(app["path"])
            self.app_args_var.set(app["args"])
            self.app_profile_var.set(app.get("profile") or self.t("active_connection_option"))
            self.app_strict_var.set(bool(app.get("strict_mode", True)))
            self.app_chromium_var.set(bool(app.get("chromium_isolation", is_chromium_app(app["path"]))))
            self.app_expected_country_var.set(str(app.get("expected_country", "")))
            self.app_expected_ip_var.set(str(app.get("expected_exit_ip", "")))
            self.app_block_mismatch_var.set(bool(app.get("block_on_mismatch", True)))

    def _refresh_pac_script(self) -> None:
        if self.pac_server is None or self.active_local_port is None:
            return
        self.pac_server.pac_script = build_pac_script(
            self.active_local_port,
            self.websites,
            fail_closed=bool(self.fail_closed_var.get()),
        )

    def _load_selected_profile(self) -> None:
        name = self.current_profile.get().strip()
        if not name:
            messagebox.showwarning(APP_NAME, self.t("msg_profile_name_required"))
            return
        self._apply_profile(name)
        self.status_var.set(self.t("msg_profile_loaded", name=name))

    def _save_selected_profile(self) -> None:
        name = self.current_profile.get().strip()
        if not name:
            messagebox.showwarning(APP_NAME, self.t("msg_profile_name_required"))
            return
        self.settings.setdefault("profiles", {})[name] = self._profile_data()
        self._save_settings()
        self._refresh_profile_comboboxes()
        self.status_var.set(self.t("msg_profile_saved", name=name))

    def _delete_selected_profile(self) -> None:
        name = self.current_profile.get().strip()
        if name not in self.settings.get("profiles", {}):
            return
        if not messagebox.askyesno(APP_NAME, self.t("msg_delete_profile_confirm", name=name)):
            return
        del self.settings["profiles"][name]
        self._save_settings()
        self._refresh_profile_comboboxes()
        self.current_profile.set(self.profile_names[0] if self.profile_names else "Default")
        self.status_var.set(self.t("msg_profile_deleted", name=name))

    def _validated_ports(self) -> tuple[int, int, int]:
        message = self.t("err_invalid_port")
        ssh_port = validate_port(self.vars["ssh_port"].get(), self.t("ssh_port"), message)
        remote_port = validate_port(
            self.vars["remote_proxy_port"].get(), self.t("remote_proxy_port"), message
        )
        local_port = validate_port(
            self.vars["local_proxy_port"].get(), self.t("local_port"), message
        )
        return ssh_port, remote_port, local_port

    def _validated_test_url(self) -> str:
        value = self.vars["test_url"].get().strip()
        if not is_valid_http_url(value):
            raise ValueError(self.t("msg_invalid_test_url"))
        return value

    def _set_tunnel_status(self, code: str) -> None:
        self.tunnel_status = code
        if self.tunnel_state is not None:
            palettes = {
                "connected": ("#DCFCE7", "#15803D", "●"),
                "connecting": ("#FEF3C7", "#B45309", "◐"),
                "authenticating": ("#FEF3C7", "#B45309", "◐"),
                "failed": ("#FEE2E2", "#B91C1C", "✕"),
                "disconnected": ("#E2E8F0", "#475569", "○"),
            }
            bg_c, fg_c, dot = palettes.get(code, ("#E2E8F0", "#475569", "○"))
            self.tunnel_state.configure(
                text=f"{dot} {self.t(f'state_{code}')}",
                background=bg_c,
                foreground=fg_c,
            )
        self._sync_tray()
        if code == "connected":
            self._poll_firewall_guard(force=True)
        elif code in {"disconnected", "failed"}:
            self._clear_firewall_guard()

    def _get_subscription_proxy_dns(self, yaml_path: Path | None = None) -> list[str]:
        target = yaml_path or find_local_clash_profile_yaml()
        if target is None or not target.is_file():
            return []
        try:
            return extract_clash_proxy_server_nameservers(
                target.read_text(encoding="utf-8", errors="replace")
            )
        except OSError:
            return []

    def _cleanup_stale_firewall_on_startup(self) -> None:
        if not is_windows_admin():
            return

        def _worker() -> None:
            try:
                if self._tunnel_is_running():
                    return
                status = get_windows_firewall_nic_lock_status()
                if status.enabled:
                    ok, _detail = remove_windows_firewall_nic_lock()
                    if ok:
                        self._firewall_applied = None
                        self._firewall_badge = ("fw_off", {})
            except Exception:
                pass

        self._firewall_worker.submit(_worker)

    def _start_managed_session(
        self,
        *,
        profile_name: str,
        ctype: str,
        local_port: int,
        ssh_vars: dict | None = None,
        auth_mode: str = "key",
        ssh_password: str = "",
        node: dict | None = None,
        chain_hops: list[str] | None = None,
        chain_entry: str = "",
        chain_relays: list[str] | None = None,
        relay_strategy: str = "fallback",
        outbound_interface: str = "",
        event_queue: queue.Queue,
        interactive: bool = True,
        core_path: str = "",
        current_profile_name: str = "",
    ) -> ManagedSession | None:
        clean_iface = str(outbound_interface or "").strip()
        bound_ip = self._resolve_interface_ip(clean_iface) if clean_iface else ""

        if ctype == "ssh":
            sv = ssh_vars or {}
            host = str(sv.get("ssh_host", "")).strip()
            user = str(sv.get("ssh_user", "")).strip()
            remote_host = str(sv.get("remote_proxy_host", "")).strip()
            if not host or not user or not remote_host or host.startswith("-"):
                raise ValueError(self.t("msg_required_fields"))
            msg = self.t("err_invalid_port")
            ssh_port = validate_port(str(sv.get("ssh_port", "22")), self.t("ssh_port"), msg)
            remote_port = validate_port(
                str(sv.get("remote_proxy_port", "7890")), self.t("remote_proxy_port"), msg
            )

            if auth_mode == "password":
                if not ssh_password:
                    raise ValueError(self.t("msg_password_empty"))
                pt = PasswordSshTunnel(
                    host=host,
                    ssh_port=ssh_port,
                    username=user,
                    password=ssh_password,
                    local_port=local_port,
                    remote_host=remote_host,
                    remote_port=remote_port,
                    event_queue=event_queue,
                    bind_address=bound_ip,
                )
                session = ManagedSession(
                    profile_name=profile_name,
                    connection_type="ssh",
                    local_port=local_port,
                    server_host=host,
                    password_tunnel=pt,
                    event_queue=event_queue,
                )
                pt.start()
                return session

            ssh = shutil.which("ssh")
            if not ssh:
                raise ValueError(self.t("msg_ssh_missing"))
            CONFIG_DIR.mkdir(parents=True, exist_ok=True)
            log_path = CONFIG_DIR / (
                "ssh-tunnel.log" if profile_name == "__main__" else f"ssh-{_safe_slug(profile_name)}.log"
            )
            log_handle = _open_rotating_log(log_path)
            args = [
                ssh,
                "-N",
                "-p",
                str(ssh_port),
            ]
            if bound_ip:
                args.extend(["-b", bound_ip])
            args.extend([
                "-o",
                "BatchMode=yes",
                "-o",
                "ExitOnForwardFailure=yes",
                "-o",
                "ServerAliveInterval=30",
                "-o",
                "ServerAliveCountMax=3",
                "-L",
                f"127.0.0.1:{local_port}:{remote_host}:{remote_port}",
                f"{user}@{host}",
            ])
            try:
                proc = subprocess.Popen(
                    args,
                    stdin=subprocess.DEVNULL,
                    stdout=log_handle,
                    stderr=subprocess.STDOUT,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                register_managed_process(proc)
            except OSError as exc:
                log_handle.close()
                raise ValueError(self.t("msg_ssh_start_failed", error=exc)) from exc
            return ManagedSession(
                profile_name=profile_name,
                connection_type="ssh",
                local_port=local_port,
                server_host=host,
                process=proc,
                log_handle=log_handle,
                event_queue=event_queue,
            )

        n = normalize_proxy_node(node, ctype)
        if not n["server"]:
            raise ValueError(self.t("msg_need_server_field"))
        msg = self.t("err_invalid_port")
        if ctype == "mieru" and n["port_range"]:
            server_port = 0
        else:
            server_port = validate_port(str(n["port"]), self.t("proxy_port"), msg)

        clean_entry = str(chain_entry or "").strip()
        clean_relays = [str(r).strip() for r in (chain_relays or []) if str(r).strip()]
        active_chain = [str(h).strip() for h in (chain_hops or []) if str(h).strip()]
        has_pipeline = bool(clean_entry or clean_relays or active_chain)
        if ctype in BRIDGE_PROTOCOL_TYPES and not has_pipeline and not clean_iface:
            bridge = LocalProxyBridge(
                local_port=local_port,
                upstream_type=ctype,
                upstream_host=n["server"],
                upstream_port=server_port,
                username=n["username"],
                password=n["password"],
                tls=bool(n["tls"]),
                sni=n["sni"],
                skip_cert_verify=bool(n["skip_cert_verify"]),
                event_queue=event_queue,
            )
            session = ManagedSession(
                profile_name=profile_name,
                connection_type=ctype,
                local_port=local_port,
                server_host=n["server"],
                bridge=bridge,
                mihomo_proxy=build_mihomo_proxy_dict(
                    f"ProxyPilot-{_safe_slug(profile_name)}", ctype, node=n
                ),
                event_queue=event_queue,
            )
            bridge.start()
            return session

        if ctype in ("vless", "vmess") and not n["uuid"]:
            raise ValueError(self.t("msg_need_uuid", type=ctype.upper()))
        if ctype in ("trojan", "ss", "mieru") and not n["password"]:
            raise ValueError(self.t("msg_need_password", type=ctype.upper()))
        if ctype == "mieru" and not n["username"]:
            raise ValueError(self.t("msg_need_username", type=ctype.upper()))

        core = (
            core_path
            or (
                self._choose_mihomo_core()
                if interactive
                else find_mihomo_core(str(self.settings.get("mihomo_core", "")))
            )
        )
        if not core:
            raise ValueError(self.t("msg_mihomo_missing"))

        proxy_name = (
            "ProxyPilot-Upstream"
            if profile_name == "__main__"
            else f"ProxyPilot-{_safe_slug(profile_name)}"
        )
        proxy_entry = build_mihomo_proxy_dict(proxy_name, ctype, node=n)
        extra_hops: list[dict] = []
        proxy_groups: list[dict] = []
        chain_entry_proxy: str | None = None
        effective_server_host = n["server"]
        cur_name = (
            current_profile_name
            or (self.current_profile.get().strip() if profile_name == "__main__" else profile_name)
        )
        if clean_entry or clean_relays:
            entry_dict = (
                self._resolve_single_profile_proxy(
                    clean_entry,
                    f"ProxyPilot-Entry-{_safe_slug(clean_entry)}",
                    current_profile_name=cur_name,
                )
                if clean_entry
                else None
            )
            relay_dicts: list[dict] = []
            seen_relays: set[str] = set()
            for idx, rname in enumerate(clean_relays):
                if rname in seen_relays or rname == clean_entry:
                    continue
                seen_relays.add(rname)
                relay_dicts.append(
                    self._resolve_single_profile_proxy(
                        rname,
                        f"ProxyPilot-Relay-{idx + 1}-{_safe_slug(rname)}",
                        current_profile_name=cur_name,
                    )
                )
            proxy_entry, extra_hops, proxy_groups, chain_entry_proxy = build_pipeline_mihomo_proxies(
                entry_dict,
                relay_dicts,
                proxy_entry,
                relay_strategy=relay_strategy,
            )
            if extra_hops:
                effective_server_host = str(extra_hops[0].get("server", n["server"]))
        elif active_chain:
            hop_proxies, chain_entry_proxy = self._resolve_chain_hop_proxies(
                active_chain, current_profile_name=cur_name
            )
            if hop_proxies:
                proxy_entry, extra_hops = build_chained_mihomo_proxies(hop_proxies, proxy_entry)
                effective_server_host = str(extra_hops[0].get("server", n["server"]))

        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        cfg_file = (
            CORE_CONFIG_FILE
            if profile_name == "__main__"
            else CONFIG_DIR / f"mihomo-core-{_safe_slug(profile_name)}.yaml"
        )
        log_file = (
            CORE_LOG_FILE
            if profile_name == "__main__"
            else CONFIG_DIR / f"mihomo-core-{_safe_slug(profile_name)}.log"
        )
        cfg_file.write_text(
            build_mihomo_core_config(
                local_port,
                proxy_entry,
                extra_proxies=extra_hops,
                proxy_groups=proxy_groups,
                chain_entry_proxy=chain_entry_proxy,
                interface_name=clean_iface or None,
                extra_proxy_dns=self._get_subscription_proxy_dns(),
            ),
            encoding="utf-8",
        )

        validation = subprocess.run(
            [core, "-t", "-d", str(CONFIG_DIR), "-f", str(cfg_file)],
            capture_output=True,
            text=True,
            timeout=12,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if validation.returncode != 0:
            detail = (validation.stderr or validation.stdout).strip()
            raise ValueError(detail or "Mihomo rejected the generated node configuration.")

        log_handle = _open_rotating_log(log_file)
        try:
            proc = subprocess.Popen(
                [core, "-d", str(CONFIG_DIR), "-f", str(cfg_file)],
                stdin=subprocess.DEVNULL,
                stdout=log_handle,
                stderr=subprocess.STDOUT,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            register_managed_process(proc)
        except OSError as exc:
            log_handle.close()
            raise ValueError(self.t("msg_tun_start_failed", error=exc)) from exc

        return ManagedSession(
            profile_name=profile_name,
            connection_type=ctype,
            local_port=local_port,
            server_host=effective_server_host,
            process=proc,
            log_handle=log_handle,
            is_mihomo_core=True,
            mihomo_proxy=proxy_entry,
            config_path=cfg_file,
            event_queue=event_queue,
        )

    def _cancel_reconnect(self) -> None:
        after_id = self.__dict__.get("_reconnect_after_id")
        if after_id is not None:
            try:
                self.after_cancel(after_id)
            except (tk.TclError, AttributeError):
                pass
            self._reconnect_after_id = None
        self._reconnect_attempt = 0

    def _schedule_auto_reconnect(self, reason: str = "") -> None:
        if self._manual_disconnect or not self._last_connect_params:
            return
        if self._reconnect_after_id is not None:
            return
        self._reconnect_attempt += 1
        delay = compute_reconnect_delay(self._reconnect_attempt)
        prefix = f"{reason} | " if reason else ""
        self.status_var.set(f"{prefix}Reconnecting in {delay}s (attempt #{self._reconnect_attempt})…")
        if self._reconnect_attempt == 1 and self.tray is not None:
            try:
                self.tray.show_balloon(
                    APP_NAME,
                    f"Tunnel disconnected. Auto-reconnecting in {delay}s (Fail-Closed active).",
                )
            except Exception:
                pass
        self._reconnect_after_id = self.after(delay * 1000, self._attempt_auto_reconnect)

    def _attempt_auto_reconnect(self) -> None:
        self._reconnect_after_id = None
        if self._manual_disconnect or self._tunnel_is_running() or self._connect_in_progress:
            return
        params = self._last_connect_params
        if not params:
            return
        self._begin_async_session_start(dict(params), is_auto_reconnect=True)

    def _begin_async_session_start(self, params: dict, *, is_auto_reconnect: bool = False) -> None:
        self._connect_generation += 1
        gen = self._connect_generation
        self._connect_in_progress = True
        ctype = params["ctype"]
        auth_mode = params["auth_mode"]
        self._set_tunnel_status("authenticating" if (ctype == "ssh" and auth_mode == "password") else "connecting")
        if is_auto_reconnect:
            self.status_var.set(f"Auto-reconnecting {ctype.upper()} (attempt #{self._reconnect_attempt})…")
        else:
            self.status_var.set(self.t("msg_core_started", type=ctype.upper(), port=params["local_port"]))

        def _worker() -> None:
            try:
                session = self._start_managed_session(
                    profile_name="__main__",
                    ctype=params["ctype"],
                    local_port=params["local_port"],
                    ssh_vars=params["ssh_vars"],
                    auth_mode=params["auth_mode"],
                    ssh_password=params["ssh_password"],
                    node=params["node"],
                    chain_entry=params["chain_entry"],
                    chain_relays=params["chain_relays"],
                    relay_strategy=params["relay_strategy"],
                    outbound_interface=params["outbound_interface"],
                    event_queue=self.tunnel_events,
                    interactive=False,
                    core_path=params.get("core_path", ""),
                    current_profile_name=params.get("current_profile_name", ""),
                )
                self.tunnel_events.put(("session_started", gen, session, params, is_auto_reconnect))
            except Exception as exc:
                self.tunnel_events.put(("session_start_failed", gen, str(exc), is_auto_reconnect))

        threading.Thread(target=_worker, daemon=True, name="tunnel-starter").start()

    def _start_tunnel(self) -> None:
        if self._tunnel_is_running() or self._connect_in_progress:
            self.status_var.set(self.t("msg_tunnel_running"))
            return
        self._cancel_reconnect()
        self._manual_disconnect = False
        try:
            local_port = validate_port(
                self.vars["local_proxy_port"].get(),
                self.t("local_port"),
                self.t("err_invalid_port"),
            )
        except ValueError as exc:
            messagebox.showerror(APP_NAME, str(exc))
            return
        if self._is_local_port_open(local_port):
            messagebox.showerror(APP_NAME, self.t("msg_local_port_in_use", port=local_port))
            return

        ctype = normalize_connection_type(self.connection_type_var.get())
        ssh_password = self.ssh_password_var.get()
        auth_mode = self._current_auth_mode()

        if ctype == "ssh" and auth_mode == "password" and not ssh_password:
            host = self.vars["ssh_host"].get().strip()
            user = self.vars["ssh_user"].get().strip()
            if not host or not user:
                messagebox.showerror(APP_NAME, self.t("msg_required_fields"))
                return
            prompted = simpledialog.askstring(
                self.t("password_prompt_title"),
                self.t("password_prompt_text", user=user, host=host),
                show="*",
                parent=self,
            )
            if prompted is None:
                return
            if not prompted:
                messagebox.showerror(APP_NAME, self.t("msg_password_empty"))
                return
            ssh_password = prompted
            self.ssh_password_var.set(prompted)

        if ctype == "ssh" and auth_mode == "password" and self.save_ssh_password_var.get() and ssh_password:
            cur_name = self.current_profile.get().strip()
            if cur_name in self.settings.get("profiles", {}):
                self.settings["profiles"][cur_name]["ssh_password_enc"] = protect_secret(ssh_password)
                self.settings["profiles"][cur_name]["save_ssh_password"] = True
                self._save_settings()

        ssh_vars = {k: v.get().strip() for k, v in self.vars.items()}
        node = self._collect_node_from_vars() if ctype != "ssh" else None
        chain_entry = self.chain_entry_var.get().strip() if ctype != "ssh" else ""
        chain_relays = list(self.chain_relays) if ctype != "ssh" else []
        needs_mihomo = (
            ctype in MIHOMO_PROTOCOL_TYPES
            or (ctype in BRIDGE_PROTOCOL_TYPES and (bool(chain_entry) or bool(chain_relays)))
        )
        core_path = ""
        if needs_mihomo:
            resolved_core = self._choose_mihomo_core()
            if not resolved_core:
                messagebox.showwarning(APP_NAME, self.t("msg_mihomo_missing"))
                return
            core_path = resolved_core

        params = {
            "ctype": ctype,
            "local_port": local_port,
            "ssh_vars": ssh_vars,
            "auth_mode": auth_mode,
            "ssh_password": ssh_password,
            "node": node,
            "chain_entry": chain_entry,
            "chain_relays": chain_relays,
            "relay_strategy": self.chain_relay_strategy_var.get().strip() or "fallback",
            "outbound_interface": self.outbound_interface_var.get().strip(),
            "core_path": core_path,
            "current_profile_name": self.current_profile.get().strip(),
        }
        self._last_connect_params = dict(params)
        self._begin_async_session_start(params, is_auto_reconnect=False)

    def _check_tunnel_startup(self) -> None:
        session = self.main_session
        if session is None or session.process is None:
            return
        exit_code = session.process.poll()
        if exit_code is not None:
            log_file = CORE_LOG_FILE if session.is_mihomo_core else (CONFIG_DIR / "ssh-tunnel.log")
            msg_key = "msg_core_exited" if session.is_mihomo_core else "msg_tunnel_startup_exited"
            self._set_tunnel_status("disconnected")
            self.status_var.set(
                self.t(
                    msg_key,
                    type=session.connection_type.upper(),
                    code=exit_code,
                    log=log_file,
                )
            )
            session.stop()
            self.main_session = None
            self.active_local_port = None
            if self._reconnect_attempt > 0 and not self._manual_disconnect and self._last_connect_params:
                self._schedule_auto_reconnect(self.status_var.get())
        elif self.active_local_port and self._is_local_port_open(self.active_local_port):
            self._reconnect_attempt = 0
            self._set_tunnel_status("connected")
        else:
            self.after(500, self._check_tunnel_startup)

    def _tunnel_is_running(self) -> bool:
        if self.main_session and self.main_session.is_running():
            return True
        return self._tun_is_running() and self.active_local_port is not None

    def _tunnel_is_connected(self) -> bool:
        if self.main_session and self.main_session.is_ready(self._is_local_port_open):
            return True
        return bool(
            self._tun_is_running()
            and self.active_local_port
            and self._is_local_port_open(self.active_local_port)
        )

    def _stop_tunnel(self) -> None:
        self._manual_disconnect = True
        self._connect_generation = self.__dict__.get("_connect_generation", 0) + 1
        self._connect_in_progress = False
        self._cancel_reconnect()
        if self._system_proxy_is_enabled() or self._tun_is_running():
            if not messagebox.askyesno(APP_NAME, self.t("msg_restore_before_disconnect")):
                return
            self._restore_system_proxy(show_message=False, restart_core=False)
        if self.main_session is not None:
            self.main_session.stop()
            self.main_session = None
        self.active_local_port = None
        self.last_exit_info = None
        self.exit_status_var.set(self.t("exit_unknown"))
        self.google_status_var.set(self.t("google_unknown"))
        self._set_tunnel_status("disconnected")
        self.status_var.set(self.t("msg_tunnel_disconnected"))

    def _poll_tunnel(self) -> None:
        while True:
            try:
                event = self.tunnel_events.get_nowait()
            except queue.Empty:
                break
            kind = event[0]
            if kind == "session_started":
                _, gen, session, params, _is_auto = event
                if gen != self._connect_generation or self._manual_disconnect:
                    if session is not None:
                        session.stop()
                    continue
                self._connect_in_progress = False
                self.main_session = session
                self.active_local_port = params["local_port"]
                self.last_exit_info = None
                self.exit_status_var.set(self.t("exit_unknown"))
                self.google_status_var.set(self.t("google_unknown"))
                ctype = params["ctype"]
                auth_mode = params["auth_mode"]
                local_port = params["local_port"]
                ssh_vars = params["ssh_vars"]
                if ctype == "ssh" and auth_mode == "password":
                    self._set_tunnel_status("authenticating")
                    self.status_var.set(self.t("msg_password_connecting"))
                elif session is not None and session.is_mihomo_core:
                    self._set_tunnel_status("connecting")
                    self.status_var.set(self.t("msg_core_started", type=ctype.upper(), port=local_port))
                    self.after(300, self._check_tunnel_startup)
                elif ctype in BRIDGE_PROTOCOL_TYPES:
                    self._set_tunnel_status("connecting")
                    self.status_var.set(self.t("msg_core_started", type=ctype.upper(), port=local_port))
                elif ctype in MIHOMO_PROTOCOL_TYPES:
                    self._set_tunnel_status("connecting")
                    self.status_var.set(self.t("msg_core_started", type=ctype.upper(), port=local_port))
                    self.after(300, self._check_tunnel_startup)
                else:
                    self._set_tunnel_status("connecting")
                    self.status_var.set(
                        self.t(
                            "msg_tunnel_started",
                            local_port=local_port,
                            remote_host=ssh_vars["remote_proxy_host"],
                            remote_port=ssh_vars["remote_proxy_port"],
                            host=ssh_vars["ssh_host"],
                        )
                    )
                    self.after(800, self._check_tunnel_startup)
            elif kind == "session_start_failed":
                _, gen, err_text, is_auto = event
                if gen != self._connect_generation:
                    continue
                self._connect_in_progress = False
                self._set_tunnel_status("failed")
                if is_auto and not self._manual_disconnect:
                    self._schedule_auto_reconnect(err_text)
                else:
                    self.status_var.set(err_text)
                    messagebox.showerror(APP_NAME, err_text)
            elif kind == "ready":
                self._reconnect_attempt = 0
                self._set_tunnel_status("connected")
                self.status_var.set(
                    self.t("msg_password_ready", port=self.active_local_port or "")
                )
            elif kind == "error":
                _, key, params = event
                self._stop_tun()
                self._set_tunnel_status("failed")
                err_msg = self.t(key, **(params or {}))
                self.status_var.set(err_msg)
                if self.main_session is not None:
                    self.main_session.stop()
                    self.main_session = None
                self.active_local_port = None
                if not self._manual_disconnect and self._last_connect_params:
                    self._schedule_auto_reconnect(err_msg)
        while True:
            try:
                kind_or_text = self.test_events.get_nowait()
            except queue.Empty:
                break
            if isinstance(kind_or_text, tuple) and kind_or_text[0] == "exit_check":
                _, info_or_err, lock_target = kind_or_text
                self._handle_exit_check_result(info_or_err, lock_target)
            elif isinstance(kind_or_text, tuple) and kind_or_text[0] == "ipv6_check":
                _, v6_or_err, _ = kind_or_text
                self._handle_ipv6_check_result(v6_or_err)
            elif isinstance(kind_or_text, tuple) and kind_or_text[0] == "google_check":
                _, g_or_err, _ = kind_or_text
                self._handle_google_check_result(g_or_err)
            elif isinstance(kind_or_text, tuple) and kind_or_text[0] == "app_lock":
                _, result, app_index = kind_or_text
                self._handle_app_lock_result(result, app_index)
            elif isinstance(kind_or_text, tuple) and kind_or_text[0] == "app_verify":
                _, result, meta = kind_or_text
                self._handle_app_verify_result(result, meta)
            else:
                self.status_var.set(str(kind_or_text))

        if self.main_session and self.main_session.process is not None:
            code = self.main_session.process.poll()
            if code is not None:
                ctype = self.main_session.connection_type.upper()
                log_file = (
                    CORE_LOG_FILE if self.main_session.is_mihomo_core else (CONFIG_DIR / "ssh-tunnel.log")
                )
                key = "msg_core_exited" if self.main_session.is_mihomo_core else "msg_tunnel_exited"
                self.main_session.stop()
                self.main_session = None
                self._stop_tun()
                self._set_tunnel_status("disconnected")
                reason = self.t(key, type=ctype, code=code, log=log_file)
                self.status_var.set(reason)
                self.active_local_port = None
                if not self._manual_disconnect and self._last_connect_params:
                    self._schedule_auto_reconnect(reason)

        self._poll_firewall_guard()
        self.after(700, self._poll_tunnel)

    @staticmethod
    def _is_local_port_open(port: int) -> bool:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                return True
        except OSError:
            return False

    def _system_proxy_is_enabled(self) -> bool:
        if not PROXY_BACKUP_FILE.exists():
            return False
        try:
            return json.loads(PROXY_BACKUP_FILE.read_text(encoding="utf-8")).get("active", False)
        except (OSError, json.JSONDecodeError):
            return False

    def _start_pac_server(self, local_port: int) -> bool:
        self._stop_pac_server()
        script = build_pac_script(
            local_port,
            self.websites,
            fail_closed=bool(self.fail_closed_var.get()),
        )
        server = None
        for port in (PAC_PORT, 0):
            try:
                server = _PacServer(("127.0.0.1", port), script)
                break
            except OSError:
                continue
        if server is None:
            return False
        self.pac_server = server
        self.pac_thread = threading.Thread(target=server.serve_forever, daemon=True)
        self.pac_thread.start()
        self.pac_url = f"http://127.0.0.1:{server.server_address[1]}/proxy.pac"
        return True

    def _stop_pac_server(self) -> None:
        if self.pac_server is not None:
            try:
                self.pac_server.shutdown()
                self.pac_server.server_close()
            except OSError:
                pass
            self.pac_server = None
        self.pac_thread = None
        self.pac_url = None

    def _enable_system_proxy(self) -> None:
        mode = self.proxy_mode_var.get()
        if mode == "external":
            self._enable_external_proxy()
            return
        if not self._tunnel_is_connected():
            messagebox.showwarning(APP_NAME, self.t("msg_connect_first"))
            return
        if mode == "tun":
            self._enable_tun_mode()
            return
        pac_mode = mode == "pac"
        if pac_mode and not self.websites:
            messagebox.showwarning(APP_NAME, self.t("msg_add_website_first"))
            return
        try:
            local_port = self.active_local_port
            if local_port is None:
                _, _, local_port = self._validated_ports()
            if pac_mode and not self._start_pac_server(local_port):
                raise OSError("Could not start the local PAC server.")
            try:
                with winreg.OpenKey(
                    winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS, 0, winreg.KEY_QUERY_VALUE
                ) as key:
                    snapshot = {name: read_registry_value(key, name) for name in PROXY_VALUES}
                if not PROXY_BACKUP_FILE.exists():
                    PROXY_BACKUP_FILE.write_text(
                        json.dumps(
                            {
                                "active": True,
                                "mode": "pac" if pac_mode else "full",
                                "values": snapshot,
                            },
                            indent=2,
                        ),
                        encoding="utf-8",
                    )
                else:
                    backup = json.loads(PROXY_BACKUP_FILE.read_text(encoding="utf-8"))
                    backup["active"] = True
                    backup["mode"] = "pac" if pac_mode else "full"
                    PROXY_BACKUP_FILE.write_text(json.dumps(backup, indent=2), encoding="utf-8")

                with winreg.OpenKey(
                    winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS, 0, winreg.KEY_SET_VALUE
                ) as key:
                    if pac_mode:
                        winreg.SetValueEx(key, "AutoConfigURL", 0, winreg.REG_SZ, self.pac_url)
                        winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
                    else:
                        winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
                        winreg.SetValueEx(
                            key,
                            "ProxyServer",
                            0,
                            winreg.REG_SZ,
                            f"127.0.0.1:{local_port}",
                        )
                        old_override = snapshot.get("ProxyOverride")
                        bypass = old_override["value"] if old_override else ""
                        extra = ["<local>", "localhost", "127.*", "[::1]"]
                        for item in extra:
                            if item.lower() not in bypass.lower().split(";"):
                                bypass = f"{bypass};{item}" if bypass else item
                        winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ, bypass)
                        try:
                            winreg.DeleteValue(key, "AutoConfigURL")
                        except FileNotFoundError:
                            pass
                notify_windows_proxy_changed()
                if pac_mode:
                    self.status_var.set(self.t("msg_pac_enabled", port=local_port))
                else:
                    self._stop_pac_server()
                    self.status_var.set(self.t("msg_system_proxy_enabled", port=local_port))
            except Exception:
                self._stop_pac_server()
                raise
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            messagebox.showerror(
                APP_NAME, self.t("msg_system_proxy_enable_failed", error=exc)
            )

    def _detect_external_proxy_url(self) -> str:
        if self._system_proxy_is_enabled():
            raise ValueError(self.t("msg_external_restore_first"))
        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS, 0, winreg.KEY_QUERY_VALUE
            ) as key:
                enabled = read_registry_value(key, "ProxyEnable")
                server = read_registry_value(key, "ProxyServer")
        except OSError as exc:
            raise ValueError(self.t("msg_external_proxy_missing")) from exc
        endpoint = parse_local_system_proxy(
            enabled["value"] if enabled else 0,
            server["value"] if server else "",
        )
        if endpoint is None:
            raise ValueError(self.t("msg_external_proxy_missing"))
        host, port = endpoint
        if not self._is_local_port_open(port):
            raise ValueError(self.t("msg_external_proxy_not_listening", address=f"{host}:{port}"))
        return f"http://{host}:{port}"

    def _enable_external_proxy(self) -> None:
        try:
            self.external_proxy_url = self._detect_external_proxy_url()
        except ValueError as exc:
            messagebox.showerror(APP_NAME, str(exc))
            return
        self.status_var.set(
            self.t("msg_external_proxy_enabled", url=self.external_proxy_url)
        )

    def _effective_proxy_url(self) -> str:
        if self.proxy_mode_var.get() == "external":
            self.external_proxy_url = self._detect_external_proxy_url()
            return self.external_proxy_url
        if not self._tunnel_is_connected():
            raise ValueError(self.t("msg_connect_first"))
        local_port = self.active_local_port
        if local_port is None:
            _, _, local_port = self._validated_ports()
        return f"http://127.0.0.1:{local_port}"

    def _disable_proxy_mode(self) -> None:
        if self.proxy_mode_var.get() == "external":
            self.external_proxy_url = None
            self.status_var.set(self.t("msg_external_proxy_disabled"))
            messagebox.showinfo(APP_NAME, self.t("msg_external_proxy_disabled"))
            return
        self._restore_system_proxy()

    def _restore_system_proxy(self, show_message: bool = True, restart_core: bool = True) -> None:
        tun_was_running = self._tun_is_running()
        had_mihomo_main = bool(
            restart_core
            and tun_was_running
            and self.main_session is None
            and normalize_connection_type(self.connection_type_var.get()) in MIHOMO_PROTOCOL_TYPES
            and self.active_local_port is not None
        )
        self._stop_tun()
        if had_mihomo_main and self.active_local_port is not None:
            try:
                self.main_session = self._start_managed_session(
                    profile_name="__main__",
                    ctype=normalize_connection_type(self.connection_type_var.get()),
                    local_port=self.active_local_port,
                    node=self._collect_node_from_vars(),
                    chain_entry=self.chain_entry_var.get().strip(),
                    chain_relays=list(self.chain_relays),
                    relay_strategy=self.chain_relay_strategy_var.get().strip() or "fallback",
                    outbound_interface=self.outbound_interface_var.get().strip(),
                    event_queue=self.tunnel_events,
                    interactive=False,
                )
            except ValueError:
                self._set_tunnel_status("disconnected")
                self.active_local_port = None

        if not PROXY_BACKUP_FILE.exists():
            self._stop_pac_server()
            if show_message:
                key = "msg_tun_disabled" if tun_was_running else "msg_no_proxy_backup"
                messagebox.showinfo(APP_NAME, self.t(key))
            return
        try:
            backup = json.loads(PROXY_BACKUP_FILE.read_text(encoding="utf-8"))
            values = backup.get("values", {})
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS, 0, winreg.KEY_SET_VALUE
            ) as key:
                for name in PROXY_VALUES:
                    original = values.get(name)
                    if original is None:
                        try:
                            winreg.DeleteValue(key, name)
                        except FileNotFoundError:
                            pass
                    else:
                        winreg.SetValueEx(
                            key,
                            name,
                            0,
                            original["type"],
                            original["value"],
                        )
            PROXY_BACKUP_FILE.unlink(missing_ok=True)
            notify_windows_proxy_changed()
            self._stop_pac_server()
            self.status_var.set(self.t("msg_proxy_restored"))
            if show_message:
                messagebox.showinfo(APP_NAME, self.t("msg_proxy_restored"))
        except (OSError, KeyError, json.JSONDecodeError) as exc:
            messagebox.showerror(
                APP_NAME, self.t("msg_proxy_restore_failed", error=exc)
            )

    def _tun_is_running(self) -> bool:
        return bool(self.mihomo and self.mihomo.poll() is None)

    @staticmethod
    def _is_admin() -> bool:
        return is_windows_admin()

    def _background_check_for_updates(self) -> None:
        if not self.auto_check_updates_var.get():
            return
        proxy_url = ""
        if self._tunnel_is_running() and self.active_local_port:
            proxy_url = f"http://127.0.0.1:{self.active_local_port}"

        def _worker() -> None:
            try:
                info = fetch_latest_app_release(proxy_url=proxy_url, timeout=10.0)
                if is_newer_version(info.tag, APP_VERSION):
                    def _notify(rel: AppReleaseInfo = info) -> None:
                        self._available_update = rel
                        if self.update_btn is not None:
                            try:
                                self.update_btn.configure(text=f"⬆ {rel.tag}", style="Primary.TButton")
                            except tk.TclError:
                                pass
                        msg = self.t("update_available", tag=rel.tag, current=APP_VERSION)
                        self.status_var.set(msg)
                        if self._hidden_to_tray and self.tray is not None:
                            try:
                                self.tray.show_balloon(APP_NAME, msg)
                            except Exception:
                                pass

                    self.after(0, _notify)
            except Exception:
                pass

        threading.Thread(target=_worker, daemon=True, name="update-check").start()

    def _open_update_dialog(self, preloaded: AppReleaseInfo | None = None) -> None:
        dlg = tk.Toplevel(self)
        dlg.title(self.t("update_title"))
        dlg.transient(self)
        dlg.grab_set()
        dlg.resizable(False, False)
        dlg.configure(bg=self.cget("bg"))

        cancel_flag = threading.Event()
        busy = [False]
        latest_release: list[AppReleaseInfo | None] = [preloaded]

        container = ttk.Frame(dlg, padding=14)
        container.pack(fill="both", expand=True)

        latest_var = tk.StringVar(
            value=preloaded.tag if preloaded is not None else "—"
        )
        mirror_var = tk.StringVar(value=str(self.settings.get("github_mirror", "")))
        status_var = tk.StringVar(value="")

        ttk.Label(container, text=self.t("update_current")).grid(row=0, column=0, sticky="w", pady=(0, 4))
        ttk.Label(container, text=f"v{APP_VERSION}", style="Muted.TLabel").grid(
            row=0, column=1, sticky="w", padx=(8, 0), pady=(0, 4)
        )

        ttk.Label(container, text=self.t("update_latest")).grid(row=1, column=0, sticky="w", pady=(0, 6))
        ttk.Label(container, textvariable=latest_var, style="Muted.TLabel").grid(
            row=1, column=1, sticky="w", padx=(8, 0), pady=(0, 6)
        )

        ttk.Label(container, text=self.t("mihomo_dl_mirror")).grid(row=2, column=0, sticky="w", pady=(0, 2))
        ttk.Entry(container, textvariable=mirror_var, width=48).grid(
            row=2, column=1, sticky="ew", padx=(8, 0), pady=(0, 2)
        )
        ttk.Label(container, text=self.t("mihomo_dl_mirror_hint"), style="Muted.TLabel", wraplength=440).grid(
            row=3, column=1, sticky="w", padx=(8, 0), pady=(0, 6)
        )

        ttk.Checkbutton(
            container,
            text=self.t("update_auto_check"),
            variable=self.auto_check_updates_var,
            command=self._save_settings,
        ).grid(row=4, column=0, columnspan=2, sticky="w", pady=(0, 8))

        notes_box = tk.Text(
            container,
            width=62,
            height=7,
            wrap="word",
            font=("Segoe UI", 9),
            bg="#0F172A" if self.theme_mode == "dark" else "#F8FAFC",
            fg="#E2E8F0" if self.theme_mode == "dark" else "#1E293B",
            relief="solid",
            borderwidth=1,
        )
        notes_box.grid(row=5, column=0, columnspan=2, sticky="ew", pady=(0, 8))
        notes_box.configure(state="disabled")

        progress = ttk.Progressbar(container, mode="determinate", maximum=100, length=460)
        progress.grid(row=6, column=0, columnspan=2, sticky="ew", pady=(0, 4))
        ttk.Label(container, textvariable=status_var, style="Muted.TLabel", wraplength=540).grid(
            row=7, column=0, columnspan=2, sticky="w", pady=(0, 10)
        )

        btn_row = ttk.Frame(container)
        btn_row.grid(row=8, column=0, columnspan=2, sticky="e")

        def ui(fn) -> None:
            try:
                if dlg.winfo_exists():
                    dlg.after(0, fn)
            except tk.TclError:
                pass

        def set_notes(text: str) -> None:
            notes_box.configure(state="normal")
            notes_box.delete("1.0", "end")
            notes_box.insert("1.0", text or "")
            notes_box.configure(state="disabled")

        def fmt_mb(n: int) -> str:
            return f"{n / (1024 * 1024):.1f} MB"

        def apply_release_info(info: AppReleaseInfo) -> None:
            latest_release[0] = info
            latest_var.set(info.tag)
            set_notes(info.notes or info.html_url)
            if is_newer_version(info.tag, APP_VERSION):
                self._available_update = info
                if self.update_btn is not None:
                    try:
                        self.update_btn.configure(text=f"⬆ {info.tag}", style="Primary.TButton")
                    except tk.TclError:
                        pass
                status_var.set(self.t("update_available", tag=info.tag, current=APP_VERSION))
                install_btn.configure(state="normal")
            else:
                status_var.set(self.t("update_up_to_date", version=APP_VERSION))
                install_btn.configure(state="disabled")

        def on_check() -> None:
            if busy[0]:
                return
            busy[0] = True
            check_btn.configure(state="disabled")
            install_btn.configure(state="disabled")
            progress.configure(mode="indeterminate")
            progress.start(12)
            status_var.set(self.t("update_checking"))

            proxy_url = ""
            if self._tunnel_is_running() and self.active_local_port:
                proxy_url = f"http://127.0.0.1:{self.active_local_port}"

            def _worker() -> None:
                try:
                    info = fetch_latest_app_release(proxy_url=proxy_url, timeout=15.0)

                    def _ok(rel: AppReleaseInfo = info) -> None:
                        busy[0] = False
                        progress.stop()
                        progress.configure(mode="determinate", value=0)
                        check_btn.configure(state="normal")
                        apply_release_info(rel)

                    ui(_ok)
                except Exception as exc:
                    err_text = str(exc)

                    def _fail() -> None:
                        busy[0] = False
                        progress.stop()
                        progress.configure(mode="determinate", value=0)
                        check_btn.configure(state="normal")
                        status_var.set(self.t("update_failed", error=err_text))

                    ui(_fail)

            threading.Thread(target=_worker, daemon=True, name="update-check-dlg").start()

        def on_install() -> None:
            rel = latest_release[0]
            if busy[0] or rel is None:
                return
            if not getattr(sys, "frozen", False):
                messagebox.showinfo(APP_NAME, self.t("update_source_mode"), parent=dlg)
                return
            busy[0] = True
            cancel_flag.clear()
            mirror = mirror_var.get().strip()
            self.settings["github_mirror"] = mirror
            self._save_settings()
            check_btn.configure(state="disabled")
            install_btn.configure(state="disabled")
            progress.configure(mode="indeterminate")
            progress.start(12)
            status_var.set(self.t("update_downloading", tag=rel.tag, done="0.0 MB", total=fmt_mb(rel.size)))

            proxy_url = ""
            if self._tunnel_is_running() and self.active_local_port:
                proxy_url = f"http://127.0.0.1:{self.active_local_port}"

            def on_progress(done: int, total: int) -> None:
                if total > 0:
                    pct = min(100.0, done * 100.0 / total)
                    msg = self.t("update_downloading", tag=rel.tag, done=fmt_mb(done), total=fmt_mb(total))

                    def _upd(p: float = pct, m: str = msg) -> None:
                        progress.stop()
                        progress.configure(mode="determinate", value=p)
                        status_var.set(m)

                    ui(_upd)

            def _worker() -> None:
                try:
                    staged = download_app_update(
                        rel,
                        CONFIG_DIR / "updates",
                        mirror_prefix=mirror,
                        proxy_url=proxy_url,
                        progress_callback=on_progress,
                        cancel_check=cancel_flag.is_set,
                    )

                    def _ready(staged_exe: Path = staged) -> None:
                        busy[0] = False
                        progress.stop()
                        progress.configure(mode="determinate", value=100)
                        status_var.set(self.t("update_verifying"))
                        messagebox.showinfo(
                            APP_NAME,
                            self.t("update_ready_restart", tag=rel.tag),
                            parent=dlg,
                        )
                        try:
                            launch_windows_self_update(Path(sys.executable), staged_exe)
                            dlg.destroy()
                            self._exit_completely()
                        except Exception as exc:
                            messagebox.showerror(
                                APP_NAME,
                                self.t("update_failed", error=str(exc)),
                                parent=dlg,
                            )
                            check_btn.configure(state="normal")
                            install_btn.configure(state="normal")

                    ui(_ready)
                except InterruptedError:
                    def _cancelled() -> None:
                        busy[0] = False
                        progress.stop()
                        check_btn.configure(state="normal")
                        install_btn.configure(state="normal")
                        status_var.set("")

                    ui(_cancelled)
                except Exception as exc:
                    err_text = str(exc)

                    def _fail() -> None:
                        busy[0] = False
                        progress.stop()
                        progress.configure(mode="determinate", value=0)
                        check_btn.configure(state="normal")
                        install_btn.configure(state="normal")
                        status_var.set(self.t("update_failed", error=err_text))
                        messagebox.showerror(
                            APP_NAME,
                            self.t("update_failed", error=err_text),
                            parent=dlg,
                        )

                    ui(_fail)

            threading.Thread(target=_worker, daemon=True, name="update-download").start()

        def on_open_release() -> None:
            rel = latest_release[0]
            webbrowser.open(rel.html_url if rel is not None else APP_RELEASES_PAGE)

        def on_close() -> None:
            cancel_flag.set()
            dlg.destroy()

        check_btn = ttk.Button(btn_row, text=self.t("update_check_btn"), command=on_check)
        check_btn.pack(side="left", padx=(0, 6))
        install_btn = ttk.Button(
            btn_row,
            text=self.t("update_install_btn"),
            style="Primary.TButton",
            state="disabled",
            command=on_install,
        )
        install_btn.pack(side="left", padx=(0, 6))
        ttk.Button(btn_row, text=self.t("update_open_release"), command=on_open_release).pack(side="left", padx=(0, 6))
        ttk.Button(btn_row, text=self.t("mihomo_dl_cancel"), command=on_close).pack(side="left")

        dlg.protocol("WM_DELETE_WINDOW", on_close)
        if preloaded is not None:
            apply_release_info(preloaded)
        else:
            dlg.after(80, on_check)
        dlg.update_idletasks()
        self.wait_window(dlg)

    def _open_mihomo_core_dialog(self) -> str | None:
        dlg = tk.Toplevel(self)
        dlg.title(self.t("mihomo_dl_title"))
        dlg.transient(self)
        dlg.grab_set()
        dlg.resizable(False, False)
        dlg.configure(bg=self.cget("bg"))

        result_path: list[str | None] = [find_mihomo_core(str(self.settings.get("mihomo_core", "")))]
        cancel_flag = threading.Event()
        downloading = [False]

        container = ttk.Frame(dlg, padding=14)
        container.pack(fill="both", expand=True)

        current_var = tk.StringVar(value=result_path[0] or self.t("mihomo_dl_not_found"))
        target_path = default_mihomo_install_path(fallback_dir=CONFIG_DIR)
        mirror_var = tk.StringVar(value=str(self.settings.get("github_mirror", "")))
        status_var = tk.StringVar(value="")

        ttk.Label(container, text=self.t("mihomo_dl_current")).grid(row=0, column=0, sticky="w", pady=(0, 4))
        ttk.Label(container, textvariable=current_var, style="Muted.TLabel", wraplength=440).grid(
            row=0, column=1, sticky="w", padx=(8, 0), pady=(0, 4)
        )

        ttk.Label(container, text=self.t("mihomo_dl_target")).grid(row=1, column=0, sticky="w", pady=(0, 6))
        ttk.Label(container, text=str(target_path), style="Muted.TLabel", wraplength=440).grid(
            row=1, column=1, sticky="w", padx=(8, 0), pady=(0, 6)
        )

        ttk.Label(container, text=self.t("mihomo_dl_mirror")).grid(row=2, column=0, sticky="w", pady=(0, 2))
        mirror_entry = ttk.Entry(container, textvariable=mirror_var, width=48)
        mirror_entry.grid(row=2, column=1, sticky="ew", padx=(8, 0), pady=(0, 2))
        ttk.Label(container, text=self.t("mihomo_dl_mirror_hint"), style="Muted.TLabel", wraplength=440).grid(
            row=3, column=1, sticky="w", padx=(8, 0), pady=(0, 10)
        )

        progress = ttk.Progressbar(container, mode="determinate", maximum=100, length=440)
        progress.grid(row=4, column=0, columnspan=2, sticky="ew", pady=(0, 4))
        ttk.Label(container, textvariable=status_var, style="Muted.TLabel", wraplength=540).grid(
            row=5, column=0, columnspan=2, sticky="w", pady=(0, 10)
        )

        btn_row = ttk.Frame(container)
        btn_row.grid(row=6, column=0, columnspan=2, sticky="e")

        def fmt_mb(n: int) -> str:
            return f"{n / (1024 * 1024):.1f} MB"

        def on_browse() -> None:
            selected = filedialog.askopenfilename(
                parent=dlg,
                title=self.t("msg_choose_mihomo"),
                filetypes=(("Mihomo", "mihomo.exe"), (self.t("filetype_apps"), "*.exe")),
            )
            if selected:
                self.settings["mihomo_core"] = selected
                self._save_settings()
                result_path[0] = selected
                current_var.set(selected)
                dlg.destroy()

        def on_close() -> None:
            cancel_flag.set()
            dlg.destroy()

        def on_download() -> None:
            if downloading[0]:
                return
            downloading[0] = True
            cancel_flag.clear()
            mirror = mirror_var.get().strip()
            self.settings["github_mirror"] = mirror
            self._save_settings()
            dl_btn.configure(state="disabled")
            browse_btn.configure(state="disabled")
            progress.configure(mode="indeterminate")
            progress.start(12)
            status_var.set(self.t("mihomo_dl_fetching"))

            proxy_url = ""
            if self._tunnel_is_running() and self.active_local_port:
                proxy_url = f"http://127.0.0.1:{self.active_local_port}"

            def ui(fn) -> None:
                try:
                    if dlg.winfo_exists():
                        dlg.after(0, fn)
                except tk.TclError:
                    pass

            def on_progress(stage: str, done: int, total: int) -> None:
                if stage == "fetching":
                    ui(lambda: status_var.set(self.t("mihomo_dl_fetching")))
                elif stage.startswith("downloading:"):
                    asset_name = stage.split(":", 1)[1]
                    if total > 0:
                        pct = min(100.0, done * 100.0 / total)
                        msg = self.t("mihomo_dl_downloading", name=asset_name, done=fmt_mb(done), total=fmt_mb(total))

                        def _upd(p: float = pct, m: str = msg) -> None:
                            progress.stop()
                            progress.configure(mode="determinate", value=p)
                            status_var.set(m)

                        ui(_upd)
                    else:
                        msg = self.t("mihomo_dl_downloading", name=asset_name, done=fmt_mb(done), total="?")
                        ui(lambda m=msg: status_var.set(m))
                elif stage == "extracting":
                    def _ext() -> None:
                        progress.configure(mode="indeterminate")
                        progress.start(12)
                        status_var.set(self.t("mihomo_dl_extracting"))

                    ui(_ext)

            def worker() -> None:
                try:
                    installed, tag = download_mihomo_core(
                        target_path,
                        mirror_prefix=mirror,
                        proxy_url=proxy_url,
                        progress_callback=on_progress,
                        cancel_check=cancel_flag.is_set,
                    )
                    installed_str = str(installed)

                    def _ok() -> None:
                        downloading[0] = False
                        progress.stop()
                        progress.configure(mode="determinate", value=100)
                        self.settings["mihomo_core"] = installed_str
                        self._save_settings()
                        result_path[0] = installed_str
                        current_var.set(installed_str)
                        status_var.set(self.t("mihomo_dl_success", tag=tag, path=installed_str))
                        self.status_var.set(f"Mihomo {tag}: {installed_str}")
                        messagebox.showinfo(
                            APP_NAME,
                            self.t("mihomo_dl_success", tag=tag, path=installed_str),
                            parent=dlg,
                        )
                        dlg.destroy()

                    ui(_ok)
                except InterruptedError:
                    def _cancelled() -> None:
                        downloading[0] = False
                        progress.stop()
                        dl_btn.configure(state="normal")
                        browse_btn.configure(state="normal")
                        status_var.set("")

                    ui(_cancelled)
                except Exception as exc:
                    err_text = str(exc)

                    def _fail() -> None:
                        downloading[0] = False
                        progress.stop()
                        progress.configure(mode="determinate", value=0)
                        dl_btn.configure(state="normal")
                        browse_btn.configure(state="normal")
                        status_var.set(self.t("mihomo_dl_failed", error=err_text))
                        messagebox.showerror(
                            APP_NAME,
                            self.t("mihomo_dl_failed", error=err_text),
                            parent=dlg,
                        )

                    ui(_fail)

            threading.Thread(target=worker, daemon=True).start()

        dl_btn = ttk.Button(btn_row, text=self.t("mihomo_dl_start"), style="Primary.TButton", command=on_download)
        dl_btn.pack(side="left", padx=(0, 6))
        browse_btn = ttk.Button(btn_row, text=self.t("mihomo_dl_browse"), command=on_browse)
        browse_btn.pack(side="left", padx=(0, 6))
        ttk.Button(btn_row, text=self.t("mihomo_dl_cancel"), command=on_close).pack(side="left")

        dlg.protocol("WM_DELETE_WINDOW", on_close)
        dlg.update_idletasks()
        self.wait_window(dlg)
        return result_path[0]

    def _choose_mihomo_core(self) -> str | None:
        detected = find_mihomo_core(str(self.settings.get("mihomo_core", "")))
        if detected:
            self.settings["mihomo_core"] = detected
            self._save_settings()
            return detected
        choice = messagebox.askyesnocancel(APP_NAME, self.t("mihomo_dl_prompt_missing"))
        if choice is True:
            return self._open_mihomo_core_dialog()
        if choice is False:
            selected = filedialog.askopenfilename(
                title=self.t("msg_choose_mihomo"),
                filetypes=(("Mihomo", "mihomo.exe"), (self.t("filetype_apps"), "*.exe")),
            )
            if selected:
                self.settings["mihomo_core"] = selected
                self._save_settings()
                return selected
        return None

    def _build_bound_tun_upstreams(self) -> tuple[list[dict], dict[str, str], list[str]]:
        extra_proxies: list[dict] = []
        app_upstreams: dict[str, str] = {}
        bypass_hosts: list[str] = []
        added_profiles: dict[str, str] = {}

        for app in self.apps:
            bound_name = str(app.get("profile", "")).strip()
            if not bound_name:
                continue
            if bound_name in added_profiles:
                app_upstreams[app["path"].lower()] = added_profiles[bound_name]
                continue
            prof = self.settings.get("profiles", {}).get(bound_name)
            if not isinstance(prof, dict):
                continue
            b_ctype = normalize_connection_type(str(prof.get("connection_type", "ssh")))
            upstream_name = f"ProxyPilot-App-{len(extra_proxies) + 1}"
            if b_ctype == "ssh":
                session = self._ensure_bound_session(bound_name, interactive=False)
                if session is None:
                    continue
                extra_proxies.append(
                    build_mihomo_proxy_dict(upstream_name, "ssh", local_http_port=session.local_port)
                )
                if session.server_host:
                    bypass_hosts.append(session.server_host)
            else:
                node_raw = dict(prof.get("proxy_node") or {})
                enc_pw = str(prof.get("proxy_password_enc", ""))
                if enc_pw and not node_raw.get("password"):
                    node_raw["password"] = self._decrypt_profile_secret(enc_pw)
                node = normalize_proxy_node(node_raw, b_ctype)
                if not node["server"]:
                    continue
                extra_proxies.append(build_mihomo_proxy_dict(upstream_name, b_ctype, node=node))
                bypass_hosts.append(node["server"])
            added_profiles[bound_name] = upstream_name
            app_upstreams[app["path"].lower()] = upstream_name

        return extra_proxies, app_upstreams, bypass_hosts

    def _suspend_windows_system_proxy_for_tun(self) -> None:
        """Temporarily disable Windows system proxy (including third-party proxies) while TUN owns routing."""
        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS, 0, winreg.KEY_QUERY_VALUE
            ) as key:
                snapshot = {name: read_registry_value(key, name) for name in PROXY_VALUES}
            if not PROXY_BACKUP_FILE.exists():
                PROXY_BACKUP_FILE.write_text(
                    json.dumps(
                        {"active": True, "mode": "tun", "values": snapshot},
                        indent=2,
                    ),
                    encoding="utf-8",
                )
            else:
                backup = json.loads(PROXY_BACKUP_FILE.read_text(encoding="utf-8"))
                backup["active"] = True
                backup["mode"] = "tun"
                PROXY_BACKUP_FILE.write_text(json.dumps(backup, indent=2), encoding="utf-8")

            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS, 0, winreg.KEY_SET_VALUE
            ) as key:
                winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
                try:
                    winreg.DeleteValue(key, "AutoConfigURL")
                except FileNotFoundError:
                    pass
            notify_windows_proxy_changed()
        except (OSError, json.JSONDecodeError):
            pass

    def _enable_tun_mode(self) -> None:
        if self._tun_is_running():
            self.status_var.set(self.t("msg_tun_already_enabled"))
            return
        if not self._is_admin():
            messagebox.showwarning(APP_NAME, self.t("msg_tun_admin_required"))
            return
        core = self._choose_mihomo_core()
        if not core:
            messagebox.showerror(APP_NAME, self.t("msg_mihomo_missing"))
            return
        local_port = self.active_local_port
        if local_port is None:
            messagebox.showwarning(APP_NAME, self.t("msg_connect_first"))
            return
        if self._system_proxy_is_enabled():
            self._restore_system_proxy(show_message=False)
        self._stop_pac_server()

        ctype = normalize_connection_type(self.connection_type_var.get())
        bypass_hosts: list[str] = []
        include_mixed = False
        if self.main_session and self.main_session.server_host:
            bypass_hosts.append(self.main_session.server_host)

        chained_extra: list[dict] = []
        locked_iface = self.outbound_interface_var.get().strip()
        if locked_iface:
            try:
                self._resolve_interface_ip(locked_iface)
            except ValueError as exc:
                messagebox.showerror(APP_NAME, str(exc))
                return
        if ctype == "ssh":
            primary_proxy = build_mihomo_proxy_dict("ProxyPilot-SSH", "ssh", local_http_port=local_port)
        elif ctype in BRIDGE_PROTOCOL_TYPES and not self.chain_hops and not locked_iface:
            node = self._collect_node_from_vars()
            primary_proxy = build_mihomo_proxy_dict("ProxyPilot-Upstream", ctype, node=node)
        else:
            node = self._collect_node_from_vars()
            primary_proxy = build_mihomo_proxy_dict("ProxyPilot-Upstream", ctype, node=node)
            if self.chain_hops:
                try:
                    hop_proxies, _ = self._resolve_chain_hop_proxies(
                        self.chain_hops, current_profile_name=self.current_profile.get().strip()
                    )
                except ValueError as exc:
                    messagebox.showerror(APP_NAME, str(exc))
                    return
                if hop_proxies:
                    primary_proxy, chained_extra = build_chained_mihomo_proxies(hop_proxies, primary_proxy)
                    if locked_iface:
                        chained_extra[0]["interface-name"] = locked_iface
                    entry_host = str(chained_extra[0].get("server", "")).strip()
                    if entry_host and entry_host not in bypass_hosts:
                        bypass_hosts.append(entry_host)
            elif locked_iface:
                primary_proxy["interface-name"] = locked_iface
            include_mixed = True
            if self.main_session and self.main_session.is_mihomo_core:
                self.main_session.stop()
                self.main_session = None

        extra_proxies, app_upstreams, extra_bypass = self._build_bound_tun_upstreams()
        if chained_extra:
            extra_proxies = [*chained_extra, *extra_proxies]
        bypass_hosts.extend(extra_bypass)

        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        TUN_CONFIG_FILE.write_text(
            build_mihomo_tun_config(
                local_port,
                self.websites,
                self.apps,
                strict_anti_leak=bool(self.fail_closed_var.get()),
                primary_proxy=primary_proxy,
                extra_proxies=extra_proxies,
                app_upstreams=app_upstreams,
                include_mixed_port=include_mixed,
                bypass_hosts=bypass_hosts,
            ),
            encoding="utf-8",
        )
        try:
            validation = subprocess.run(
                [core, "-t", "-d", str(CONFIG_DIR), "-f", str(TUN_CONFIG_FILE)],
                capture_output=True,
                text=True,
                timeout=12,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            if validation.returncode != 0:
                detail = (validation.stderr or validation.stdout).strip()
                raise OSError(detail or "Mihomo rejected the generated configuration.")
            self.mihomo_log = _open_rotating_log(TUN_LOG_FILE)
            self.mihomo = subprocess.Popen(
                [core, "-d", str(CONFIG_DIR), "-f", str(TUN_CONFIG_FILE)],
                stdin=subprocess.DEVNULL,
                stdout=self.mihomo_log,
                stderr=subprocess.STDOUT,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            register_managed_process(self.mihomo)
            time.sleep(0.8)
            if self.mihomo.poll() is not None:
                raise OSError(self.t("msg_tun_start_exited", log=TUN_LOG_FILE))
            self._suspend_windows_system_proxy_for_tun()
            self.status_var.set(self.t("msg_tun_enabled"))
            conflicts = detect_conflicting_tun_adapters()
            if conflicts:
                messagebox.showwarning(
                    APP_NAME,
                    self.t("msg_conflicting_tun_warning", adapters=", ".join(conflicts)),
                )
        except (OSError, subprocess.SubprocessError) as exc:
            self._stop_tun()
            messagebox.showerror(APP_NAME, self.t("msg_tun_start_failed", error=exc))

    def _stop_tun(self) -> None:
        if self.mihomo and self.mihomo.poll() is None:
            self.mihomo.terminate()
            try:
                self.mihomo.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.mihomo.kill()
        self.mihomo = None
        if self.mihomo_log:
            try:
                self.mihomo_log.close()
            except OSError:
                pass
            self.mihomo_log = None

    def _browse_app(self) -> None:
        path = filedialog.askopenfilename(
            title=self.t("application"),
            filetypes=(
                (self.t("filetype_apps"), "*.exe *.cmd *.bat"),
                (self.t("filetype_all"), "*.*"),
            ),
        )
        if path:
            self.app_path_var.set(path)
            self.app_chromium_var.set(is_chromium_app(path))

    def _add_website(self) -> None:
        website = normalize_website(self.website_entry_var.get())
        if not website:
            messagebox.showerror(APP_NAME, self.t("msg_invalid_website"))
            return
        if website in self.websites:
            self.status_var.set(self.t("msg_website_exists"))
            return
        self.websites.append(website)
        self.website_entry_var.set("")
        self._save_settings()
        self._refresh_websites()
        self._refresh_pac_script()
        self.status_var.set(self.t("msg_website_added", site=website))

    def _remove_websites(self) -> None:
        if self.websites_listbox is None:
            return
        for index in reversed(self.websites_listbox.curselection()):
            if 0 <= index < len(self.websites):
                del self.websites[index]
        self._save_settings()
        self._refresh_websites()
        self._refresh_pac_script()

    def _add_app(self) -> None:
        path = self.app_path_var.get().strip()
        if not path or not Path(path).is_file():
            messagebox.showerror(APP_NAME, self.t("msg_choose_executable"))
            return
        entry = normalize_app_entry(
            {
                "path": path,
                "args": self.app_args_var.get().strip(),
                "profile": self._selected_app_profile_code(),
                "strict_mode": bool(self.app_strict_var.get()),
                "chromium_isolation": bool(self.app_chromium_var.get()),
                "expected_country": self.app_expected_country_var.get().strip().upper(),
                "expected_exit_ip": self.app_expected_ip_var.get().strip(),
                "block_on_mismatch": bool(self.app_block_mismatch_var.get()),
            }
        )
        assert entry is not None
        for idx, existing in enumerate(self.apps):
            if existing["path"].lower() == path.lower():
                self.apps[idx] = entry
                self._refresh_apps()
                self.status_var.set(self.t("msg_app_updated", name=Path(path).name))
                return
        self.apps.append(entry)
        self._refresh_apps()
        self.status_var.set(self.t("msg_app_added", name=Path(path).name))

    def _remove_apps(self) -> None:
        if self.apps_tree is None:
            return
        for item in sorted(self.apps_tree.selection(), key=int, reverse=True):
            index = int(item)
            if 0 <= index < len(self.apps):
                del self.apps[index]
        self._refresh_apps()

    def _apply_preset(self) -> None:
        preset = next(
            (item for item in PRESETS if item["name"] == self.preset_var.get()),
            PRESETS[0],
        )
        added_websites = 0
        for website in normalize_websites(preset["websites"]):
            if website not in self.websites:
                self.websites.append(website)
                added_websites += 1
        added_apps = 0
        if preset["name"] == "OpenAI":
            self.apps, codex_changed = sync_codex_app(
                self.apps, _find_chatgpt_app()
            )
            self.apps = [e for e in (normalize_app_entry(a) for a in self.apps) if e]
            if codex_changed:
                added_apps += 1
        for app in preset_apps(preset):
            if not any(existing["path"].lower() == app["path"].lower() for existing in self.apps):
                self.apps.append(app)
                added_apps += 1
        self._save_settings()
        self._refresh_websites()
        self._refresh_apps()
        self._refresh_pac_script()
        self.status_var.set(
            self.t(
                "msg_preset_applied",
                name=preset["name"],
                websites=added_websites,
                apps=added_apps,
            )
        )

    def _reserved_local_ports(self) -> set[int]:
        ports: set[int] = set()
        if self.active_local_port is not None:
            ports.add(self.active_local_port)
        for sess in self.bound_sessions.values():
            if sess.is_running():
                ports.add(sess.local_port)
        return ports

    def _ensure_bound_session(self, profile_name: str, interactive: bool = True) -> ManagedSession | None:
        existing = self.bound_sessions.get(profile_name)
        if existing is not None and existing.is_running():
            if self._wait_until_port_ready(existing.local_port, timeout=4.0):
                return existing
            existing.stop()
            self.bound_sessions.pop(profile_name, None)

        profile = self.settings.get("profiles", {}).get(profile_name)
        if not isinstance(profile, dict):
            if interactive:
                messagebox.showerror(
                    APP_NAME, self.t("msg_bound_profile_missing", name=profile_name, app=profile_name)
                )
            return None

        if (
            profile_name == self.current_profile.get().strip()
            and self._tunnel_is_connected()
            and self.active_local_port is not None
        ):
            return ManagedSession(
                profile_name=profile_name,
                connection_type=normalize_connection_type(str(profile.get("connection_type", "ssh"))),
                local_port=self.active_local_port,
                server_host=str(profile.get("ssh_host", "")),
            )

        ctype = normalize_connection_type(str(profile.get("connection_type", "ssh")))
        preferred_port = int(profile.get("local_proxy_port") or 17892)
        local_port = allocate_free_local_port(preferred_port, self._reserved_local_ports())
        auth_mode = normalize_auth_mode(str(profile.get("auth_mode", "key")))
        ssh_pw = self._decrypt_profile_secret(str(profile.get("ssh_password_enc", "")))
        if ctype == "ssh" and auth_mode == "password" and not ssh_pw:
            if not interactive:
                return None
            ssh_pw = simpledialog.askstring(
                self.t("password_prompt_title"),
                self.t(
                    "password_prompt_text",
                    user=profile.get("ssh_user", ""),
                    host=profile.get("ssh_host", ""),
                ),
                show="*",
                parent=self,
            ) or ""
            if not ssh_pw:
                return None

        node_raw = dict(profile.get("proxy_node") or {})
        enc_node_pw = str(profile.get("proxy_password_enc", ""))
        if enc_node_pw and not node_raw.get("password"):
            node_raw["password"] = self._decrypt_profile_secret(enc_node_pw)

        q: queue.Queue = queue.Queue()
        try:
            session = self._start_managed_session(
                profile_name=profile_name,
                ctype=ctype,
                local_port=local_port,
                ssh_vars=profile,
                auth_mode=auth_mode,
                ssh_password=ssh_pw,
                node=normalize_proxy_node(node_raw, ctype),
                chain_hops=list(profile.get("chain_hops") or []) if ctype != "ssh" else [],
                chain_entry=str(profile.get("chain_entry", "")).strip() if ctype != "ssh" else "",
                chain_relays=list(profile.get("chain_relays") or []) if ctype != "ssh" else [],
                relay_strategy=str(profile.get("chain_relay_strategy", "fallback")).strip() or "fallback",
                outbound_interface=str(profile.get("outbound_interface", "")).strip(),
                event_queue=q,
                interactive=interactive,
            )
        except ValueError as exc:
            if interactive:
                messagebox.showerror(
                    APP_NAME, self.t("msg_bound_start_failed", name=profile_name, error=exc)
                )
            return None

        if session is None:
            return None
        if not self._wait_until_port_ready(local_port, timeout=8.0, session=session):
            session.stop()
            if interactive:
                messagebox.showerror(
                    APP_NAME,
                    self.t("msg_bound_start_failed", name=profile_name, error=self.t("msg_local_port_not_listening")),
                )
            return None
        self.bound_sessions[profile_name] = session
        return session

    def _wait_until_port_ready(
        self, port: int, timeout: float = 8.0, session: ManagedSession | None = None
    ) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if session is not None and not session.is_running():
                return False
            if self._is_local_port_open(port):
                return True
            try:
                self.update()
            except tk.TclError:
                return False
            time.sleep(0.08)
        return self._is_local_port_open(port)

    def _resolve_proxy_and_expectations(self, app: dict) -> tuple[str, str, str]:
        bound = str(app.get("profile", "")).strip()
        exp_ip = str(app.get("expected_exit_ip", "")).strip()
        exp_country = str(app.get("expected_country", "")).strip().upper()
        if bound:
            session = self._ensure_bound_session(bound, interactive=True)
            if session is None:
                raise ValueError(self.t("msg_bound_start_failed", name=bound, error="unavailable"))
            prof = self.settings.get("profiles", {}).get(bound, {})
            if not exp_ip:
                exp_ip = str(prof.get("expected_exit_ip", "")).strip()
            if not exp_country:
                exp_country = str(prof.get("expected_country", "")).strip().upper()
            return f"http://127.0.0.1:{session.local_port}", exp_ip, exp_country

        proxy_url = self._effective_proxy_url()
        if not exp_ip:
            exp_ip = self.expected_ip_var.get().strip()
        if not exp_country:
            exp_country = self.expected_country_var.get().strip().upper()
        return proxy_url, exp_ip, exp_country

    def _check_exit_ip(self) -> None:
        try:
            proxy_url = self._effective_proxy_url()
        except ValueError as exc:
            messagebox.showerror(APP_NAME, str(exc))
            return
        self._start_exit_probe_async(proxy_url, lock_target=None)

    def _lock_current_exit(self) -> None:
        try:
            proxy_url = self._effective_proxy_url()
        except ValueError as exc:
            messagebox.showerror(APP_NAME, str(exc))
            return
        self._start_exit_probe_async(proxy_url, lock_target="main")

    def _check_ipv6_only(self) -> None:
        try:
            proxy_url: str | None = self._effective_proxy_url()
        except ValueError:
            proxy_url = None
        self.status_var.set(self.t("msg_checking_ipv6"))

        def worker() -> None:
            try:
                v6 = probe_ipv6_status(proxy_url, timeout=3.5)
                self.test_events.put(("ipv6_check", v6, None))
            except Exception as exc:
                self.test_events.put(("ipv6_check", exc, None))

        threading.Thread(target=worker, daemon=True).start()

    def _check_google_only(self) -> None:
        try:
            proxy_url = self._effective_proxy_url()
        except ValueError as exc:
            messagebox.showerror(APP_NAME, str(exc))
            return
        self.status_var.set(self.t("msg_checking_google"))

        def worker() -> None:
            try:
                g = probe_google_geo(proxy_url, timeout=8.0)
                self.test_events.put(("google_check", g, None))
            except Exception as exc:
                self.test_events.put(("google_check", exc, None))

        threading.Thread(target=worker, daemon=True).start()

    def _start_exit_probe_async(self, proxy_url: str, lock_target: str | None) -> None:
        self.status_var.set(self.t("msg_checking_exit"))

        def worker() -> None:
            try:
                report = probe_full_exit_report(proxy_url, timeout=8.0)
                self.test_events.put(("exit_check", report, lock_target))
            except Exception as exc:
                self.test_events.put(("exit_check", exc, lock_target))

        threading.Thread(target=worker, daemon=True).start()

    def _handle_exit_check_result(self, result, lock_target: str | None) -> None:
        if isinstance(result, Exception):
            msg = self.t("msg_exit_check_failed", error=result)
            self.exit_status_var.set(msg)
            self.status_var.set(msg)
            return
        report: FullExitReport = result
        info, v6, google = report.exit_info, report.ipv6, report.google
        self.last_exit_info = info
        v6_text = v6.summary()
        g_text = google.summary()
        self.google_status_var.set(g_text)

        if lock_target == "main":
            self.expected_ip_var.set(info.ip)
            lock_country = google.primary_country or info.country
            if lock_country:
                self.expected_country_var.set(lock_country)
            msg = f"{self.t('msg_exit_locked', summary=info.summary())} | {v6_text}"
            self.exit_status_var.set(msg)
            self.status_var.set(f"{msg} | {g_text}")
            if v6.has_direct_leak:
                messagebox.showwarning(
                    APP_NAME, self.t("msg_ipv6_leak_alert", ip=v6.direct_ip or "IPv6")
                )
            elif google.has_restricted_region:
                messagebox.showwarning(
                    APP_NAME,
                    self.t(
                        "msg_google_restricted_alert",
                        regions="/".join(google.detected_regions),
                        summary=g_text,
                    ),
                )
            return

        ok, reasons = verify_exit_consistency(
            info,
            expected_ip=self.expected_ip_var.get(),
            expected_country=self.expected_country_var.get(),
            ipv6_status=v6,
            google_geo=google,
        )
        if ok:
            msg = f"{self.t('msg_exit_ok', summary=info.summary())} | {v6_text}"
            self.exit_status_var.set(msg)
            self.status_var.set(f"{msg} | {g_text}")
            if v6.has_direct_leak:
                messagebox.showwarning(
                    APP_NAME, self.t("msg_ipv6_leak_alert", ip=v6.direct_ip or "IPv6")
                )
            elif google.has_restricted_region:
                messagebox.showwarning(
                    APP_NAME,
                    self.t(
                        "msg_google_restricted_alert",
                        regions="/".join(google.detected_regions),
                        summary=g_text,
                    ),
                )
        else:
            msg = self.t("msg_exit_mismatch", reasons="; ".join(reasons), summary=info.summary())
            self.exit_status_var.set(f"{info.summary()} [MISMATCH] | {v6_text}")
            self.status_var.set(msg)
            messagebox.showwarning(APP_NAME, f"{msg}\n{g_text}")

    def _handle_google_check_result(self, result) -> None:
        if isinstance(result, Exception):
            msg = self.t("msg_exit_check_failed", error=result)
            self.google_status_var.set(msg)
            self.status_var.set(msg)
            return
        g: GoogleGeoInfo = result
        summary = g.summary()
        self.google_status_var.set(summary)
        self.status_var.set(summary)
        if g.has_restricted_region:
            messagebox.showwarning(
                APP_NAME,
                self.t(
                    "msg_google_restricted_alert",
                    regions="/".join(g.detected_regions),
                    summary=summary,
                ),
            )
        else:
            messagebox.showinfo(APP_NAME, summary)

    def _handle_ipv6_check_result(self, result) -> None:
        if isinstance(result, Exception):
            msg = self.t("msg_exit_check_failed", error=result)
            self.exit_status_var.set(msg)
            self.status_var.set(msg)
            return
        v6: Ipv6Status = result
        summary = v6.summary()
        if v6.has_direct_leak:
            msg = self.t("msg_ipv6_leak_alert", ip=v6.direct_ip or "IPv6")
            self.exit_status_var.set(summary)
            self.status_var.set(msg)
            messagebox.showwarning(APP_NAME, msg)
        else:
            msg = self.t("msg_ipv6_safe", summary=summary)
            self.exit_status_var.set(summary)
            self.status_var.set(msg)
            messagebox.showinfo(APP_NAME, msg)

    def _selected_app_indices(self) -> list[int]:
        if self.apps_tree is None:
            return []
        return [int(item) for item in self.apps_tree.selection() if 0 <= int(item) < len(self.apps)]

    def _lock_app_exit(self) -> None:
        indices = self._selected_app_indices()
        if not indices:
            messagebox.showwarning(APP_NAME, self.t("msg_select_apps"))
            return
        idx = indices[0]
        app = self.apps[idx]
        try:
            proxy_url, _, _ = self._resolve_proxy_and_expectations(app)
        except ValueError as exc:
            messagebox.showerror(APP_NAME, str(exc))
            return
        self.status_var.set(self.t("msg_checking_exit"))

        def worker() -> None:
            try:
                report = probe_full_exit_report(proxy_url, timeout=8.0)
                self.test_events.put(("app_lock", report, idx))
            except Exception as exc:
                self.test_events.put(("app_lock", exc, idx))

        threading.Thread(target=worker, daemon=True).start()

    def _handle_app_lock_result(self, result, idx: int) -> None:
        if isinstance(result, Exception):
            messagebox.showerror(APP_NAME, self.t("msg_exit_check_failed", error=result))
            return
        if not (0 <= idx < len(self.apps)):
            return
        report: FullExitReport = result
        info, google = report.exit_info, report.google
        app = self.apps[idx]
        app["expected_exit_ip"] = info.ip
        lock_country = google.primary_country or info.country
        if lock_country:
            app["expected_country"] = lock_country
        self.app_expected_ip_var.set(info.ip)
        if lock_country:
            self.app_expected_country_var.set(lock_country)
        self.google_status_var.set(google.summary())
        self._refresh_apps()
        msg = self.t("msg_app_exit_locked", app=Path(app["path"]).name, summary=info.summary())
        self.status_var.set(f"{msg} | {google.summary()}")
        if google.has_restricted_region:
            messagebox.showwarning(
                APP_NAME,
                self.t(
                    "msg_google_restricted_alert",
                    regions="/".join(google.detected_regions),
                    summary=google.summary(),
                ),
            )

    def _verify_app_exit(self) -> None:
        indices = self._selected_app_indices()
        if not indices:
            messagebox.showwarning(APP_NAME, self.t("msg_select_apps"))
            return
        app = self.apps[indices[0]]
        try:
            proxy_url, exp_ip, exp_country = self._resolve_proxy_and_expectations(app)
        except ValueError as exc:
            messagebox.showerror(APP_NAME, str(exc))
            return
        self.status_var.set(self.t("msg_checking_exit"))

        def worker() -> None:
            try:
                report = probe_full_exit_report(proxy_url, timeout=8.0)
                self.test_events.put(("app_verify", report, (exp_ip, exp_country)))
            except Exception as exc:
                self.test_events.put(("app_verify", exc, (exp_ip, exp_country)))

        threading.Thread(target=worker, daemon=True).start()

    def _handle_app_verify_result(self, result, meta: tuple[str, str]) -> None:
        if isinstance(result, Exception):
            messagebox.showerror(APP_NAME, self.t("msg_exit_check_failed", error=result))
            return
        exp_ip, exp_country = meta
        report: FullExitReport = result
        info, v6, google = report.exit_info, report.ipv6, report.google
        self.google_status_var.set(google.summary())
        ok, reasons = verify_exit_consistency(
            info,
            expected_ip=exp_ip,
            expected_country=exp_country,
            ipv6_status=v6,
            google_geo=google,
        )
        if ok:
            msg = f"{self.t('msg_exit_ok', summary=info.summary())}\n{v6.summary()}\n{google.summary()}"
            self.status_var.set(msg.replace("\n", " | "))
            if v6.has_direct_leak:
                messagebox.showwarning(
                    APP_NAME,
                    f"{msg}\n\n{self.t('msg_ipv6_leak_alert', ip=v6.direct_ip or 'IPv6')}",
                )
            elif google.has_restricted_region:
                messagebox.showwarning(
                    APP_NAME,
                    self.t(
                        "msg_google_restricted_alert",
                        regions="/".join(google.detected_regions),
                        summary=google.summary(),
                    ),
                )
            else:
                messagebox.showinfo(APP_NAME, msg)
        else:
            msg = self.t("msg_exit_mismatch", reasons="; ".join(reasons), summary=info.summary())
            self.status_var.set(msg)
            messagebox.showwarning(APP_NAME, f"{msg}\n{v6.summary()}\n{google.summary()}")

    def _launch_selected_apps(self) -> None:
        if self.apps_tree is None:
            return
        selection = self.apps_tree.selection()
        if not selection:
            messagebox.showwarning(APP_NAME, self.t("msg_select_apps"))
            return
        selected = []
        for item in selection:
            index = int(item)
            if 0 <= index < len(self.apps):
                selected.append(self.apps[index])
        missing = [app["path"] for app in selected if not Path(app["path"]).is_file()]
        if missing:
            messagebox.showerror(
                APP_NAME, self.t("msg_apps_missing", paths="\n".join(missing))
            )
            return

        if not self._tun_is_running() and any(app.get("strict_mode", True) for app in selected):
            conflicts = detect_conflicting_tun_adapters()
            if conflicts:
                messagebox.showwarning(
                    APP_NAME,
                    self.t("msg_conflicting_tun_warning", adapters=", ".join(conflicts)),
                )

        launched_names = []
        last_proxy_url = ""
        for app in selected:
            path = app["path"]
            name = Path(path).name
            try:
                proxy_url, exp_ip, exp_country = self._resolve_proxy_and_expectations(app)
            except ValueError as exc:
                messagebox.showerror(APP_NAME, str(exc))
                continue

            v6_status: Ipv6Status | None = None
            if exp_ip or exp_country:
                self.status_var.set(self.t("msg_checking_exit"))
                self.update_idletasks()
                try:
                    report = probe_full_exit_report(proxy_url, timeout=8.0)
                    info, v6_status, google_geo = report.exit_info, report.ipv6, report.google
                    self.google_status_var.set(google_geo.summary())
                    ok, reasons = verify_exit_consistency(
                        info,
                        expected_ip=exp_ip,
                        expected_country=exp_country,
                        ipv6_status=v6_status,
                        google_geo=google_geo,
                    )
                    reason_text = (
                        f"{'; '.join(reasons)} (actual: {info.summary()} | {google_geo.summary()})"
                        if not ok
                        else ""
                    )
                except Exception as exc:
                    ok = False
                    reason_text = str(exc)

                if not ok:
                    if app.get("block_on_mismatch", True):
                        messagebox.showerror(
                            APP_NAME,
                            self.t("msg_app_exit_blocked", app=name, reason=reason_text),
                        )
                        continue
                    if not messagebox.askyesno(
                        APP_NAME,
                        self.t("msg_app_exit_warn", app=name, reason=reason_text),
                        icon=messagebox.WARNING,
                    ):
                        continue

            if app.get("strict_mode", True) and not self._tun_is_running():
                if v6_status is None:
                    try:
                        v6_status = probe_ipv6_status(None, timeout=2.5)
                    except Exception:
                        v6_status = None
                if v6_status is not None and v6_status.has_direct_leak:
                    if not messagebox.askyesno(
                        APP_NAME,
                        self.t(
                            "msg_app_ipv6_leak_confirm",
                            ip=v6_status.direct_ip or "IPv6",
                            app=name,
                        ),
                        icon=messagebox.WARNING,
                        default=messagebox.NO,
                    ):
                        continue

            if self._is_process_running(name):
                if not messagebox.askyesno(
                    APP_NAME,
                    self.t("msg_restart_prompt", name=name),
                    icon=messagebox.WARNING,
                    default=messagebox.NO,
                ):
                    continue
                self.status_var.set(self.t("msg_restarting_app", name=name))
                self.update_idletasks()
                if not self._close_app_and_companions(path):
                    messagebox.showerror(APP_NAME, self.t("msg_close_failed", name=name))
                    continue

            try:
                _spawn_app_process(
                    path=path,
                    raw_args=app["args"],
                    proxy_url=proxy_url,
                    strict_mode=bool(app.get("strict_mode", True)),
                    chromium_isolation=bool(app.get("chromium_isolation")),
                    set_all_proxy=False,
                )
                launched_names.append(name)
                last_proxy_url = proxy_url
            except (OSError, ValueError) as exc:
                messagebox.showerror(APP_NAME, self.t("msg_launch_failed", error=exc))

        if len(launched_names) == 1:
            self.status_var.set(
                self.t("msg_launched", name=launched_names[0], url=last_proxy_url)
            )
        elif launched_names:
            self.status_var.set(
                self.t("msg_launched_many", count=len(launched_names), url=last_proxy_url)
            )

    def _create_app_shortcut(self) -> None:
        indices = self._selected_app_indices()
        if not indices:
            messagebox.showwarning(APP_NAME, self.t("msg_select_apps"))
            return
        app = self.apps[indices[0]]
        app_path = str(app.get("path", "")).strip()
        if not app_path or not Path(app_path).is_file():
            messagebox.showerror(APP_NAME, self.t("msg_choose_executable"))
            return

        profile_name = str(app.get("profile", "")).strip() or self.current_profile.get().strip() or "Default"
        desktop = Path(os.environ.get("USERPROFILE", Path.home())) / "Desktop"
        stem = Path(app_path).stem
        shortcut_path = desktop / f"{stem} (ProxyPilot).lnk"
        target_exe, arguments, work_dir, icon_loc = build_shortcut_spec(
            app_path=app_path,
            profile_name=profile_name,
        )
        ps_escape = lambda s: s.replace("'", "''")
        ps_script = (
            "$ws = New-Object -ComObject WScript.Shell; "
            f"$sc = $ws.CreateShortcut('{ps_escape(str(shortcut_path))}'); "
            f"$sc.TargetPath = '{ps_escape(target_exe)}'; "
            f"$sc.Arguments = '{ps_escape(arguments)}'; "
            f"$sc.WorkingDirectory = '{ps_escape(work_dir)}'; "
            f"$sc.IconLocation = '{ps_escape(icon_loc)}'; "
            "$sc.Save()"
        )
        try:
            res = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_script],
                capture_output=True,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                timeout=10,
            )
            if res.returncode != 0 or not shortcut_path.is_file():
                err = res.stderr.decode("mbcs", errors="ignore").strip() or "CreateShortcut failed."
                raise OSError(err)
            self.status_var.set(self.t("msg_shortcut_created", path=shortcut_path))
            messagebox.showinfo(APP_NAME, self.t("msg_shortcut_created", path=shortcut_path))
        except (OSError, subprocess.SubprocessError) as exc:
            messagebox.showerror(APP_NAME, self.t("msg_shortcut_failed", error=exc))

    @classmethod
    def _close_app_and_companions(cls, app_path: str) -> bool:
        name = Path(app_path).name
        if not cls._close_process(name):
            return False
        for companion in expand_app_process_names(app_path):
            if companion.lower() != name.lower() and cls._is_process_running(companion):
                cls._close_process(companion)
        time.sleep(0.65)
        return True

    @staticmethod
    def _is_process_running(name: str) -> bool:
        try:
            result = subprocess.run(
                ["tasklist", "/FI", f"IMAGENAME eq {name}", "/FO", "CSV", "/NH"],
                capture_output=True,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                timeout=5,
            )
        except (OSError, subprocess.SubprocessError):
            return False
        output = result.stdout.decode("mbcs", errors="ignore")
        for line in output.splitlines():
            fields = [field.strip('"') for field in line.split('","')]
            if fields and fields[0].lower() == name.lower():
                return True
        return False

    @staticmethod
    def _close_process(name: str, timeout: float = 6.0) -> bool:
        def close(force: bool) -> None:
            command = ["taskkill", "/IM", name, "/T"]
            if force:
                command.append("/F")
            try:
                subprocess.run(
                    command,
                    capture_output=True,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                    timeout=10,
                )
            except (OSError, subprocess.SubprocessError):
                pass

        close(False)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if not ProxyPilot._is_process_running(name):
                return True
            time.sleep(0.25)
        close(True)
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if not ProxyPilot._is_process_running(name):
                return True
            time.sleep(0.25)
        return not ProxyPilot._is_process_running(name)

    def _test_proxy(self) -> None:
        try:
            proxy_url = self._effective_proxy_url()
            test_url = self._validated_test_url()
        except ValueError as exc:
            messagebox.showerror(APP_NAME, str(exc))
            return
        self.status_var.set(self.t("msg_testing_proxy"))
        threading.Thread(
            target=self._test_proxy_worker,
            args=(proxy_url, test_url),
            daemon=True,
        ).start()

    def _test_proxy_worker(self, proxy: str, test_url: str) -> None:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy, "https": proxy})
        )
        host = urllib.parse.urlsplit(test_url).hostname or test_url
        try:
            with opener.open(test_url, timeout=12) as response:
                status = response.status
            text = self.t("msg_proxy_reached", host=host, status=status)
        except urllib.error.HTTPError as exc:
            if exc.code == 407:
                text = self.t("msg_proxy_auth_required")
            else:
                text = self.t("msg_proxy_reached", host=host, status=exc.code)
        except Exception as exc:  # Network errors vary by Windows/Python version.
            text = self.t("msg_proxy_test_failed", error=exc)
        self.test_events.put(text)

    def _tray_tooltip(self) -> str:
        state_text = self.t(f"state_{self.tunnel_status}")
        prof = self.current_profile.get().strip()
        extra = ""
        if self.last_exit_info is not None and getattr(self.last_exit_info, "country_code", ""):
            extra = f" [{self.last_exit_info.country_code}]"
        if prof:
            return f"{APP_NAME} - {state_text} ({prof}){extra}"[:127]
        return f"{APP_NAME} - {state_text}{extra}"[:127]

    def _sync_tray(self) -> None:
        if self.tray is not None:
            self.tray.update_status(self.tunnel_status, self._tray_tooltip())

    def _build_tray_menu(self) -> list[dict]:
        is_connected = self.tunnel_status == "connected" or self._tunnel_is_running()
        proxy_active = self._system_proxy_is_enabled() or self._tun_is_running()
        state_label = f"{APP_NAME}: {self.t(f'state_{self.tunnel_status}')}"
        if self.last_exit_info is not None and getattr(self.last_exit_info, "country_code", ""):
            state_label += f" ({self.last_exit_info.country_code})"
        return [
            {
                "label": self.t("tray_show"),
                "default": True,
                "callback": lambda: self.after(0, self._show_from_tray),
            },
            {"separator": True},
            {"label": state_label, "enabled": False},
            {
                "label": self.t("tray_disconnect") if is_connected else self.t("tray_connect"),
                "callback": lambda: self.after(
                    0, self._stop_tunnel if is_connected else self._start_tunnel
                ),
            },
            {
                "label": self.t("tray_restore_proxy") if proxy_active else self.t("tray_enable_proxy"),
                "callback": lambda: self.after(
                    0, self._disable_proxy_mode if proxy_active else self._enable_system_proxy
                ),
            },
            {
                "label": self.t("tray_check_exit"),
                "callback": lambda: self.after(0, self._check_exit_ip),
            },
            {"separator": True},
            {
                "label": self.t("tray_exit"),
                "callback": lambda: self.after(0, self._exit_completely),
            },
        ]

    def _start_tray(self) -> None:
        if not self._enable_tray or self.tray is not None:
            return
        tray = SystemTrayController(
            on_show=lambda: self.after(0, self._show_from_tray),
            get_menu_items=self._build_tray_menu,
            initial_state=self.tunnel_status,
            initial_tooltip=self._tray_tooltip(),
        )
        if tray.start():
            self.tray = tray

    def _stop_tray(self) -> None:
        if self.tray is not None:
            try:
                self.tray.stop()
            finally:
                self.tray = None

    def _minimize_to_tray(self, show_balloon: bool = True) -> None:
        if self.tray is None:
            self._start_tray()
        if self.tray is None or not self.tray.is_registered:
            self.iconify()
            return
        self._hidden_to_tray = True
        self.withdraw()
        self._sync_tray()
        self.status_var.set(self.t("msg_minimized_to_tray"))
        if show_balloon and not self._tray_balloon_shown:
            self._tray_balloon_shown = True
            self.tray.show_balloon(
                self.t("tray_minimized_title"),
                self.t("tray_minimized_msg"),
            )

    def _show_from_tray(self) -> None:
        self._hidden_to_tray = False
        try:
            self.deiconify()
            self.state("normal")
            self.lift()
            self.focus_force()
        except tk.TclError:
            pass

    def _on_close(self) -> None:
        if self.close_to_tray_var.get() and self.tray is not None:
            self._minimize_to_tray(show_balloon=True)
            return
        self._exit_completely()

    def destroy(self) -> None:
        stop_evt = self.__dict__.get("_batch_test_stop")
        if stop_evt is not None:
            stop_evt.set()
        self._stop_tray()
        super().destroy()

    def _exit_completely(self) -> None:
        stop_evt = self.__dict__.get("_batch_test_stop")
        if stop_evt is not None:
            stop_evt.set()
        self._stop_tray()
        if self._system_proxy_is_enabled() or self._tun_is_running():
            self._restore_system_proxy(show_message=False, restart_core=False)
        if self.main_session is not None:
            self.main_session.stop()
            self.main_session = None
        for session in self.bound_sessions.values():
            session.stop()
        self.bound_sessions.clear()
        self._stop_pac_server()
        self._clear_firewall_guard()
        self._firewall_worker.shutdown(wait=True)
        _, _, detail, _ = self._firewall_future.result()
        if detail:
            logging.warning("ProxyPilot firewall cleanup: %s", detail)
        if self._instance_guard is not None:
            self._instance_guard.release()
            self._instance_guard = None
        self.destroy()


def _spawn_app_process(
    *,
    path: str,
    raw_args: str,
    proxy_url: str,
    strict_mode: bool = True,
    chromium_isolation: bool = False,
    set_all_proxy: bool = False,
) -> subprocess.Popen:
    args = shlex.split(raw_args, posix=False)
    if chromium_isolation and Path(path).suffix.lower() == ".exe":
        args = build_chromium_isolation_args(proxy_url, args)
    env = build_isolated_env(
        os.environ,
        proxy_url,
        strict_mode=strict_mode,
        set_all_proxy=set_all_proxy,
    )
    command, creationflags, cwd = build_launch_command(path, args)
    popen_kwargs: dict = {
        "cwd": cwd,
        "env": env,
        "creationflags": creationflags,
    }
    if Path(path).suffix.lower() not in (".cmd", ".bat"):
        popen_kwargs["creationflags"] = creationflags | getattr(
            subprocess, "CREATE_NEW_PROCESS_GROUP", 0
        )
        popen_kwargs["stdin"] = subprocess.DEVNULL
        popen_kwargs["stdout"] = subprocess.DEVNULL
        popen_kwargs["stderr"] = subprocess.DEVNULL
    if is_codex_app_path(path):
        # Activate the registered MSIX package while keeping argv, cwd, the
        # isolated environment and the real child handle on the same Popen.
        local = os.environ.get("LOCALAPPDATA")
        if not local:
            raise OSError("LOCALAPPDATA is missing. Cannot locate the ChatGPT app execution alias.")
        alias = (Path(local) / "Microsoft" / "WindowsApps"
                 / "OpenAI.Codex_2p2nqsd0c76g0" / "chatgpt-desktop.exe")
        if not alias.is_file():
            raise FileNotFoundError(
                f"Enable the ChatGPT app execution alias in Windows Settings: {alias}"
            )
        popen_kwargs["executable"] = str(alias)
    return subprocess.Popen(command, **popen_kwargs)


def build_shortcut_spec(app_path: str, profile_name: str) -> tuple[str, str, str, str]:
    """Return (target_exe, arguments, working_dir, icon_location) for an isolated desktop shortcut."""
    app_name = Path(app_path).name
    cli_args = f'--launch --restart --profile "{profile_name}" --app "{app_name}"'
    if getattr(sys, "frozen", False):
        exe = sys.executable
        work_dir = str(Path(exe).parent)
        arguments = cli_args
    else:
        py_exe = Path(sys.executable)
        pyw = py_exe.with_name("pythonw.exe")
        exe = str(pyw if pyw.is_file() else py_exe)
        script_path = Path(__file__).resolve()
        work_dir = str(script_path.parent)
        arguments = f'"{script_path}" {cli_args}'
    icon_loc = f"{app_path},0"
    return exe, arguments, work_dir, icon_loc


def _cli_show_error(message: str) -> None:
    try:
        root = tk.Tk()
        root.withdraw()
        messagebox.showerror(APP_NAME, message, parent=root)
        root.destroy()
    except tk.TclError:
        print(message, file=sys.stderr)


def _start_headless_session_for_profile(
    profile_name: str, profile: dict, local_port: int
) -> ManagedSession:
    ctype = normalize_connection_type(str(profile.get("connection_type", "ssh")))
    if ctype == "ssh":
        host = str(profile.get("ssh_host", "")).strip()
        user = str(profile.get("ssh_user", "")).strip()
        remote_host = str(profile.get("remote_proxy_host", "127.0.0.1")).strip()
        ssh_port = validate_port(str(profile.get("ssh_port", "22")), "SSH port")
        remote_port = validate_port(str(profile.get("remote_proxy_port", "7890")), "Remote port")
        auth_mode = normalize_auth_mode(str(profile.get("auth_mode", "key")))
        if auth_mode == "password":
            enc = str(profile.get("ssh_password_enc", ""))
            pw = unprotect_secret(enc) if is_protected_secret(enc) else enc
            if not pw:
                raise ValueError("No saved SSH password for headless launch.")
            q: queue.Queue = queue.Queue()
            pt = PasswordSshTunnel(
                host=host,
                ssh_port=ssh_port,
                username=user,
                password=pw,
                local_port=local_port,
                remote_host=remote_host,
                remote_port=remote_port,
                event_queue=q,
            )
            session = ManagedSession(
                profile_name=profile_name,
                connection_type="ssh",
                local_port=local_port,
                server_host=host,
                password_tunnel=pt,
                event_queue=q,
            )
            pt.start()
            return session
        ssh = shutil.which("ssh")
        if not ssh:
            raise ValueError("ssh.exe was not found in PATH.")
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        log_handle = open(CONFIG_DIR / f"ssh-{_safe_slug(profile_name)}.log", "a", encoding="utf-8")
        proc = subprocess.Popen(
            [
                ssh, "-N", "-p", str(ssh_port),
                "-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes",
                "-o", "ServerAliveInterval=30", "-o", "ServerAliveCountMax=3",
                "-L", f"127.0.0.1:{local_port}:{remote_host}:{remote_port}",
                f"{user}@{host}",
            ],
            stdin=subprocess.DEVNULL,
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        register_managed_process(proc)
        return ManagedSession(
            profile_name=profile_name,
            connection_type="ssh",
            local_port=local_port,
            server_host=host,
            process=proc,
            log_handle=log_handle,
        )

    node_raw = dict(profile.get("proxy_node") or {})
    enc_pw = str(profile.get("proxy_password_enc", ""))
    if enc_pw and not node_raw.get("password"):
        node_raw["password"] = unprotect_secret(enc_pw) if is_protected_secret(enc_pw) else enc_pw
    node = normalize_proxy_node(node_raw, ctype)
    if ctype == "mieru" and node["port_range"]:
        server_port = 0
    else:
        server_port = validate_port(str(node["port"]), "Server port")
    if ctype in BRIDGE_PROTOCOL_TYPES:
        bridge = LocalProxyBridge(
            local_port=local_port,
            upstream_type=ctype,
            upstream_host=node["server"],
            upstream_port=server_port,
            username=node["username"],
            password=node["password"],
            tls=bool(node["tls"]),
            sni=node["sni"],
            skip_cert_verify=bool(node["skip_cert_verify"]),
        )
        session = ManagedSession(
            profile_name=profile_name,
            connection_type=ctype,
            local_port=local_port,
            server_host=node["server"],
            bridge=bridge,
        )
        bridge.start()
        return session

    core = find_mihomo_core("")
    if not core:
        raise ValueError("mihomo.exe was not found.")
    proxy_entry = build_mihomo_proxy_dict(f"ProxyPilot-{_safe_slug(profile_name)}", ctype, node=node)
    cfg_file = CONFIG_DIR / f"mihomo-core-{_safe_slug(profile_name)}.yaml"
    log_file = CONFIG_DIR / f"mihomo-core-{_safe_slug(profile_name)}.log"
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    sub_yaml = find_local_clash_profile_yaml()
    sub_dns: list[str] = []
    if sub_yaml is not None and sub_yaml.is_file():
        try:
            sub_dns = extract_clash_proxy_server_nameservers(
                sub_yaml.read_text(encoding="utf-8", errors="replace")
            )
        except OSError:
            pass
    cfg_file.write_text(
        build_mihomo_core_config(local_port, proxy_entry, extra_proxy_dns=sub_dns),
        encoding="utf-8",
    )
    log_handle = open(log_file, "a", encoding="utf-8")
    proc = subprocess.Popen(
        [core, "-d", str(CONFIG_DIR), "-f", str(cfg_file)],
        stdin=subprocess.DEVNULL,
        stdout=log_handle,
        stderr=subprocess.STDOUT,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    register_managed_process(proc)
    return ManagedSession(
        profile_name=profile_name,
        connection_type=ctype,
        local_port=local_port,
        server_host=node["server"],
        process=proc,
        log_handle=log_handle,
        is_mihomo_core=True,
    )


def run_cli_launch(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--launch", "-l", action="store_true")
    parser.add_argument("--restart", "-r", action="store_true")
    parser.add_argument("--profile", default="")
    parser.add_argument("--app", default="")
    ns, _ = parser.parse_known_args(argv)
    if not ns.launch:
        return -1

    try:
        settings = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        _cli_show_error(f"Could not read profiles: {exc}")
        return 1

    profiles = settings.get("profiles", {})
    if not profiles:
        _cli_show_error("No saved profiles found in ProxyPilot.")
        return 1
    prof_name = ns.profile or ("Default" if "Default" in profiles else sorted(profiles)[0])
    profile = profiles.get(prof_name)
    if not isinstance(profile, dict):
        _cli_show_error(f"Profile '{prof_name}' was not found.")
        return 1

    raw_apps = [normalize_app_entry(a) for a in (profile.get("apps") or [])]
    apps = [a for a in raw_apps if a is not None]
    if ns.app:
        target_low = ns.app.strip().lower()
        apps = [
            a
            for a in apps
            if a["path"].lower() == target_low or Path(a["path"]).name.lower() == target_low
        ]
    if not apps:
        _cli_show_error("No matching application found in profile.")
        return 1

    owned_sessions: list[ManagedSession] = []
    spawned_procs: list[subprocess.Popen] = []
    try:
        for app in apps:
            path = app["path"]
            if not Path(path).is_file():
                _cli_show_error(f"Executable not found: {path}")
                continue
            target_prof_name = str(app.get("profile", "")).strip() or prof_name
            target_prof = profiles.get(target_prof_name, profile)
            local_port = validate_port(
                str(target_prof.get("local_proxy_port", "17890")), "Local port"
            )
            if not ProxyPilot._is_local_port_open(local_port):
                sess = _start_headless_session_for_profile(target_prof_name, target_prof, local_port)
                owned_sessions.append(sess)
                deadline = time.monotonic() + 10.0
                while time.monotonic() < deadline and not ProxyPilot._is_local_port_open(local_port):
                    if not sess.is_running():
                        raise RuntimeError(f"Failed to start proxy for profile '{target_prof_name}'.")
                    time.sleep(0.15)
                if not ProxyPilot._is_local_port_open(local_port):
                    raise RuntimeError(f"Timed out waiting for 127.0.0.1:{local_port}.")

            proxy_url = f"http://127.0.0.1:{local_port}"
            exp_ip = str(app.get("expected_exit_ip") or target_prof.get("expected_exit_ip") or "").strip()
            exp_country = str(
                app.get("expected_country") or target_prof.get("expected_country") or ""
            ).strip().upper()
            if exp_ip or exp_country:
                info = probe_exit_info(proxy_url, timeout=8.0)
                ok, reasons = verify_exit_consistency(
                    info, expected_ip=exp_ip, expected_country=exp_country
                )
                if not ok and app.get("block_on_mismatch", True):
                    raise RuntimeError(f"Exit check failed for {Path(path).name}: {'; '.join(reasons)}")

            if ns.restart and ProxyPilot._is_process_running(Path(path).name):
                ProxyPilot._close_app_and_companions(path)

            proc = _spawn_app_process(
                path=path,
                raw_args=app["args"],
                proxy_url=proxy_url,
                strict_mode=bool(app.get("strict_mode", True)),
                chromium_isolation=bool(app.get("chromium_isolation")),
                set_all_proxy=False,
            )
            spawned_procs.append(proc)

        if owned_sessions and spawned_procs:
            for proc in spawned_procs:
                proc.wait()
        return 0
    except Exception as exc:
        _cli_show_error(str(exc))
        return 1
    finally:
        for sess in owned_sessions:
            sess.stop()


def main() -> None:
    cli_rc = run_cli_launch(sys.argv[1:])
    if cli_rc >= 0:
        raise SystemExit(cli_rc)
    start_minimized = any(arg in ("--minimized", "--background", "-m") for arg in sys.argv[1:])
    if "--fw-restart-from" in sys.argv and is_windows_admin():
        index = sys.argv.index("--fw-restart-from")
        if index + 1 < len(sys.argv) and sys.argv[index + 1].isdecimal():
            kernel = ctypes.windll.kernel32
            kernel.OpenProcess.restype = ctypes.c_void_p
            parent = kernel.OpenProcess(0x00100000, False, int(sys.argv[index + 1]))
            if parent:
                try:
                    if kernel.WaitForSingleObject(ctypes.c_void_p(parent), 30000) != 0:
                        raise SystemExit(1)
                finally:
                    kernel.CloseHandle(ctypes.c_void_p(parent))
    guard = SingleInstanceGuard()
    if not guard.acquire():
        raise SystemExit(0)
    app = ProxyPilot(instance_guard=guard, start_minimized=start_minimized)
    guard.start_listener(lambda: app.after(0, app._show_from_tray))
    try:
        app.mainloop()
    finally:
        app._stop_tray()
        guard.release()


if __name__ == "__main__":
    main()
