"""App-specialized proxy isolation, Chromium anti-leak launch flags, and exit-IP consistency checks."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

CHROMIUM_APP_NAMES = {
    "chatgpt.exe",
    "codex.exe",
    "claude.exe",
    "antigravity.exe",
    "cursor.exe",
    "code.exe",
    "chrome.exe",
    "msedge.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
    "electron.exe",
}

COMPANION_PROCESSES = {
    "antigravity.exe": ("language_server.exe", "language_server_windows_x64.exe"),
    "chatgpt.exe": ("Codex.exe", "codex.exe"),
}


@dataclass(frozen=True)
class ExitInfo:
    ip: str
    country: str = ""
    region: str = ""
    city: str = ""
    org: str = ""
    source: str = ""
    checked_at: float = 0.0

    def summary(self) -> str:
        geo_parts = [p for p in (self.country, self.region, self.city) if p]
        geo = "/".join(geo_parts)
        if geo and self.org:
            return f"{self.ip} ({geo} · {self.org})"
        if geo:
            return f"{self.ip} ({geo})"
        return self.ip


@dataclass(frozen=True)
class Ipv6Status:
    local_global_addrs: tuple[str, ...] = ()
    direct_reachable: bool = False
    direct_ip: str = ""
    proxy_reachable: bool = False
    proxy_ip: str = ""
    proxy_country: str = ""

    @property
    def has_direct_leak(self) -> bool:
        return self.direct_reachable

    def summary(self) -> str:
        if self.direct_reachable:
            direct_part = f"DIRECT LEAK ({self.direct_ip or 'reachable'})"
        elif self.local_global_addrs:
            direct_part = f"direct blocked (local addr: {self.local_global_addrs[0]})"
        else:
            direct_part = "direct blocked/none"

        if self.proxy_reachable:
            geo = f" {self.proxy_country}" if self.proxy_country else ""
            proxy_part = f"proxy={self.proxy_ip}{geo}"
        else:
            proxy_part = "proxy=IPv4-only"
        return f"IPv6: {direct_part} | {proxy_part}"


GOOGLE_RESTRICTED_REGIONS = frozenset({"CN", "HK", "MO", "RU", "BY", "IR", "KP", "SY", "CU"})

_GOOGLE_CCTLD_MAP = {
    "google.com": "US",
    "google.com.hk": "HK",
    "google.cn": "CN",
    "google.co.jp": "JP",
    "google.com.tw": "TW",
    "google.com.sg": "SG",
    "google.co.kr": "KR",
    "google.co.uk": "GB",
    "google.de": "DE",
    "google.fr": "FR",
    "google.ca": "CA",
    "google.com.au": "AU",
    "google.nl": "NL",
    "google.ch": "CH",
    "google.co.in": "IN",
    "google.com.br": "BR",
    "google.ru": "RU",
}


@dataclass(frozen=True)
class GoogleGeoInfo:
    youtube_gl: str = ""
    search_region: str = ""
    search_host: str = ""
    gemini_available: bool | None = None
    oauth2_ok: bool | None = None
    latency_ms: int = 0
    error: str = ""

    @property
    def detected_regions(self) -> tuple[str, ...]:
        regions: list[str] = []
        for code in (self.youtube_gl, self.search_region):
            c = code.strip().upper()
            if c and c not in regions:
                regions.append(c)
        return tuple(regions)

    @property
    def primary_country(self) -> str:
        # Prefer YouTube INNERTUBE_CONTEXT_GL (direct server GeoIP); fall back to Search ccTLD.
        if self.youtube_gl:
            return self.youtube_gl.upper()
        return self.search_region.upper()

    @property
    def has_restricted_region(self) -> bool:
        return any(r in GOOGLE_RESTRICTED_REGIONS for r in self.detected_regions)

    def summary(self) -> str:
        if self.error and not self.detected_regions and self.oauth2_ok is None:
            return f"Google: check failed ({self.error})"
        parts: list[str] = []
        if self.youtube_gl:
            parts.append(f"YT={self.youtube_gl}")
        if self.search_region:
            host_note = f"({self.search_host})" if self.search_host and self.search_host != "www.google.com" else ""
            parts.append(f"Search={self.search_region}{host_note}")
        if self.gemini_available is True:
            parts.append("Gemini=OK")
        elif self.gemini_available is False:
            parts.append("Gemini=BLOCKED")
        if self.oauth2_ok is True:
            parts.append("OAuth2=OK")
        elif self.oauth2_ok is False:
            parts.append("OAuth2=FAIL")
        if self.latency_ms > 0:
            parts.append(f"{self.latency_ms}ms")
        flag = " [RESTRICTED]" if self.has_restricted_region else ""
        body = " · ".join(parts) if parts else "unreachable"
        return f"Google: {body}{flag}"


@dataclass(frozen=True)
class FullExitReport:
    exit_info: ExitInfo
    ipv6: Ipv6Status
    google: GoogleGeoInfo


def is_chromium_app(path: str) -> bool:
    name = Path(str(path or "")).name.lower()
    return name in CHROMIUM_APP_NAMES


def normalize_app_entry(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    path = str(raw.get("path", "")).strip()
    if not path:
        return None
    chromium_default = is_chromium_app(path)
    return {
        "path": path,
        "args": str(raw.get("args", "")),
        "profile": str(raw.get("profile", "")).strip(),
        "strict_mode": bool(raw.get("strict_mode", True)),
        "chromium_isolation": bool(raw.get("chromium_isolation", chromium_default)),
        "expected_exit_ip": str(raw.get("expected_exit_ip", "")).strip(),
        "expected_country": str(raw.get("expected_country", "")).strip().upper(),
        "block_on_mismatch": bool(raw.get("block_on_mismatch", True)),
    }


def expand_app_process_names(app_path: str) -> list[str]:
    name = Path(str(app_path or "")).name
    if not name or not name.lower().endswith(".exe"):
        return []
    result = [name]
    seen = {name.lower()}
    for extra in COMPANION_PROCESSES.get(name.lower(), ()):
        if extra.lower() not in seen:
            seen.add(extra.lower())
            result.append(extra)
    return result


def build_chromium_isolation_args(proxy_url: str, existing_args: list[str]) -> list[str]:
    """Append anti-leak Chromium/Electron flags without overwriting user-supplied flags."""
    existing_prefixes = {
        arg.split("=", 1)[0].strip().lower()
        for arg in existing_args
        if arg.strip().startswith("--")
    }
    candidates = [
        ("--proxy-server", f"--proxy-server={proxy_url}"),
        ("--proxy-bypass-list", "--proxy-bypass-list=localhost;127.0.0.1;[::1];::1"),
        (
            "--host-resolver-rules",
            "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE localhost , EXCLUDE 127.0.0.1 , EXCLUDE ::1",
        ),
        ("--disable-quic", "--disable-quic"),
        (
            "--force-webrtc-ip-handling-policy",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        ),
    ]
    merged = list(existing_args)
    for prefix, full_flag in candidates:
        if prefix not in existing_prefixes:
            merged.append(full_flag)
    return merged


def strip_pyinstaller_env(base_env: Mapping[str, str], *, meipass: str | None = None) -> dict[str, str]:
    """Remove PyInstaller _MEI* temp directories and runtime vars before spawning child apps.

    Prevents launched desktop apps (e.g. Electron/Chrome/ChatGPT) from loading
    VCRUNTIME140.dll from ProxyPilot's temporary _MEI folder, which would block
    PyInstaller cleanup on exit ("Failed to remove temporary directory").
    """
    env = dict(base_env)
    for pyi_key in ("_MEIPASS2", "TCL_LIBRARY", "TK_LIBRARY", "PYTHONHOME", "PYTHONPATH"):
        env.pop(pyi_key, None)

    active_mei = meipass if meipass is not None else str(getattr(sys, "_MEIPASS", "") or "")
    norm_mei = os.path.normcase(os.path.normpath(active_mei)) if active_mei else ""

    def _is_mei_entry(entry: str) -> bool:
        cleaned = entry.strip().strip('"')
        if not cleaned:
            return False
        norm = os.path.normcase(os.path.normpath(cleaned))
        if norm_mei and (norm == norm_mei or norm.startswith(norm_mei + os.sep)):
            return True
        parts = [p.lower() for p in norm.replace("/", os.sep).split(os.sep) if p]
        return any(p.startswith("_mei") and len(p) >= 8 for p in parts)

    for key in list(env.keys()):
        if key.upper() == "PATH":
            entries = env[key].split(os.pathsep)
            filtered = [e for e in entries if not _is_mei_entry(e)]
            env[key] = os.pathsep.join(filtered)
    return env


def build_isolated_env(
    base_env: Mapping[str, str],
    proxy_url: str,
    *,
    strict_mode: bool = True,
    set_all_proxy: bool = False,
) -> dict[str, str]:
    env = strip_pyinstaller_env(base_env)
    for stale_key in ("ALL_PROXY", "all_proxy", "SOCKS_PROXY", "socks_proxy"):
        env.pop(stale_key, None)
    env.update(
        {
            "HTTP_PROXY": proxy_url,
            "HTTPS_PROXY": proxy_url,
            "http_proxy": proxy_url,
            "https_proxy": proxy_url,
            "NO_PROXY": "localhost,127.0.0.1,::1",
            "no_proxy": "localhost,127.0.0.1,::1",
            "NODE_USE_ENV_PROXY": "1",
            "ELECTRON_NO_ATTACH_CONSOLE": "1",
            "npm_config_proxy": proxy_url,
            "npm_config_https_proxy": proxy_url,
        }
    )
    if set_all_proxy:
        env["ALL_PROXY"] = proxy_url
        env["all_proxy"] = proxy_url
    if strict_mode:
        env["FTP_PROXY"] = proxy_url
        env["ftp_proxy"] = proxy_url
    return env


def allocate_free_local_port(preferred: int, reserved: set[int]) -> int:
    if preferred not in reserved and _can_bind_localhost(preferred):
        return preferred
    for candidate in range(max(17892, preferred + 1), 18200):
        if candidate not in reserved and _can_bind_localhost(candidate):
            return candidate
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _can_bind_localhost(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


_PROBE_ENDPOINTS = (
    ("ipinfo.io", "https://ipinfo.io/json"),
    ("ip.sb", "https://api.ip.sb/geoip"),
    ("ipapi.co", "https://ipapi.co/json/"),
    ("ipify", "https://api.ipify.org?format=json"),
)


def parse_exit_probe_payload(source: str, payload: dict[str, Any]) -> ExitInfo | None:
    ip = str(payload.get("ip") or payload.get("query") or "").strip()
    if not ip:
        return None
    country = str(
        payload.get("country_code") or payload.get("countryCode") or payload.get("country") or ""
    ).strip()
    if len(country) > 3 and source == "ip.sb":
        country = str(payload.get("country_code") or "").strip()
    region = str(payload.get("region") or payload.get("regionName") or "").strip()
    city = str(payload.get("city") or "").strip()
    org = str(payload.get("org") or payload.get("organization") or payload.get("isp") or "").strip()
    return ExitInfo(
        ip=ip,
        country=country.upper(),
        region=region,
        city=city,
        org=org,
        source=source,
        checked_at=time.time(),
    )


def probe_exit_info(proxy_url: str, timeout: float = 8.0) -> ExitInfo:
    """Query the public exit IP and geolocation exclusively through proxy_url."""
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
    )
    last_error: Exception | None = None
    for source, url in _PROBE_ENDPOINTS:
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "ProxyPilot/2.0",
                "Accept": "application/json",
            },
        )
        try:
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
            data = json.loads(raw)
            if isinstance(data, dict):
                info = parse_exit_probe_payload(source, data)
                if info is not None:
                    return info
        except (OSError, urllib.error.URLError, json.JSONDecodeError, ValueError) as exc:
            last_error = exc
            continue
    raise RuntimeError(f"Could not determine exit IP via {proxy_url}: {last_error}")


def verify_exit_consistency(
    actual: ExitInfo,
    *,
    expected_ip: str = "",
    expected_country: str = "",
    ipv6_status: Ipv6Status | None = None,
    google_geo: GoogleGeoInfo | None = None,
) -> tuple[bool, list[str]]:
    mismatches: list[str] = []
    exp_ip = expected_ip.strip()
    exp_country = expected_country.strip().upper()
    if exp_ip and actual.ip != exp_ip:
        mismatches.append(f"IP: expected {exp_ip}, got {actual.ip}")
    if exp_country:
        if not actual.country:
            mismatches.append(f"Country: expected {exp_country}, got unknown")
        elif actual.country.upper() != exp_country:
            mismatches.append(f"Country: expected {exp_country}, got {actual.country}")
        if (
            ipv6_status is not None
            and ipv6_status.proxy_reachable
            and ipv6_status.proxy_country
            and ipv6_status.proxy_country.upper() != exp_country
        ):
            mismatches.append(
                f"IPv6 Country: expected {exp_country}, got {ipv6_status.proxy_country.upper()}"
            )
        if google_geo is not None and google_geo.detected_regions:
            if any(r != exp_country for r in google_geo.detected_regions):
                mismatches.append(
                    f"Google Region: expected {exp_country}, got {'/'.join(google_geo.detected_regions)}"
                )
    if google_geo is not None:
        if google_geo.gemini_available is False:
            mismatches.append("Gemini: unavailable in current Google region")
        if google_geo.oauth2_ok is False:
            mismatches.append("Google OAuth2: unreachable/EOF")
    return (not mismatches), mismatches


_MIHOMO_TUN_V6_NET = ipaddress.IPv6Network("fdfe:dcba:9876::/48")


def is_global_ipv6(addr: str) -> bool:
    raw = str(addr or "").split("%", 1)[0].strip()
    if not raw:
        return False
    try:
        ip_obj = ipaddress.ip_address(raw)
    except ValueError:
        return False
    if ip_obj.version != 6:
        return False
    if ip_obj in _MIHOMO_TUN_V6_NET:
        return False
    return bool(
        ip_obj.is_global
        and not ip_obj.is_link_local
        and not ip_obj.is_loopback
        and not ip_obj.is_private
        and not ip_obj.is_multicast
    )


def detect_local_global_ipv6_addresses() -> list[str]:
    found: list[str] = []
    try:
        infos = socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET6)
    except OSError:
        infos = []
    for info in infos:
        addr = str(info[4][0]).split("%", 1)[0]
        if is_global_ipv6(addr) and addr not in found:
            found.append(addr)
    return found


_IPV6_PROXY_ENDPOINTS = (
    ("ip.sb", "https://api-ipv6.ip.sb/geoip"),
    ("ipify", "https://api6.ipify.org?format=json"),
    ("ident.me", "https://v6.ident.me"),
)
_IPV6_DIRECT_ENDPOINTS = (
    ("ipify", "https://api6.ipify.org?format=json"),
    ("ident.me", "https://v6.ident.me"),
)


def parse_ipv6_probe_response(raw_text: str) -> tuple[str, str]:
    """Parse JSON or plain-text IPv6 probe output into (ipv6, country_code). Returns ('', '') if invalid."""
    text = raw_text.strip()
    if not text:
        return "", ""
    ip_str = ""
    country = ""
    if text.startswith("{"):
        try:
            payload = json.loads(text)
            if isinstance(payload, dict):
                ip_str = str(payload.get("ip") or payload.get("query") or "").strip()
                country = str(
                    payload.get("country_code")
                    or payload.get("countryCode")
                    or payload.get("country")
                    or ""
                ).strip().upper()
                if len(country) > 3:
                    country = str(payload.get("country_code") or "").strip().upper()
        except (json.JSONDecodeError, ValueError):
            return "", ""
    else:
        ip_str = text.splitlines()[0].strip()

    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return "", ""
    if ip_obj.version != 6:
        return "", ""
    return str(ip_obj), country


def _probe_ipv6_via_opener(
    opener: urllib.request.OpenerDirector,
    endpoints: tuple[tuple[str, str], ...],
    timeout: float,
) -> tuple[bool, str, str]:
    for _source, url in endpoints:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "ProxyPilot/2.0", "Accept": "application/json,text/plain"},
        )
        try:
            with opener.open(req, timeout=timeout) as resp:
                body = resp.read(4096).decode("utf-8", errors="replace")
            ip_str, country = parse_ipv6_probe_response(body)
            if ip_str:
                return True, ip_str, country
        except (OSError, urllib.error.URLError, ValueError):
            continue
    return False, "", ""


def probe_ipv6_status(proxy_url: str | None = None, timeout: float = 3.5) -> Ipv6Status:
    """Detect local global IPv6 addresses, direct IPv6 leak reachability, and proxy IPv6 exit."""
    local_addrs = tuple(detect_local_global_ipv6_addresses())
    direct_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    with ThreadPoolExecutor(max_workers=2) as pool:
        direct_fut = pool.submit(
            _probe_ipv6_via_opener, direct_opener, _IPV6_DIRECT_ENDPOINTS, timeout
        )
        proxy_fut = None
        if proxy_url:
            proxy_opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
            )
            proxy_fut = pool.submit(
                _probe_ipv6_via_opener, proxy_opener, _IPV6_PROXY_ENDPOINTS, timeout
            )
        direct_ok, direct_ip, _ = direct_fut.result()
        proxy_ok, proxy_ip, proxy_country = proxy_fut.result() if proxy_fut else (False, "", "")

    return Ipv6Status(
        local_global_addrs=local_addrs,
        direct_reachable=direct_ok,
        direct_ip=direct_ip,
        proxy_reachable=proxy_ok,
        proxy_ip=proxy_ip,
        proxy_country=proxy_country,
    )


_BROWSER_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept-Language": "en-US,en;q=0.9",
}


def parse_youtube_gl(html_text: str) -> str:
    """Extract Google's server-side GeoIP country code from YouTube HTML."""
    for pattern in (
        r'"INNERTUBE_CONTEXT_GL"\s*:\s*"([A-Z]{2})"',
        r'"gl"\s*:\s*"([A-Z]{2})"',
    ):
        match = re.search(pattern, html_text)
        if match:
            return match.group(1).upper()
    return ""


def parse_google_search_region(final_url: str, html_text: str = "") -> tuple[str, str]:
    """Infer Google Search region code and final host from redirect URL or page markers."""
    host = (urllib.parse.urlsplit(final_url).hostname or "").lower()
    bare = host[4:] if host.startswith("www.") else host
    region = _GOOGLE_CCTLD_MAP.get(bare, "")
    if not region and bare.startswith("google."):
        parts = bare.split(".")
        if len(parts[-1]) == 2 and parts[-1].isalpha():
            region = "GB" if parts[-1] == "uk" else parts[-1].upper()
    if not region and html_text:
        match = re.search(r'"gl"\s*:\s*"([A-Z]{2})"', html_text)
        if match:
            region = match.group(1).upper()
    return region, host


def _google_fetch(
    opener: urllib.request.OpenerDirector,
    url: str,
    timeout: float,
    max_bytes: int = 220000,
) -> tuple[int, str, str]:
    req = urllib.request.Request(url, headers=_BROWSER_HEADERS)
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(max_bytes).decode("utf-8", errors="ignore") if max_bytes > 0 else ""
            return int(resp.status), str(resp.geturl()), body
    except urllib.error.HTTPError as exc:
        return int(exc.code), str(exc.geturl()), ""


def probe_google_geo(proxy_url: str, timeout: float = 8.0) -> GoogleGeoInfo:
    """Verify Google's own GeoIP region, Gemini availability, and OAuth2 reachability through proxy_url."""
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
    )

    def check_youtube() -> str:
        try:
            _st, _url, body = _google_fetch(opener, "https://www.youtube.com/premium", timeout)
            return parse_youtube_gl(body)
        except Exception:
            return ""

    def check_search() -> tuple[str, str]:
        try:
            _st, final_url, body = _google_fetch(opener, "https://www.google.com/?hl=en", timeout, 120000)
            return parse_google_search_region(final_url, body)
        except Exception:
            return "", ""

    def check_gemini() -> bool | None:
        try:
            st, final_url, body = _google_fetch(opener, "https://gemini.google.com/", timeout, 120000)
            if st < 200 or st >= 500:
                return False
            low_url = final_url.lower()
            low_body = body.lower()
            blocked_markers = (
                "unavailable",
                "not available in your country",
                "isn't currently supported in your country",
                "is not currently supported in your country",
            )
            if any(marker in low_url or marker in low_body for marker in blocked_markers):
                return False
            return True
        except Exception:
            return None

    def check_oauth2() -> tuple[bool, int, str]:
        t0 = time.monotonic()
        try:
            st, _url, _body = _google_fetch(opener, "https://oauth2.googleapis.com/token", timeout, 0)
            elapsed = int((time.monotonic() - t0) * 1000)
            # 400/404/405 proves TLS + HTTP reached Google OAuth2 without EOF/reset
            return (200 <= st < 500), elapsed, ""
        except Exception as exc:
            elapsed = int((time.monotonic() - t0) * 1000)
            return False, elapsed, str(exc)

    with ThreadPoolExecutor(max_workers=4) as pool:
        f_yt = pool.submit(check_youtube)
        f_search = pool.submit(check_search)
        f_gemini = pool.submit(check_gemini)
        f_oauth = pool.submit(check_oauth2)

        yt_gl = f_yt.result()
        search_region, search_host = f_search.result()
        gemini_ok = f_gemini.result()
        oauth_ok, latency_ms, oauth_err = f_oauth.result()

    return GoogleGeoInfo(
        youtube_gl=yt_gl,
        search_region=search_region,
        search_host=search_host,
        gemini_available=gemini_ok,
        oauth2_ok=oauth_ok,
        latency_ms=latency_ms,
        error=oauth_err if not oauth_ok else "",
    )


def probe_full_exit_report(proxy_url: str, timeout: float = 8.0) -> FullExitReport:
    """Concurrently probe IPv4 exit, IPv6 leak/exit, and Google GeoIP/Gemini/OAuth2."""
    with ThreadPoolExecutor(max_workers=3) as pool:
        f_exit = pool.submit(probe_exit_info, proxy_url, timeout)
        f_v6 = pool.submit(probe_ipv6_status, proxy_url, min(timeout, 3.5))
        f_google = pool.submit(probe_google_geo, proxy_url, timeout)

        exit_info = f_exit.result()
        v6_status = f_v6.result()
        google_geo = f_google.result()

    return FullExitReport(exit_info=exit_info, ipv6=v6_status, google=google_geo)


def detect_conflicting_tun_adapters() -> list[str]:
    """Return active non-ProxyPilot virtual TUN adapter names that can hijack app traffic."""
    script = (
        "Get-NetAdapter -ErrorAction SilentlyContinue | "
        "Where-Object { $_.Status -eq 'Up' -and "
        "($_.InterfaceDescription -match 'Meta Tunnel|Wintun|Clash|Mihomo|sing-box' -or "
        "$_.Name -match 'FlClash|Clash|Mihomo') -and "
        "$_.Name -ne 'ProxyPilot' } | "
        "ForEach-Object { \"$($_.Name) ($($_.InterfaceDescription))\" }"
    )
    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if result.returncode != 0:
        return []
    output = result.stdout.decode("mbcs", errors="ignore")
    return [line.strip() for line in output.splitlines() if line.strip()]

