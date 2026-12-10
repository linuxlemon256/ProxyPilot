"""Proxy protocol definitions, URI/Clash node parsing, local HTTP/SOCKS5 bridge, and Mihomo config builders."""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
import ctypes
import ipaddress
import json
import os
from pathlib import Path
import queue
import re
import secrets
import select
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

CONNECTION_TYPES = (
    "ssh",
    "http",
    "socks5",
    "vless",
    "vmess",
    "trojan",
    "ss",
    "hysteria2",
    "mieru",
    "anytls",
)
MIHOMO_PROTOCOL_TYPES = ("vless", "vmess", "trojan", "ss", "hysteria2", "mieru", "anytls")
BRIDGE_PROTOCOL_TYPES = ("http", "socks5")


def default_proxy_node() -> dict[str, Any]:
    return {
        "type": "vless",
        "name": "",
        "server": "",
        "port": "443",
        "port_range": "",
        "username": "",
        "password": "",
        "uuid": "",
        "alter_id": "0",
        "cipher": "auto",
        "tls": True,
        "security": "tls",
        "sni": "",
        "fingerprint": "chrome",
        "flow": "",
        "network": "tcp",
        "ws_path": "/",
        "ws_host": "",
        "grpc_service_name": "",
        "alpn": "",
        "reality_public_key": "",
        "reality_short_id": "",
        "obfs": "",
        "obfs_password": "",
        "transport": "TCP",
        "multiplexing": "MULTIPLEXING_LOW",
        "handshake_mode": "HANDSHAKE_STANDARD",
        "traffic_pattern": "",
        "skip_cert_verify": False,
        "plugin": "",
        "plugin_opts": {},
        "raw_mihomo": {},
    }


def normalize_connection_type(value: str | None) -> str:
    raw = (value or "ssh").strip().lower()
    aliases = {
        "https": "http",
        "socks": "socks5",
        "socks5h": "socks5",
        "shadowsocks": "ss",
        "hy2": "hysteria2",
    }
    raw = aliases.get(raw, raw)
    return raw if raw in CONNECTION_TYPES else "ssh"


def normalize_proxy_node(raw: dict[str, Any] | None, conn_type: str | None = None) -> dict[str, Any]:
    node = default_proxy_node()
    if isinstance(raw, dict):
        for key in node:
            if key in raw and raw[key] is not None:
                node[key] = raw[key]
    effective_type = normalize_connection_type(conn_type or str(node.get("type", "vless")))
    if effective_type == "ssh":
        effective_type = "vless"
    node["type"] = effective_type
    node["name"] = str(node.get("name", "")).strip()
    node["server"] = str(node.get("server", "")).strip()
    node["port"] = str(node.get("port", "")).strip() or _default_port_for_type(effective_type)
    node["port_range"] = str(node.get("port_range", "")).strip()
    node["username"] = str(node.get("username", "")).strip()
    node["password"] = str(node.get("password", ""))
    node["uuid"] = str(node.get("uuid", "")).strip()
    node["alter_id"] = str(node.get("alter_id", "0")).strip() or "0"
    default_cipher = "aes-256-gcm" if effective_type == "ss" else "auto"
    node["cipher"] = str(node.get("cipher", "")).strip() or default_cipher
    default_tls = effective_type in ("vless", "trojan", "hysteria2")
    raw_has_tls = isinstance(raw, dict) and "tls" in raw and raw["tls"] is not None
    raw_has_sec = isinstance(raw, dict) and bool(str(raw.get("security", "")).strip())
    node["tls"] = bool(raw["tls"]) if raw_has_tls else default_tls
    sec = str(raw.get("security", "")).strip().lower() if raw_has_sec else ""
    if sec not in ("", "none", "tls", "reality"):
        sec = "tls" if node["tls"] else "none"
    if not sec:
        if node.get("reality_public_key"):
            sec = "reality"
        elif node["tls"]:
            sec = "tls"
        else:
            sec = "none"
    node["security"] = sec
    if sec in ("tls", "reality"):
        node["tls"] = True
    elif sec == "none" and effective_type in ("vless", "vmess", "http", "socks5"):
        node["tls"] = False
    node["sni"] = str(node.get("sni", "")).strip()
    node["fingerprint"] = str(node.get("fingerprint", "")).strip()
    node["flow"] = str(node.get("flow", "")).strip()
    net = str(node.get("network", "tcp")).strip().lower() or "tcp"
    if net not in ("tcp", "ws", "grpc", "httpupgrade", "xhttp"):
        net = "tcp"
    node["network"] = net
    node["ws_path"] = str(node.get("ws_path", "/")).strip() or "/"
    node["ws_host"] = str(node.get("ws_host", "")).strip()
    node["grpc_service_name"] = str(node.get("grpc_service_name", "")).strip()
    alpn = node.get("alpn", "")
    if isinstance(alpn, (list, tuple)):
        node["alpn"] = ",".join(str(x).strip() for x in alpn if str(x).strip())
    else:
        node["alpn"] = str(alpn).strip()
    node["reality_public_key"] = str(node.get("reality_public_key", "")).strip()
    node["reality_short_id"] = str(node.get("reality_short_id", "")).strip()
    node["obfs"] = str(node.get("obfs", "")).strip()
    node["obfs_password"] = str(node.get("obfs_password", ""))
    transport = str(node.get("transport", "TCP")).strip().upper()
    node["transport"] = transport if transport in ("TCP", "UDP") else "TCP"
    mux = str(node.get("multiplexing", "MULTIPLEXING_LOW")).strip().upper()
    mux_aliases = {
        "OFF": "MULTIPLEXING_OFF",
        "LOW": "MULTIPLEXING_LOW",
        "MIDDLE": "MULTIPLEXING_MIDDLE",
        "HIGH": "MULTIPLEXING_HIGH",
    }
    mux = mux_aliases.get(mux, mux)
    if mux not in ("MULTIPLEXING_OFF", "MULTIPLEXING_LOW", "MULTIPLEXING_MIDDLE", "MULTIPLEXING_HIGH"):
        mux = "MULTIPLEXING_LOW"
    node["multiplexing"] = mux
    hs = str(node.get("handshake_mode", "HANDSHAKE_STANDARD")).strip().upper()
    hs_aliases = {
        "STANDARD": "HANDSHAKE_STANDARD",
        "NO_WAIT": "HANDSHAKE_NO_WAIT",
    }
    hs = hs_aliases.get(hs, hs)
    if hs not in ("HANDSHAKE_STANDARD", "HANDSHAKE_NO_WAIT"):
        hs = "HANDSHAKE_STANDARD"
    node["handshake_mode"] = hs
    node["traffic_pattern"] = str(node.get("traffic_pattern", "")).strip()
    node["skip_cert_verify"] = bool(node.get("skip_cert_verify", False))
    node["plugin"] = str(node.get("plugin", "")).strip()
    if not isinstance(node.get("plugin_opts"), dict):
        node["plugin_opts"] = {}
    return node


def _default_port_for_type(conn_type: str) -> str:
    return {
        "http": "8080",
        "socks5": "1080",
        "vless": "443",
        "vmess": "443",
        "trojan": "443",
        "ss": "8388",
        "hysteria2": "443",
        "mieru": "2999",
    }.get(conn_type, "443")


def _b64_decode_text(data: str) -> str:
    padded = data.strip().replace("-", "+").replace("_", "/")
    padded += "=" * (-len(padded) % 4)
    return base64.b64decode(padded).decode("utf-8", errors="replace")


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on", "tls")


def _split_host_port_netloc(netloc: str) -> tuple[str, int | None]:
    parsed = urllib.parse.urlsplit(f"//{netloc}")
    host = parsed.hostname or ""
    return host, parsed.port


def parse_proxy_input(text: str) -> dict[str, Any]:
    """Parse a proxy share URI (vless://, vmess://, trojan://, ss://, hy2://, http://, socks5://)
    or a Clash/Mihomo YAML/JSON proxy node block.
    Returns {"connection_type": str, "profile_name": str, "node": dict}.
    """
    raw = text.strip()
    if not raw:
        raise ValueError("Proxy link or node configuration is empty.")

    first_line = raw.splitlines()[0].strip()
    lower = first_line.lower()
    if "://" in first_line and not first_line.startswith(("{", "-", "proxies:", "name:", "type:")):
        if lower.startswith("vless://"):
            return _parse_vless_uri(first_line)
        if lower.startswith("vmess://"):
            return _parse_vmess_uri(first_line)
        if lower.startswith("trojan://"):
            return _parse_trojan_uri(first_line)
        if lower.startswith("ss://"):
            return _parse_ss_uri(first_line)
        if lower.startswith(("hy2://", "hysteria2://")):
            return _parse_hysteria2_uri(first_line)
        if lower.startswith(("mierus://", "mieru://")):
            return _parse_mieru_uri(first_line)
        if lower.startswith(("http://", "https://")):
            return _parse_http_uri(first_line)
        if lower.startswith(("socks5://", "socks5h://", "socks://")):
            return _parse_socks5_uri(first_line)
        raise ValueError("Unsupported proxy URI scheme.")

    return _parse_clash_node(raw)


def _parse_vless_uri(uri: str) -> dict[str, Any]:
    parsed = urllib.parse.urlsplit(uri)
    params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    get_p = lambda k, d="": (params.get(k) or [d])[0]

    uuid = urllib.parse.unquote(parsed.username or "")
    server = parsed.hostname or ""
    port = parsed.port or 443
    if not uuid or not server:
        raise ValueError("Invalid vless:// URI: missing UUID or server host.")

    security = (get_p("security", "none") or "none").lower()
    if security not in ("none", "tls", "reality"):
        security = "tls"
    network = (get_p("type", "tcp") or "tcp").lower()
    name = urllib.parse.unquote(parsed.fragment or "").strip() or f"VLESS-{server}"
    node = normalize_proxy_node(
        {
            "type": "vless",
            "name": name,
            "server": server,
            "port": str(port),
            "uuid": uuid,
            "network": network,
            "security": security,
            "tls": security in ("tls", "reality"),
            "flow": get_p("flow"),
            "sni": get_p("sni") or get_p("servername"),
            "fingerprint": get_p("fp") or "chrome",
            "reality_public_key": get_p("pbk"),
            "reality_short_id": get_p("sid"),
            "ws_path": urllib.parse.unquote(get_p("path", "/")) or "/",
            "ws_host": get_p("host"),
            "grpc_service_name": get_p("serviceName"),
            "alpn": urllib.parse.unquote(get_p("alpn")),
            "skip_cert_verify": _as_bool(get_p("allowInsecure", "0")),
        },
        "vless",
    )
    return {"connection_type": "vless", "profile_name": name, "node": node}


def _parse_vmess_uri(uri: str) -> dict[str, Any]:
    payload = uri[len("vmess://") :].split("#", 1)[0].strip()
    try:
        data = json.loads(_b64_decode_text(payload))
    except (ValueError, json.JSONDecodeError) as exc:
        raise ValueError("Invalid vmess:// URI payload.") from exc
    if not isinstance(data, dict):
        raise ValueError("Invalid vmess:// JSON object.")

    server = str(data.get("add", "")).strip()
    port = str(data.get("port", "443")).strip()
    uuid = str(data.get("id", "")).strip()
    if not server or not uuid:
        raise ValueError("Invalid vmess:// URI: missing server or UUID.")

    tls_flag = str(data.get("tls", "")).strip().lower() == "tls"
    network = str(data.get("net", "tcp")).strip().lower() or "tcp"
    name = str(data.get("ps", "")).strip() or f"VMess-{server}"
    node = normalize_proxy_node(
        {
            "type": "vmess",
            "name": name,
            "server": server,
            "port": port,
            "uuid": uuid,
            "alter_id": str(data.get("aid", "0")),
            "cipher": str(data.get("scy", "auto")) or "auto",
            "network": network,
            "security": "tls" if tls_flag else "none",
            "tls": tls_flag,
            "sni": str(data.get("sni", "")).strip() or str(data.get("host", "")).strip(),
            "fingerprint": str(data.get("fp", "")).strip(),
            "ws_path": str(data.get("path", "/")).strip() or "/",
            "ws_host": str(data.get("host", "")).strip(),
            "grpc_service_name": str(data.get("path", "")).strip() if network == "grpc" else "",
            "alpn": str(data.get("alpn", "")).strip(),
            "skip_cert_verify": _as_bool(data.get("skip-cert-verify", False)),
        },
        "vmess",
    )
    return {"connection_type": "vmess", "profile_name": name, "node": node}


def _parse_trojan_uri(uri: str) -> dict[str, Any]:
    parsed = urllib.parse.urlsplit(uri)
    params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    get_p = lambda k, d="": (params.get(k) or [d])[0]

    password = urllib.parse.unquote(parsed.username or "")
    server = parsed.hostname or ""
    port = parsed.port or 443
    if not password or not server:
        raise ValueError("Invalid trojan:// URI: missing password or server host.")

    name = urllib.parse.unquote(parsed.fragment or "").strip() or f"Trojan-{server}"
    network = (get_p("type", "tcp") or "tcp").lower()
    node = normalize_proxy_node(
        {
            "type": "trojan",
            "name": name,
            "server": server,
            "port": str(port),
            "password": password,
            "network": network,
            "security": "tls",
            "tls": True,
            "sni": get_p("sni") or get_p("peer") or server,
            "fingerprint": get_p("fp") or "chrome",
            "ws_path": urllib.parse.unquote(get_p("path", "/")) or "/",
            "ws_host": get_p("host"),
            "grpc_service_name": get_p("serviceName"),
            "alpn": urllib.parse.unquote(get_p("alpn")),
            "skip_cert_verify": _as_bool(get_p("allowInsecure", "0")),
        },
        "trojan",
    )
    return {"connection_type": "trojan", "profile_name": name, "node": node}


def _parse_ss_uri(uri: str) -> dict[str, Any]:
    body = uri[len("ss://") :]
    name = ""
    if "#" in body:
        body, frag = body.split("#", 1)
        name = urllib.parse.unquote(frag).strip()
    query = ""
    if "?" in body:
        body, query = body.split("?", 1)

    if "@" in body:
        userinfo, hostport = body.rsplit("@", 1)
        if ":" not in userinfo:
            userinfo = _b64_decode_text(userinfo)
        else:
            userinfo = urllib.parse.unquote(userinfo)
        server, port = _split_host_port_netloc(hostport)
    else:
        decoded = _b64_decode_text(body)
        if "@" not in decoded:
            raise ValueError("Invalid ss:// URI format.")
        userinfo, hostport = decoded.rsplit("@", 1)
        server, port = _split_host_port_netloc(hostport)

    if ":" not in userinfo or not server or not port:
        raise ValueError("Invalid ss:// URI: missing cipher, password, server, or port.")
    cipher, password = userinfo.split(":", 1)
    name = name or f"SS-{server}"
    params = urllib.parse.parse_qs(query, keep_blank_values=True)
    plugin_raw = urllib.parse.unquote((params.get("plugin") or [""])[0])
    plugin = ""
    plugin_opts: dict[str, Any] = {}
    if plugin_raw:
        parts = plugin_raw.split(";")
        plugin = parts[0].strip()
        for part in parts[1:]:
            if "=" in part:
                k, v = part.split("=", 1)
                plugin_opts[k.strip()] = v.strip()
            elif part.strip():
                plugin_opts[part.strip()] = True

    node = normalize_proxy_node(
        {
            "type": "ss",
            "name": name,
            "server": server,
            "port": str(port),
            "cipher": cipher.strip(),
            "password": password,
            "tls": False,
            "security": "none",
            "plugin": plugin,
            "plugin_opts": plugin_opts,
        },
        "ss",
    )
    return {"connection_type": "ss", "profile_name": name, "node": node}


def _parse_hysteria2_uri(uri: str) -> dict[str, Any]:
    normalized_uri = "hysteria2://" + uri.split("://", 1)[1]
    parsed = urllib.parse.urlsplit(normalized_uri)
    params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    get_p = lambda k, d="": (params.get(k) or [d])[0]

    password = urllib.parse.unquote(parsed.username or "")
    server = parsed.hostname or ""
    port = parsed.port or 443
    if not server:
        raise ValueError("Invalid hysteria2:// URI: missing server host.")
    name = urllib.parse.unquote(parsed.fragment or "").strip() or f"Hy2-{server}"
    node = normalize_proxy_node(
        {
            "type": "hysteria2",
            "name": name,
            "server": server,
            "port": str(port),
            "password": password,
            "tls": True,
            "security": "tls",
            "sni": get_p("sni") or server,
            "obfs": get_p("obfs"),
            "obfs_password": get_p("obfs-password"),
            "alpn": urllib.parse.unquote(get_p("alpn")),
            "skip_cert_verify": _as_bool(get_p("insecure", "0")),
        },
        "hysteria2",
    )
    return {"connection_type": "hysteria2", "profile_name": name, "node": node}


def _parse_http_uri(uri: str) -> dict[str, Any]:
    parsed = urllib.parse.urlsplit(uri)
    server = parsed.hostname or ""
    is_tls = parsed.scheme.lower() == "https"
    port = parsed.port or (443 if is_tls else 8080)
    if not server:
        raise ValueError("Invalid http(s):// proxy URI: missing server host.")
    name = urllib.parse.unquote(parsed.fragment or "").strip() or f"HTTP-{server}"
    node = normalize_proxy_node(
        {
            "type": "http",
            "name": name,
            "server": server,
            "port": str(port),
            "username": urllib.parse.unquote(parsed.username or ""),
            "password": urllib.parse.unquote(parsed.password or ""),
            "tls": is_tls,
            "security": "tls" if is_tls else "none",
            "sni": server if is_tls else "",
        },
        "http",
    )
    return {"connection_type": "http", "profile_name": name, "node": node}


def _parse_socks5_uri(uri: str) -> dict[str, Any]:
    normalized = "socks5://" + uri.split("://", 1)[1]
    parsed = urllib.parse.urlsplit(normalized)
    server = parsed.hostname or ""
    port = parsed.port or 1080
    if not server:
        raise ValueError("Invalid socks5:// URI: missing server host.")
    name = urllib.parse.unquote(parsed.fragment or "").strip() or f"SOCKS5-{server}"
    node = normalize_proxy_node(
        {
            "type": "socks5",
            "name": name,
            "server": server,
            "port": str(port),
            "username": urllib.parse.unquote(parsed.username or ""),
            "password": urllib.parse.unquote(parsed.password or ""),
            "tls": False,
            "security": "none",
        },
        "socks5",
    )
    return {"connection_type": "socks5", "profile_name": name, "node": node}


def _parse_mieru_uri(uri: str) -> dict[str, Any]:
    scheme, body = uri.split("://", 1)
    if scheme.lower() == "mieru" and "@" not in body:
        payload = body.split("#", 1)[0].strip()
        try:
            data = json.loads(_b64_decode_text(payload))
        except (ValueError, json.JSONDecodeError) as exc:
            raise ValueError("Invalid mieru:// URI.") from exc
        if not isinstance(data, dict):
            raise ValueError("Invalid mieru:// JSON object.")
        server = str(data.get("server") or data.get("host") or "").strip()
        port_val = str(data.get("port") or "").strip()
        port_range = str(data.get("port-range") or data.get("portRange") or "").strip()
        if not port_range and "-" in port_val:
            port_range, port_val = port_val, ""
        name = str(data.get("name") or data.get("remark") or "").strip() or f"Mieru-{server}"
        node = normalize_proxy_node(
            {
                "type": "mieru",
                "name": name,
                "server": server,
                "port": port_val or "2999",
                "port_range": port_range,
                "username": str(data.get("username", "")),
                "password": str(data.get("password", "")),
                "transport": str(data.get("transport", "TCP")),
                "multiplexing": str(data.get("multiplexing", "MULTIPLEXING_LOW")),
                "handshake_mode": str(data.get("handshake-mode") or data.get("handshakeMode") or "HANDSHAKE_STANDARD"),
                "traffic_pattern": str(data.get("traffic-pattern") or data.get("trafficPattern") or ""),
            },
            "mieru",
        )
        if not node["server"]:
            raise ValueError("Invalid mieru:// payload: missing server.")
        return {"connection_type": "mieru", "profile_name": name, "node": node}

    normalized = "mierus://" + body
    parsed = urllib.parse.urlsplit(normalized)
    params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    get_p = lambda k, d="": (params.get(k) or [d])[0]

    server = parsed.hostname or ""
    if not server:
        raise ValueError("Invalid mierus:// URI: missing server host.")
    port_param = get_p("port").strip()
    port_range = get_p("port-range").strip()
    if not port_range and "-" in port_param:
        port_range = port_param
        port_str = "2999"
    else:
        port_str = str(parsed.port or port_param or 2999)
    name = urllib.parse.unquote(parsed.fragment or "").strip() or f"Mieru-{server}"
    node = normalize_proxy_node(
        {
            "type": "mieru",
            "name": name,
            "server": server,
            "port": port_str,
            "port_range": port_range,
            "username": urllib.parse.unquote(parsed.username or ""),
            "password": urllib.parse.unquote(parsed.password or ""),
            "transport": get_p("transport", "TCP"),
            "multiplexing": get_p("multiplexing", "MULTIPLEXING_LOW"),
            "handshake_mode": get_p("handshake-mode", "HANDSHAKE_STANDARD"),
            "traffic_pattern": get_p("traffic-pattern", ""),
        },
        "mieru",
    )
    return {"connection_type": "mieru", "profile_name": name, "node": node}


def _strip_yaml_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
        return value[1:-1]
    return value


def _parse_yaml_scalar(raw: str) -> Any:
    text = raw.strip()
    if not text:
        return ""
    if text[0] in ('"', "'") and len(text) >= 2 and text[-1] == text[0]:
        return text[1:-1]
    lower = text.lower()
    if lower == "true":
        return True
    if lower == "false":
        return False
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(part) for part in inner.split(",")]
    if text.startswith("{") and text.endswith("}"):
        try:
            return json.loads(_jsonize_flow_yaml(text))
        except json.JSONDecodeError:
            return text
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    return text


def _jsonize_flow_yaml(text: str) -> str:
    # Convert simple Clash inline YAML `{ name: Foo, port: 443, tls: true }` to JSON.
    # Quote unquoted keys and unquoted non-primitive string values carefully.
    out = text.strip()
    if out.startswith("- "):
        out = out[2:].strip()
    out = re.sub(r'([{\[,]\s*)([A-Za-z0-9_.-]+)\s*:', r'\1"\2":', out)
    # Also quote unquoted string values after colons that aren't true/false/null/numbers/brackets/quotes.
    def _quote_val(match: re.Match[str]) -> str:
        prefix, val, suffix = match.group(1), match.group(2).strip(), match.group(3)
        if not val or val[0] in ('"', "'", "{", "["):
            return match.group(0)
        if val.lower() in ("true", "false", "null") or re.fullmatch(r"-?\d+(\.\d+)?", val):
            return f"{prefix}{val.lower() if val.lower() in ('true','false','null') else val}{suffix}"
        return f"{prefix}{json.dumps(val)}{suffix}"

    out = re.sub(r'(:\s*)([^,}\]\n]+?)(\s*[,}\]])', _quote_val, out)
    return out


def _parse_clash_yaml_mapping(raw: str) -> dict[str, Any]:
    lines = raw.splitlines()
    root: dict[str, Any] = {}
    stack: list[tuple[int, dict[str, Any]]] = [(-1, root)]
    started_item = False

    for orig_line in lines:
        stripped = orig_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped == "proxies:" and not root:
            continue
        indent = len(orig_line) - len(orig_line.lstrip(" "))
        if stripped.startswith("- "):
            if started_item:
                break
            started_item = True
            stripped = stripped[2:].strip()
            if stripped.startswith("{"):
                parsed = json.loads(_jsonize_flow_yaml(stripped))
                if isinstance(parsed, dict):
                    return parsed
            indent += 2
        if ":" not in stripped:
            continue
        key, rest = stripped.split(":", 1)
        key = _strip_yaml_quotes(key)
        val_raw = rest.strip()
        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]
        if not val_raw:
            child: dict[str, Any] = {}
            parent[key] = child
            stack.append((indent, child))
        else:
            parent[key] = _parse_yaml_scalar(val_raw)
    return root


def _parse_clash_node(raw: str) -> dict[str, Any]:
    data: dict[str, Any] | None = None
    stripped = raw.strip()
    if stripped.startswith("{"):
        try:
            loaded = json.loads(_jsonize_flow_yaml(stripped))
            if isinstance(loaded, dict):
                data = loaded
        except json.JSONDecodeError:
            data = None
    if data is None and stripped.lstrip("- ").startswith("{"):
        try:
            loaded = json.loads(_jsonize_flow_yaml(stripped.lstrip("- ").strip()))
            if isinstance(loaded, dict):
                data = loaded
        except json.JSONDecodeError:
            data = None
    if data is None:
        data = _parse_clash_yaml_mapping(raw)

    if "proxies" in data and isinstance(data["proxies"], list) and data["proxies"]:
        first = data["proxies"][0]
        if isinstance(first, dict):
            data = first

    conn_type = normalize_connection_type(str(data.get("type", "")))
    if conn_type == "ssh" or conn_type not in (*MIHOMO_PROTOCOL_TYPES, *BRIDGE_PROTOCOL_TYPES):
        raise ValueError("Could not recognize a supported Clash/Mihomo proxy node.")

    server = str(data.get("server", "")).strip()
    port = str(data.get("port", "")).strip()
    port_range = str(data.get("port-range", "")).strip()
    if not server or (not port and not port_range):
        raise ValueError("Clash node is missing 'server' or 'port'.")

    ws_opts = data.get("ws-opts") if isinstance(data.get("ws-opts"), dict) else {}
    ws_headers = ws_opts.get("headers") if isinstance(ws_opts.get("headers"), dict) else {}
    grpc_opts = data.get("grpc-opts") if isinstance(data.get("grpc-opts"), dict) else {}
    reality_opts = data.get("reality-opts") if isinstance(data.get("reality-opts"), dict) else {}

    tls_flag = _as_bool(data.get("tls", conn_type in ("trojan", "hysteria2")))
    security = "reality" if reality_opts.get("public-key") else ("tls" if tls_flag else "none")
    name = str(data.get("name", "")).strip() or f"{conn_type.upper()}-{server}"

    node = normalize_proxy_node(
        {
            "type": conn_type,
            "name": name,
            "server": server,
            "port": port,
            "port_range": port_range,
            "username": str(data.get("username", "")),
            "password": str(data.get("password", "")),
            "uuid": str(data.get("uuid", "")),
            "alter_id": str(data.get("alterId", "0")),
            "cipher": str(data.get("cipher", "")),
            "tls": tls_flag or security == "reality",
            "security": security,
            "sni": str(data.get("servername") or data.get("sni") or ""),
            "fingerprint": str(data.get("client-fingerprint", "")),
            "flow": str(data.get("flow", "")),
            "network": str(data.get("network", "tcp")),
            "ws_path": str(ws_opts.get("path", "/")),
            "ws_host": str(ws_headers.get("Host") or ws_headers.get("host") or ""),
            "grpc_service_name": str(grpc_opts.get("grpc-service-name", "")),
            "alpn": data.get("alpn", ""),
            "reality_public_key": str(reality_opts.get("public-key", "")),
            "reality_short_id": str(reality_opts.get("short-id", "")),
            "obfs": str(data.get("obfs", "")),
            "obfs_password": str(data.get("obfs-password", "")),
            "transport": str(data.get("transport", "TCP")),
            "multiplexing": str(data.get("multiplexing", "MULTIPLEXING_LOW")),
            "handshake_mode": str(data.get("handshake-mode", "HANDSHAKE_STANDARD")),
            "traffic_pattern": str(data.get("traffic-pattern", "")),
            "skip_cert_verify": _as_bool(data.get("skip-cert-verify", False)),
            "plugin": str(data.get("plugin", "")),
            "plugin_opts": data.get("plugin-opts") if isinstance(data.get("plugin-opts"), dict) else {},
        },
        conn_type,
    )
    return {"connection_type": conn_type, "profile_name": name, "node": node}


class _FlowYamlParser:
    """Minimal pure-Python parser for Clash/Mihomo inline flow YAML (`{ k: v, ... }`)."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.pos = 0
        self.length = len(text)

    def _skip_ws(self) -> None:
        while self.pos < self.length and self.text[self.pos] in " \t\r\n":
            self.pos += 1

    def parse(self) -> Any:
        self._skip_ws()
        if self.pos >= self.length:
            return None
        ch = self.text[self.pos]
        if ch == "{":
            return self._parse_dict()
        if ch == "[":
            return self._parse_list()
        if ch in ("'", '"'):
            return self._parse_quoted(ch)
        return self._parse_plain()

    def _parse_quoted(self, quote: str) -> str:
        self.pos += 1
        out: list[str] = []
        while self.pos < self.length:
            ch = self.text[self.pos]
            if quote == "'" and ch == "'":
                if self.pos + 1 < self.length and self.text[self.pos + 1] == "'":
                    out.append("'")
                    self.pos += 2
                    continue
                self.pos += 1
                break
            if quote == '"' and ch == "\\" and self.pos + 1 < self.length:
                nxt = self.text[self.pos + 1]
                escapes = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}
                out.append(escapes.get(nxt, nxt))
                self.pos += 2
                continue
            if ch == quote:
                self.pos += 1
                break
            out.append(ch)
            self.pos += 1
        return "".join(out)

    def _parse_plain(self, stop_on_colon: bool = False) -> Any:
        start = self.pos
        while self.pos < self.length:
            ch = self.text[self.pos]
            if ch in ",}]":
                break
            if stop_on_colon and ch == ":" and (
                self.pos + 1 >= self.length or self.text[self.pos + 1] in " \t\r\n,}]"
            ):
                break
            self.pos += 1
        raw = self.text[start : self.pos].strip()
        if not raw:
            return ""
        low = raw.lower()
        if low == "true":
            return True
        if low == "false":
            return False
        if low in ("null", "~"):
            return None
        if re.fullmatch(r"-?\d+", raw):
            return int(raw)
        return raw

    def _parse_dict(self) -> dict[str, Any]:
        self.pos += 1  # skip '{'
        result: dict[str, Any] = {}
        while self.pos < self.length:
            self._skip_ws()
            if self.pos >= self.length:
                break
            if self.text[self.pos] == "}":
                self.pos += 1
                break
            if self.text[self.pos] in ("'", '"'):
                key = self._parse_quoted(self.text[self.pos])
            else:
                key = str(self._parse_plain(stop_on_colon=True))
            self._skip_ws()
            if self.pos < self.length and self.text[self.pos] == ":":
                self.pos += 1
            val = self.parse()
            if key:
                result[key] = val
            self._skip_ws()
            if self.pos < self.length and self.text[self.pos] == ",":
                self.pos += 1
        return result

    def _parse_list(self) -> list[Any]:
        self.pos += 1  # skip '['
        items: list[Any] = []
        while self.pos < self.length:
            self._skip_ws()
            if self.pos >= self.length:
                break
            if self.text[self.pos] == "]":
                self.pos += 1
                break
            items.append(self.parse())
            self._skip_ws()
            if self.pos < self.length and self.text[self.pos] == ",":
                self.pos += 1
        return items


def parse_clash_yaml_proxies(text: str, *, skip_info_nodes: bool = True) -> list[dict[str, Any]]:
    """Extract all proxy dicts from the `proxies:` section of a Clash/Mihomo YAML subscription."""
    lines = text.splitlines()
    in_proxies = False
    proxies: list[dict[str, Any]] = []
    block_lines: list[str] = []

    def _flush_block() -> None:
        nonlocal block_lines
        if not block_lines:
            return
        try:
            item = _parse_clash_yaml_mapping("\n".join(block_lines))
            if isinstance(item, dict) and item.get("type") and item.get("server"):
                proxies.append(item)
        except Exception:
            pass
        block_lines = []

    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            if stripped == "proxies:" or stripped.startswith("proxies:"):
                in_proxies = True
                continue
            if in_proxies:
                _flush_block()
                break
            continue
        if not in_proxies:
            continue
        if stripped.startswith("- "):
            _flush_block()
            body = stripped[2:].strip()
            if body.startswith("{"):
                parsed = _FlowYamlParser(body).parse()
                if isinstance(parsed, dict) and parsed.get("type") and parsed.get("server"):
                    proxies.append(parsed)
            else:
                block_lines = [line]
        elif block_lines:
            block_lines.append(line)

    _flush_block()

    if not skip_info_nodes:
        return proxies

    filtered: list[dict[str, Any]] = []
    for p in proxies:
        name = str(p.get("name", "")).strip()
        server = str(p.get("server", "")).strip()
        if server == "8.8.8.8" and any(k in name for k in ("剩余", "到期", "套餐", "过期", "官网")):
            continue
        filtered.append(p)
    return filtered


def clash_proxy_to_pilot_entry(raw_proxy: dict[str, Any]) -> dict[str, Any]:
    """Convert a parsed Clash/Mihomo proxy dict into a ProxyPilot profile payload with lossless raw_mihomo."""
    raw_type = str(raw_proxy.get("type", "")).strip().lower()
    conn_type = normalize_connection_type(raw_type)
    if conn_type == "ssh":
        conn_type = "vless"
    name = str(raw_proxy.get("name", "")).strip() or f"{conn_type.upper()}-{raw_proxy.get('server', '')}"
    ws_opts = raw_proxy.get("ws-opts") if isinstance(raw_proxy.get("ws-opts"), dict) else {}
    ws_headers = ws_opts.get("headers") if isinstance(ws_opts.get("headers"), dict) else {}
    grpc_opts = raw_proxy.get("grpc-opts") if isinstance(raw_proxy.get("grpc-opts"), dict) else {}
    reality_opts = raw_proxy.get("reality-opts") if isinstance(raw_proxy.get("reality-opts"), dict) else {}
    tls_flag = _as_bool(raw_proxy.get("tls", conn_type in ("trojan", "hysteria2", "anytls")))
    security = "reality" if reality_opts else ("tls" if tls_flag else "none")
    node = normalize_proxy_node(
        {
            "type": conn_type,
            "name": name,
            "server": str(raw_proxy.get("server", "")),
            "port": str(raw_proxy.get("port", "") or _default_port_for_type(conn_type)),
            "port_range": str(raw_proxy.get("port-range", "")),
            "username": str(raw_proxy.get("username", "")),
            "password": str(raw_proxy.get("password", "")),
            "uuid": str(raw_proxy.get("uuid", "")),
            "alter_id": str(raw_proxy.get("alterId", "0") if raw_proxy.get("alterId") is not None else "0"),
            "cipher": str(raw_proxy.get("cipher", "")),
            "tls": tls_flag or security == "reality",
            "security": security,
            "sni": str(raw_proxy.get("servername") or raw_proxy.get("sni") or ""),
            "fingerprint": str(raw_proxy.get("client-fingerprint", "")),
            "flow": str(raw_proxy.get("flow") or ""),
            "network": str(raw_proxy.get("network", "tcp") or "tcp"),
            "ws_path": str(ws_opts.get("path", "/")),
            "ws_host": str(ws_headers.get("Host") or ws_headers.get("host") or ""),
            "grpc_service_name": str(grpc_opts.get("grpc-service-name", "")),
            "alpn": raw_proxy.get("alpn", ""),
            "reality_public_key": str(reality_opts.get("public-key", "")),
            "reality_short_id": str(reality_opts.get("short-id") or ""),
            "obfs": str(raw_proxy.get("obfs", "")),
            "obfs_password": str(raw_proxy.get("obfs-password", "")),
            "transport": str(raw_proxy.get("transport", "TCP")),
            "multiplexing": str(raw_proxy.get("multiplexing", "MULTIPLEXING_LOW")),
            "handshake_mode": str(raw_proxy.get("handshake-mode", "HANDSHAKE_STANDARD")),
            "traffic_pattern": str(raw_proxy.get("traffic-pattern", "")),
            "skip_cert_verify": _as_bool(raw_proxy.get("skip-cert-verify", False)),
            "plugin": str(raw_proxy.get("plugin", "")),
            "plugin_opts": raw_proxy.get("plugin-opts") if isinstance(raw_proxy.get("plugin-opts"), dict) else {},
            "raw_mihomo": dict(raw_proxy),
        },
        conn_type,
    )
    return {"connection_type": conn_type, "profile_name": name, "node": node}


def find_local_clash_profile_yaml() -> Path | None:
    """Locate the latest local Clash / Mihomo subscription YAML on disk (read-only, no network)."""
    appdata = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
    roots = (
        appdata / "io.github.clash-verge-rev.clash-verge-rev",
        appdata / "clash-verge",
        appdata / "com.follow.clash",
        appdata / "mihomo-party",
        appdata / "mihomo",
        appdata / "clash",
    )
    for root in roots:
        for search_dir in (root / "profiles", root):
            if not search_dir.is_dir():
                continue
            yamls = sorted(
                (p for p in search_dir.glob("*.yaml") if p.name.lower() not in ("verge.yaml", "clash-verge.yaml", "profiles.yaml")),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )
            if yamls:
                return yamls[0]
    return None


def load_local_custom_nodes() -> list[dict[str, Any]]:
    """Read optional user-defined custom Clash proxy nodes from %APPDATA%/ProxyPilot/custom_nodes.json."""
    appdata = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
    custom_file = appdata / "ProxyPilot" / "custom_nodes.json"
    if not custom_file.is_file():
        return []
    results: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    try:
        raw = json.loads(custom_file.read_text(encoding="utf-8"))
        items = raw if isinstance(raw, list) else (raw.get("proxies", []) if isinstance(raw, dict) else [])
        for proxy in items:
            if not isinstance(proxy, dict) or not proxy.get("server"):
                continue
            key = (
                str(proxy.get("name", "")).strip(),
                str(proxy.get("server", "")).strip(),
                str(proxy.get("port", "")).strip(),
            )
            if key in seen:
                continue
            seen.add(key)
            results.append(dict(proxy))
    except Exception:
        return []
    return results


def _strip_none_recursive(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _strip_none_recursive(v) for k, v in value.items() if v is not None}
    if isinstance(value, list):
        return [_strip_none_recursive(item) for item in value if item is not None]
    return value


def build_mihomo_proxy_dict(
    name: str,
    connection_type: str,
    *,
    local_http_port: int | None = None,
    node: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a Mihomo `proxies` entry dictionary for SSH (via local HTTP tunnel) or native protocols."""
    ctype = normalize_connection_type(connection_type)
    if ctype == "ssh":
        if local_http_port is None:
            raise ValueError("local_http_port is required for SSH upstream.")
        return {
            "name": name,
            "type": "http",
            "server": "127.0.0.1",
            "port": int(local_http_port),
        }

    n = normalize_proxy_node(node, ctype)
    if not n["server"]:
        raise ValueError("Proxy server host is required.")

    raw_mihomo = n.get("raw_mihomo")
    if isinstance(raw_mihomo, dict) and raw_mihomo:
        entry = _strip_none_recursive(raw_mihomo)
        entry["name"] = name
        entry["server"] = n["server"]
        if n["port"] and not n.get("port_range"):
            entry["port"] = int(n["port"])
        if n["password"]:
            entry["password"] = n["password"]
        if n["username"]:
            entry["username"] = n["username"]
        if n["uuid"]:
            entry["uuid"] = n["uuid"]
        entry.pop("dialer-proxy", None)
        return entry

    if ctype == "anytls":
        entry = {
            "name": name,
            "type": "anytls",
            "server": n["server"],
            "port": int(n["port"]),
            "password": n["password"],
            "udp": True,
        }
        if n["sni"]:
            entry["sni"] = n["sni"]
        if n["skip_cert_verify"]:
            entry["skip-cert-verify"] = True
        return entry

    if ctype == "mieru":
        entry = {
            "name": name,
            "type": "mieru",
            "server": n["server"],
            "transport": n["transport"],
            "username": n["username"],
            "password": n["password"],
            "multiplexing": n["multiplexing"],
            "handshake-mode": n["handshake_mode"],
        }
        if n["port_range"]:
            entry["port-range"] = n["port_range"]
        else:
            entry["port"] = int(n["port"])
        if n["traffic_pattern"]:
            entry["traffic-pattern"] = n["traffic_pattern"]
        return entry

    port = int(n["port"])
    entry: dict[str, Any] = {
        "name": name,
        "type": ctype,
        "server": n["server"],
        "port": port,
    }

    if ctype == "http":
        if n["username"]:
            entry["username"] = n["username"]
        if n["password"]:
            entry["password"] = n["password"]
        if n["tls"]:
            entry["tls"] = True
            if n["sni"]:
                entry["sni"] = n["sni"]
            if n["skip_cert_verify"]:
                entry["skip-cert-verify"] = True
        return entry

    if ctype == "socks5":
        if n["username"]:
            entry["username"] = n["username"]
        if n["password"]:
            entry["password"] = n["password"]
        if n["tls"]:
            entry["tls"] = True
            if n["skip_cert_verify"]:
                entry["skip-cert-verify"] = True
        return entry

    if ctype == "vless":
        entry["uuid"] = n["uuid"]
        entry["network"] = n["network"]
        if n["flow"]:
            entry["flow"] = n["flow"]
        if n["security"] in ("tls", "reality") or n["tls"]:
            entry["tls"] = True
        if n["sni"]:
            entry["servername"] = n["sni"]
        if n["fingerprint"]:
            entry["client-fingerprint"] = n["fingerprint"]
        if n["skip_cert_verify"]:
            entry["skip-cert-verify"] = True
        alpn_list = [x.strip() for x in n["alpn"].split(",") if x.strip()]
        if alpn_list:
            entry["alpn"] = alpn_list
        if n["security"] == "reality" or n["reality_public_key"]:
            ropts: dict[str, Any] = {"public-key": n["reality_public_key"]}
            if n["reality_short_id"]:
                ropts["short-id"] = n["reality_short_id"]
            entry["reality-opts"] = ropts
        _attach_transport_opts(entry, n)
        return entry

    if ctype == "vmess":
        entry["uuid"] = n["uuid"]
        entry["alterId"] = int(n["alter_id"] or 0)
        entry["cipher"] = n["cipher"] or "auto"
        entry["network"] = n["network"]
        if n["tls"]:
            entry["tls"] = True
        if n["sni"]:
            entry["servername"] = n["sni"]
        if n["fingerprint"]:
            entry["client-fingerprint"] = n["fingerprint"]
        if n["skip_cert_verify"]:
            entry["skip-cert-verify"] = True
        _attach_transport_opts(entry, n)
        return entry

    if ctype == "trojan":
        entry["password"] = n["password"]
        entry["network"] = n["network"]
        if n["sni"]:
            entry["sni"] = n["sni"]
        if n["fingerprint"]:
            entry["client-fingerprint"] = n["fingerprint"]
        if n["skip_cert_verify"]:
            entry["skip-cert-verify"] = True
        alpn_list = [x.strip() for x in n["alpn"].split(",") if x.strip()]
        if alpn_list:
            entry["alpn"] = alpn_list
        _attach_transport_opts(entry, n)
        return entry

    if ctype == "ss":
        entry["cipher"] = n["cipher"] or "aes-256-gcm"
        entry["password"] = n["password"]
        if n["plugin"]:
            entry["plugin"] = n["plugin"]
            if n["plugin_opts"]:
                entry["plugin-opts"] = n["plugin_opts"]
        return entry

    if ctype == "hysteria2":
        entry["password"] = n["password"]
        if n["sni"]:
            entry["sni"] = n["sni"]
        if n["obfs"]:
            entry["obfs"] = n["obfs"]
            if n["obfs_password"]:
                entry["obfs-password"] = n["obfs_password"]
        if n["skip_cert_verify"]:
            entry["skip-cert-verify"] = True
        alpn_list = [x.strip() for x in n["alpn"].split(",") if x.strip()]
        if alpn_list:
            entry["alpn"] = alpn_list
        return entry

    raise ValueError(f"Unsupported Mihomo proxy type: {ctype}")


def _attach_transport_opts(entry: dict[str, Any], n: dict[str, Any]) -> None:
    net = n.get("network", "tcp")
    if net == "ws":
        ws_opts: dict[str, Any] = {"path": n.get("ws_path") or "/"}
        if n.get("ws_host"):
            ws_opts["headers"] = {"Host": n["ws_host"]}
        entry["ws-opts"] = ws_opts
    elif net == "grpc" and n.get("grpc_service_name"):
        entry["grpc-opts"] = {"grpc-service-name": n["grpc_service_name"]}


def dump_yaml_value(value: Any, indent: int = 0) -> str:
    """Serialize simple Python dict/list/scalar structures cleanly to YAML."""
    pad = " " * indent
    if isinstance(value, dict):
        lines: list[str] = []
        for k, v in value.items():
            if v is None:
                continue
            if isinstance(v, dict):
                if v:
                    lines.append(f"{pad}{k}:")
                    lines.append(dump_yaml_value(v, indent + 2))
                else:
                    lines.append(f"{pad}{k}: {{}}")
            elif isinstance(v, list):
                if v:
                    lines.append(f"{pad}{k}:")
                    lines.append(dump_yaml_value(v, indent + 2))
                else:
                    lines.append(f"{pad}{k}: []")
            else:
                lines.append(f"{pad}{k}: {_yaml_scalar(v)}")
        return "\n".join(lines)
    if isinstance(value, list):
        lines = []
        for item in value:
            if isinstance(item, dict):
                first = True
                for k, v in item.items():
                    prefix = f"{pad}- " if first else f"{pad}  "
                    first = False
                    if isinstance(v, (dict, list)):
                        lines.append(f"{prefix}{k}:")
                        lines.append(dump_yaml_value(v, indent + 4))
                    else:
                        lines.append(f"{prefix}{k}: {_yaml_scalar(v)}")
            else:
                lines.append(f"{pad}- {_yaml_scalar(item)}")
        return "\n".join(lines)
    return f"{pad}{_yaml_scalar(value)}"


def _yaml_scalar(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value)
    if (
        text
        and re.fullmatch(r"[A-Za-z_][A-Za-z0-9._-]*", text)
        and text.lower() not in ("true", "false", "null", "yes", "no", "on", "off")
    ):
        return text
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", text):
        return text
    return json.dumps(text, ensure_ascii=False)


def is_private_or_loopback_host(host: str) -> bool:
    """Return True if host is a literal private, loopback, or link-local IP address."""
    clean = str(host or "").strip().strip("[]")
    if not clean:
        return False
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return clean.lower() == "localhost"
    return bool(addr.is_private or addr.is_loopback or addr.is_link_local)


def build_chained_mihomo_proxies(
    hops: list[dict[str, Any]],
    exit_proxy: dict[str, Any],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Attach sequential dialer-proxy links across ordered upstream hops into exit_proxy."""
    if not hops:
        return dict(exit_proxy), []
    chained_hops: list[dict[str, Any]] = []
    prev_name: str | None = None
    for idx, hop in enumerate(hops):
        entry = dict(hop)
        if not entry.get("name"):
            entry["name"] = f"ProxyPilot-Hop-{idx + 1}"
        if prev_name is not None:
            entry["dialer-proxy"] = prev_name
        else:
            entry.pop("dialer-proxy", None)
        chained_hops.append(entry)
        prev_name = str(entry["name"])
    final_exit = dict(exit_proxy)
    if prev_name is not None:
        final_exit["dialer-proxy"] = prev_name
    return final_exit, chained_hops


def build_pipeline_mihomo_proxies(
    entry_proxy: dict[str, Any] | None,
    relay_proxies: list[dict[str, Any]],
    exit_proxy: dict[str, Any],
    *,
    relay_strategy: str = "fallback",
) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]], str | None]:
    """Build a 3-stage Mihomo pipeline: [Entry] -> [Relay Pool (fallback/url-test)] -> [Exit].

    Returns (final_exit, extra_proxies, proxy_groups, chain_entry_proxy_name).
    """
    strategy = relay_strategy if relay_strategy in ("fallback", "url-test") else "fallback"
    extra: list[dict[str, Any]] = []
    groups: list[dict[str, Any]] = []
    chain_entry_name: str | None = None
    prev_target: str | None = None

    if entry_proxy is not None:
        ent = dict(entry_proxy)
        ent.pop("dialer-proxy", None)
        extra.append(ent)
        prev_target = str(ent["name"])
        if is_private_or_loopback_host(str(ent.get("server", ""))):
            chain_entry_name = prev_target

    if len(relay_proxies) == 1:
        rel = dict(relay_proxies[0])
        if prev_target is not None:
            rel["dialer-proxy"] = prev_target
        else:
            rel.pop("dialer-proxy", None)
            if is_private_or_loopback_host(str(rel.get("server", ""))):
                chain_entry_name = str(rel["name"])
        extra.append(rel)
        prev_target = str(rel["name"])
    elif len(relay_proxies) >= 2:
        relay_names: list[str] = []
        for raw_rel in relay_proxies:
            rel = dict(raw_rel)
            if prev_target is not None:
                rel["dialer-proxy"] = prev_target
            else:
                rel.pop("dialer-proxy", None)
            extra.append(rel)
            relay_names.append(str(rel["name"]))
        pool_name = "ProxyPilot-Relay-Pool"
        group: dict[str, Any] = {
            "name": pool_name,
            "type": strategy,
            "proxies": relay_names,
            "url": "https://www.gstatic.com/generate_204",
            "interval": 300,
            "lazy": True,
        }
        if strategy == "url-test":
            group["tolerance"] = 50
        groups.append(group)
        prev_target = pool_name

    final_exit = dict(exit_proxy)
    if prev_target is not None:
        final_exit["dialer-proxy"] = prev_target
    else:
        final_exit.pop("dialer-proxy", None)
    return final_exit, extra, groups, chain_entry_name


_IFACE_CACHE_LOCK = threading.Lock()
_IFACE_CACHE_TS = 0.0
_IFACE_CACHE_DATA: list[dict[str, str]] = []


def list_windows_ipv4_interfaces(*, force_refresh: bool = False) -> list[dict[str, str]]:
    """Return active Windows IPv4 network interfaces for outbound NIC locking (cached 5s)."""
    global _IFACE_CACHE_TS, _IFACE_CACHE_DATA
    now = time.monotonic()
    if not force_refresh:
        with _IFACE_CACHE_LOCK:
            if _IFACE_CACHE_DATA and (now - _IFACE_CACHE_TS) < 5.0:
                return [dict(item) for item in _IFACE_CACHE_DATA]
    ps_script = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$adapters = @{}; "
        "Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object { $adapters[$_.InterfaceIndex] = $_ }; "
        "$out = @(); "
        "Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { "
        "  $ip = [string]$_.IPAddress; "
        "  if ($ip -like '127.*' -or $ip -like '169.254.*' -or $ip -like '198.18.*' -or $ip -like '198.19.*') { return }; "
        "  $ad = $adapters[$_.InterfaceIndex]; "
        "  if ($ad -and $ad.Status -ne 'Up') { return }; "
        "  $out += [PSCustomObject]@{ name=[string]$_.InterfaceAlias; ip=$ip; prefix=[string]$_.PrefixLength; desc=if($ad){[string]$ad.InterfaceDescription}else{''} } "
        "}; "
        "$out | ConvertTo-Json -Compress"
    )
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=6,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if res.returncode != 0 or not res.stdout.strip():
            return []
        raw = json.loads(res.stdout)
        items = [raw] if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
        results: list[dict[str, str]] = []
        seen: set[str] = set()
        for item in items:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name", "")).strip()
            ip = str(item.get("ip", "")).strip()
            if not name or not ip or name in seen:
                continue
            seen.add(name)
            results.append(
                {
                    "name": name,
                    "ip": ip,
                    "prefix": str(item.get("prefix", "")).strip(),
                    "desc": str(item.get("desc", "")).strip(),
                }
            )
        with _IFACE_CACHE_LOCK:
            _IFACE_CACHE_TS = time.monotonic()
            _IFACE_CACHE_DATA = [dict(item) for item in results]
        return results
    except Exception:
        return []


def _inspect_tcp_win32(pid: int) -> list[tuple[str, str, int]] | None:
    """Fast (<1ms) native Windows iphlpapi.dll GetExtendedTcpTable lookup for a PID."""
    if os.name != "nt":
        return None
    try:
        iphlpapi = ctypes.windll.iphlpapi
        AF_INET = 2
        TCP_TABLE_OWNER_PID_ALL = 5
        ERROR_INSUFFICIENT_BUFFER = 122

        class MIB_TCPROW_OWNER_PID(ctypes.Structure):
            _fields_ = [
                ("dwState", ctypes.c_uint32),
                ("dwLocalAddr", ctypes.c_uint32),
                ("dwLocalPort", ctypes.c_uint32),
                ("dwRemoteAddr", ctypes.c_uint32),
                ("dwRemotePort", ctypes.c_uint32),
                ("dwOwningPid", ctypes.c_uint32),
            ]

        buf_size = ctypes.c_uint32(0)
        rc = iphlpapi.GetExtendedTcpTable(None, ctypes.byref(buf_size), False, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
        if rc != ERROR_INSUFFICIENT_BUFFER or buf_size.value == 0:
            return None
        buf = ctypes.create_string_buffer(buf_size.value)
        rc = iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(buf_size), False, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
        if rc != 0:
            return None

        count = ctypes.c_uint32.from_buffer(buf, 0).value
        row_size = ctypes.sizeof(MIB_TCPROW_OWNER_PID)
        out: list[tuple[str, str, int]] = []
        offset = 4
        for _ in range(count):
            if offset + row_size > buf_size.value:
                break
            row = MIB_TCPROW_OWNER_PID.from_buffer(buf, offset)
            offset += row_size
            if row.dwOwningPid != pid:
                continue
            raddr = socket.inet_ntoa(struct.pack("<I", row.dwRemoteAddr))
            if raddr in ("0.0.0.0", "127.0.0.1"):
                continue
            laddr = socket.inet_ntoa(struct.pack("<I", row.dwLocalAddr))
            rport = socket.ntohs(row.dwRemotePort & 0xFFFF)
            if laddr and raddr and rport > 0:
                out.append((laddr, raddr, int(rport)))
        return out
    except Exception:
        return None


def inspect_process_outbound_ips(pid: int) -> list[tuple[str, str, int]]:
    """Return active non-loopback TCP connections [(local_ip, remote_ip, remote_port)] for a Windows PID."""
    if not pid or pid <= 0:
        return []
    native = _inspect_tcp_win32(int(pid))
    if native is not None:
        return native
    ps_script = (
        f"Get-NetTCPConnection -OwningProcess {int(pid)} -ErrorAction SilentlyContinue "
        "| Where-Object { $_.RemoteAddress -notin @('0.0.0.0','::','127.0.0.1','::1') } "
        "| Select-Object LocalAddress,RemoteAddress,RemotePort "
        "| ConvertTo-Json -Compress"
    )
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if res.returncode != 0 or not res.stdout.strip():
            return []
        raw = json.loads(res.stdout)
        items = [raw] if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
        out: list[tuple[str, str, int]] = []
        for it in items:
            if not isinstance(it, dict):
                continue
            lip = str(it.get("LocalAddress", "")).strip()
            rip = str(it.get("RemoteAddress", "")).strip()
            rport = int(it.get("RemotePort", 0) or 0)
            if lip and rip:
                out.append((lip, rip, rport))
        return out
    except Exception:
        return []


def compute_ipv4_complement_ranges(allowed_ip: str) -> list[str]:
    """Return IPv4 address ranges covering all non-loopback IPv4 addresses EXCEPT allowed_ip."""
    target = int(ipaddress.IPv4Address(str(allowed_ip).strip()))
    # Exclude 127.0.0.0/8 (2130706432..2147483647) and target
    excluded = sorted(
        [(int(ipaddress.IPv4Address("127.0.0.0")), int(ipaddress.IPv4Address("127.255.255.255"))), (target, target)]
    )
    # Merge overlapping exclusions
    merged: list[tuple[int, int]] = []
    for lo, hi in excluded:
        if merged and lo <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))
    start_min = int(ipaddress.IPv4Address("0.0.0.1"))
    end_max = int(ipaddress.IPv4Address("255.255.255.254"))
    ranges: list[str] = []
    cursor = start_min
    for lo, hi in merged:
        if cursor < lo:
            a = str(ipaddress.IPv4Address(cursor))
            b = str(ipaddress.IPv4Address(lo - 1))
            ranges.append(f"{a}-{b}" if a != b else a)
        cursor = max(cursor, hi + 1)
    if cursor <= end_max:
        a = str(ipaddress.IPv4Address(cursor))
        b = str(ipaddress.IPv4Address(end_max))
        ranges.append(f"{a}-{b}" if a != b else a)
    return ranges


FIREWALL_GUARD_GROUP = "ProxyPilot-NIC-Guard"


def is_windows_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def _run_firewall_script(script: str) -> tuple[bool, str]:
    # The firewall COM API avoids loading NetSecurity and querying CIM filters.
    prefix = (
        "$ErrorActionPreference = 'Stop'; "
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$policy = New-Object -ComObject HNetCfg.FwPolicy2; "
        "$rules = $policy.Rules; "
        f"$guard = @(foreach ($r in $rules) {{ if ($r.Grouping -eq '{FIREWALL_GUARD_GROUP}') {{ $r }} }}); "
    )
    encoded = base64.b64encode((prefix + script).encode("utf-16le")).decode("ascii")
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)
    if res.returncode:
        return False, (res.stderr or res.stdout).strip() or "Windows Firewall operation failed."
    return True, res.stdout.strip()


def apply_windows_firewall_nic_lock(program_paths: list[str], allowed_ip: str) -> tuple[bool, str]:
    """Block outbound IPv4 from other source IPs for the listed programs."""
    if not is_windows_admin():
        return False, "Windows Firewall changes require Administrator."
    clean_paths = {}
    for path in program_paths:
        path = str(path or "").strip()
        if path and Path(path).is_file():
            full_path = str(Path(path).resolve())
            clean_paths.setdefault(os.path.normcase(full_path), full_path)
    if not clean_paths:
        return False, "No valid mihomo.exe binary path found."
    try:
        ranges = ",".join(compute_ipv4_complement_ranges(allowed_ip))
    except ValueError as exc:
        return False, f"Invalid IPv4 address: {exc}"

    paths = ",".join("'" + path.replace("'", "''") + "'" for path in clean_paths.values())
    # Add the replacement before removing the old rules so an update never opens an egress gap.
    return _run_firewall_script(
        "$added = @(); try { "
        f"foreach ($path in @({paths})) {{ "
        "$rule = New-Object -ComObject HNetCfg.FWRule; "
        "$rule.Name = 'ProxyPilot NIC Guard ' + [guid]::NewGuid().ToString(); "
        f"$rule.Grouping = '{FIREWALL_GUARD_GROUP}'; "
        "$rule.ApplicationName = $path; "
        "$rule.Protocol = 256; $rule.Direction = 2; $rule.Action = 0; "
        f"$rule.LocalAddresses = '{ranges}'; "
        "$rule.Profiles = 2147483647; $rule.Enabled = $true; "
        "$rules.Add($rule); $added += $rule.Name; "
        "} } catch { foreach ($name in $added) { $rules.Remove($name) }; throw }; "
        "foreach ($old in $guard) { $rules.Remove($old.Name) }"
    )


def remove_windows_firewall_nic_lock() -> tuple[bool, str]:
    """Remove the ProxyPilot group. An empty group already satisfies cleanup."""
    if not is_windows_admin():
        return False, "Windows Firewall changes require Administrator."
    ok, detail = _run_firewall_script("foreach ($old in $guard) { $rules.Remove($old.Name) }")
    return ok, detail or "Removed all ProxyPilot-NIC-Guard firewall rules."


def get_windows_firewall_nic_lock_status() -> dict[str, Any]:
    ok, output = _run_firewall_script(
        "$items = @(foreach ($r in $guard) { "
        "[pscustomobject]@{ name=$r.Name; enabled=[string]$r.Enabled; "
        "program=$r.ApplicationName; local=@($r.LocalAddresses -split ',') } "
        "}); ConvertTo-Json -InputObject $items -Compress"
    )
    try:
        items = json.loads(output) if ok else []
        return {"active": bool(items), "rules": items}
    except ValueError:
        return {"active": False, "rules": []}


def list_windows_default_routes() -> list[dict[str, str]]:
    """Return IPv4 default routes (0.0.0.0/0) sorted by total metric."""
    ps_script = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue "
        "| Sort-Object { $_.RouteMetric + $_.InterfaceMetric } "
        "| ForEach-Object { [PSCustomObject]@{ iface=[string]$_.InterfaceAlias; nexthop=[string]$_.NextHop; metric=($_.RouteMetric + $_.InterfaceMetric) } } "
        "| ConvertTo-Json -Compress"
    )
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=6,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if res.returncode != 0 or not res.stdout.strip():
            return []
        raw = json.loads(res.stdout)
        return [raw] if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
    except Exception:
        return []


def build_mihomo_core_config(
    local_port: int,
    proxy_entry: dict[str, Any],
    *,
    extra_proxies: list[dict[str, Any]] | None = None,
    proxy_groups: list[dict[str, Any]] | None = None,
    port_listeners: list[tuple[int, str]] | None = None,
    chain_entry_proxy: str | None = None,
    interface_name: str | None = None,
    extra_proxy_dns: list[str] | None = None,
) -> str:
    """Build a non-TUN Mihomo local-proxy config exposing mixed-port on 127.0.0.1."""
    clean_iface = str(interface_name or "").strip()
    proxies: list[dict[str, Any]] = []
    for raw_p in [proxy_entry, *(extra_proxies or [])]:
        p = dict(raw_p)
        if clean_iface and not p.get("dialer-proxy"):
            p["interface-name"] = clean_iface
        proxies.append(p)
    primary_name = proxy_entry["name"]
    rules = [f"MATCH,{primary_name}"]

    iface_line = f"interface-name: {_yaml_scalar(clean_iface)}\n" if clean_iface else ""
    groups_block = ""
    if proxy_groups:
        groups_block = "proxy-groups:\n" + dump_yaml_value(proxy_groups, 2) + "\n"

    listeners_block = ""
    if port_listeners:
        listener_items = [
            {
                "name": f"listener-{port}",
                "type": "mixed",
                "port": int(port),
                "listen": "127.0.0.1",
                "proxy": target_name,
            }
            for port, target_name in port_listeners
        ]
        listeners_block = "listeners:\n" + dump_yaml_value(listener_items, 2) + "\n"

    custom_proxy_dns: list[str] = []
    for raw_dns in extra_proxy_dns or ():
        item = str(raw_dns or "").strip()
        if not item:
            continue
        if clean_iface and "#" not in item and (item.startswith("https://") or item.startswith("tls://")):
            item = f"{item}#DIRECT"
        if item not in custom_proxy_dns:
            custom_proxy_dns.append(item)

    if chain_entry_proxy:
        dns_servers_block = (
            "  default-nameserver:\n"
            "    - 1.1.1.1\n"
            "    - 8.8.8.8\n"
            "  proxy-server-nameserver:\n"
            f"    - {json.dumps(f'https://1.1.1.1/dns-query#{chain_entry_proxy}')}\n"
            f"    - {json.dumps(f'https://8.8.8.8/dns-query#{chain_entry_proxy}')}\n"
            "  direct-nameserver:\n"
            f"    - {json.dumps(f'https://1.1.1.1/dns-query#{chain_entry_proxy}')}\n"
        )
    elif clean_iface:
        # Locked directly to a physical NIC: if subscription provides anti-poisoning DoH,
        # never mix 223.5.5.5 into proxy-server-nameserver so it cannot win the race with stale IPs.
        psn_list = custom_proxy_dns or [
            "https://223.5.5.5/dns-query#DIRECT",
            "https://1.12.12.12/dns-query#DIRECT",
        ]
        psn_yaml = "\n".join(f"    - {json.dumps(s)}" for s in psn_list)
        dns_servers_block = (
            "  default-nameserver:\n"
            "    - 223.5.5.5\n"
            "    - 119.29.29.29\n"
            "  proxy-server-nameserver:\n"
            f"{psn_yaml}\n"
            "  direct-nameserver:\n"
            '    - "https://223.5.5.5/dns-query#DIRECT"\n'
            '    - "https://1.12.12.12/dns-query#DIRECT"\n'
        )
    else:
        psn_list = custom_proxy_dns or ["223.5.5.5", "119.29.29.29"]
        psn_yaml = "\n".join(f"    - {json.dumps(s)}" for s in psn_list)
        dns_servers_block = (
            "  default-nameserver:\n"
            "    - 223.5.5.5\n"
            "    - 119.29.29.29\n"
            "  proxy-server-nameserver:\n"
            f"{psn_yaml}\n"
            "  direct-nameserver:\n"
            "    - 223.5.5.5\n"
            "    - 119.29.29.29\n"
        )

    return (
        f"mixed-port: {int(local_port)}\n"
        "bind-address: 127.0.0.1\n"
        "mode: rule\n"
        "log-level: info\n"
        "ipv6: false\n"
        "unified-delay: true\n"
        "tcp-concurrent: true\n"
        f"{iface_line}"
        "dns:\n"
        "  enable: true\n"
        "  ipv6: false\n"
        "  enhanced-mode: fake-ip\n"
        "  fake-ip-range: 198.18.0.1/16\n"
        "  respect-rules: true\n"
        f"{dns_servers_block}"
        "  nameserver:\n"
        f"    - {json.dumps(f'https://1.1.1.1/dns-query#{primary_name}')}\n"
        f"    - {json.dumps(f'https://8.8.8.8/dns-query#{primary_name}')}\n"
        f"{listeners_block}"
        "proxies:\n"
        f"{dump_yaml_value(proxies, 2)}\n"
        f"{groups_block}"
        "rules:\n"
        f"{dump_yaml_value(rules, 2)}\n"
    )


def _recv_http_header(sock: socket.socket) -> tuple[bytes, bytes]:
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(8192)
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > 65536:
            raise ValueError("HTTP header too large.")
    if b"\r\n\r\n" in buf:
        head, rest = buf.split(b"\r\n\r\n", 1)
        return bytes(head), bytes(rest)
    return bytes(buf), b""


def _relay_sockets(client_sock: socket.socket, remote_sock: socket.socket, initial_remote: bytes = b"") -> None:
    if initial_remote:
        client_sock.sendall(initial_remote)
    client_open = True
    remote_open = True
    while client_open or remote_open:
        read_from = []
        if client_open:
            read_from.append(client_sock)
        if remote_open:
            read_from.append(remote_sock)
        if not read_from:
            break
        readable, _, _ = select.select(read_from, [], [], 1.0)
        for source in readable:
            try:
                data = source.recv(32768)
            except OSError:
                data = b""
            if not data:
                if source is client_sock:
                    client_open = False
                    try:
                        remote_sock.shutdown(socket.SHUT_WR)
                    except OSError:
                        remote_open = False
                else:
                    remote_open = False
                    try:
                        client_sock.shutdown(socket.SHUT_WR)
                    except OSError:
                        client_open = False
                continue
            try:
                if source is client_sock:
                    remote_sock.sendall(data)
                else:
                    client_sock.sendall(data)
            except OSError:
                client_open = False
                remote_open = False
                break


def _socks5_connect(
    upstream_sock: socket.socket,
    target_host: str,
    target_port: int,
    username: str,
    password: str,
) -> None:
    methods = [0x00, 0x02] if username or password else [0x00]
    upstream_sock.sendall(bytes([0x05, len(methods), *methods]))
    ver_method = upstream_sock.recv(2)
    if len(ver_method) < 2 or ver_method[0] != 0x05:
        raise OSError("Invalid SOCKS5 greeting response.")
    chosen = ver_method[1]
    if chosen == 0xFF:
        raise OSError("SOCKS5 proxy rejected authentication methods.")
    if chosen == 0x02:
        u_bytes = username.encode("utf-8")
        p_bytes = password.encode("utf-8")
        if len(u_bytes) > 255 or len(p_bytes) > 255:
            raise ValueError("SOCKS5 username or password exceeds 255 bytes.")
        upstream_sock.sendall(bytes([0x01, len(u_bytes)]) + u_bytes + bytes([len(p_bytes)]) + p_bytes)
        auth_resp = upstream_sock.recv(2)
        if len(auth_resp) < 2 or auth_resp[1] != 0x00:
            raise PermissionError("SOCKS5 authentication failed.")

    try:
        ip_obj = ipaddress.ip_address(target_host)
        if ip_obj.version == 4:
            addr_part = b"\x01" + ip_obj.packed
        else:
            addr_part = b"\x04" + ip_obj.packed
    except ValueError:
        host_bytes = target_host.encode("idna")
        if len(host_bytes) > 255:
            raise ValueError("Target hostname too long.")
        addr_part = bytes([0x03, len(host_bytes)]) + host_bytes

    req = b"\x05\x01\x00" + addr_part + struct.pack("!H", target_port)
    upstream_sock.sendall(req)
    head = upstream_sock.recv(4)
    if len(head) < 4 or head[0] != 0x05:
        raise OSError("Invalid SOCKS5 connect reply.")
    if head[1] != 0x00:
        raise OSError(f"SOCKS5 connect failed with code {head[1]}.")
    atyp = head[3]
    if atyp == 0x01:
        _recv_exact(upstream_sock, 6)
    elif atyp == 0x04:
        _recv_exact(upstream_sock, 18)
    elif atyp == 0x03:
        ln = _recv_exact(upstream_sock, 1)[0]
        _recv_exact(upstream_sock, ln + 2)


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            raise OSError("Unexpected EOF from SOCKS5 upstream.")
        buf.extend(chunk)
    return bytes(buf)


class _BridgeServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address: tuple[str, int], bridge: "LocalProxyBridge") -> None:
        self.bridge = bridge
        super().__init__(address, _BridgeHandler)


class _BridgeHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        bridge: LocalProxyBridge = self.server.bridge
        try:
            self.request.settimeout(15)
            head, rest = _recv_http_header(self.request)
            if not head:
                return
            lines = head.split(b"\r\n")
            req_line = lines[0].decode("latin-1", errors="replace")
            parts = req_line.split(" ", 2)
            if len(parts) < 3:
                return
            method, target, version = parts[0].upper(), parts[1], parts[2]
            remote = bridge.open_upstream()
        except Exception:
            try:
                self.request.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
            return

        try:
            remote.settimeout(15)
            if bridge.upstream_type == "socks5":
                if method == "CONNECT":
                    host, port = _split_host_port_netloc(target)
                    port = port or 443
                    _socks5_connect(remote, host, port, bridge.username, bridge.password)
                    self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    self.request.settimeout(None)
                    remote.settimeout(None)
                    _relay_sockets(self.request, remote)
                else:
                    parsed = urllib.parse.urlsplit(target)
                    host = parsed.hostname or ""
                    port = parsed.port or (443 if parsed.scheme == "https" else 80)
                    _socks5_connect(remote, host, port, bridge.username, bridge.password)
                    path = parsed.path or "/"
                    if parsed.query:
                        path = f"{path}?{parsed.query}"
                    filtered = [
                        line
                        for line in lines[1:]
                        if not line.lower().startswith((b"proxy-connection:", b"proxy-authorization:"))
                    ]
                    out_head = f"{method} {path} {version}\r\n".encode("latin-1") + b"\r\n".join(filtered) + b"\r\n\r\n" + rest
                    remote.sendall(out_head)
                    self.request.settimeout(None)
                    remote.settimeout(None)
                    _relay_sockets(self.request, remote)
                return

            # HTTP / HTTPS upstream proxy
            auth_header = bridge.proxy_auth_header
            if method == "CONNECT":
                out_lines = [lines[0]]
                has_host = False
                for line in lines[1:]:
                    low = line.lower()
                    if low.startswith(b"proxy-authorization:") or low.startswith(b"proxy-connection:"):
                        continue
                    if low.startswith(b"host:"):
                        has_host = True
                    out_lines.append(line)
                if not has_host:
                    out_lines.append(f"Host: {target}".encode("latin-1"))
                if auth_header:
                    out_lines.append(auth_header)
                remote.sendall(b"\r\n".join(out_lines) + b"\r\n\r\n" + rest)
                up_head, up_rest = _recv_http_header(remote)
                first_resp = up_head.split(b"\r\n", 1)[0]
                if b" 200 " not in first_resp and not first_resp.endswith(b" 200"):
                    self.request.sendall(up_head + b"\r\n\r\n" + up_rest)
                    return
                self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                self.request.settimeout(None)
                remote.settimeout(None)
                _relay_sockets(self.request, remote, up_rest)
            else:
                out_lines = [lines[0]]
                for line in lines[1:]:
                    low = line.lower()
                    if low.startswith(b"proxy-authorization:"):
                        continue
                    out_lines.append(line)
                if auth_header:
                    out_lines.append(auth_header)
                remote.sendall(b"\r\n".join(out_lines) + b"\r\n\r\n" + rest)
                self.request.settimeout(None)
                remote.settimeout(None)
                _relay_sockets(self.request, remote)
        except Exception:
            try:
                self.request.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
        finally:
            try:
                remote.close()
            except OSError:
                pass


class LocalProxyBridge:
    """Pure-Python local HTTP proxy on 127.0.0.1 bridging to an HTTP/HTTPS/SOCKS5 upstream."""

    def __init__(
        self,
        local_port: int,
        upstream_type: str,
        upstream_host: str,
        upstream_port: int,
        username: str = "",
        password: str = "",
        tls: bool = False,
        sni: str = "",
        skip_cert_verify: bool = False,
        event_queue: queue.Queue | None = None,
    ) -> None:
        self.local_port = int(local_port)
        self.upstream_type = normalize_connection_type(upstream_type)
        self.upstream_host = upstream_host
        self.upstream_port = int(upstream_port)
        self.username = username
        self.password = password
        self.tls = tls
        self.sni = sni or upstream_host
        self.skip_cert_verify = skip_cert_verify
        self.event_queue = event_queue

        self._stop_event = threading.Event()
        self._ready_event = threading.Event()
        self._server: _BridgeServer | None = None
        self._thread = threading.Thread(target=self._run, daemon=True)

        self.proxy_auth_header = b""
        if self.username or self.password:
            token = base64.b64encode(f"{self.username}:{self.password}".encode("utf-8")).decode("ascii")
            self.proxy_auth_header = f"Proxy-Authorization: Basic {token}".encode("ascii")

        self._ssl_ctx: ssl.SSLContext | None = None
        if self.tls:
            ctx = ssl.create_default_context()
            if self.skip_cert_verify:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            self._ssl_ctx = ctx

    @property
    def is_alive(self) -> bool:
        return self._thread.is_alive() and not self._stop_event.is_set()

    @property
    def is_ready(self) -> bool:
        return self._ready_event.is_set() and self.is_alive

    def open_upstream(self) -> socket.socket:
        raw = socket.create_connection((self.upstream_host, self.upstream_port), timeout=10)
        if self._ssl_ctx is not None:
            try:
                return self._ssl_ctx.wrap_socket(raw, server_hostname=self.sni)
            except Exception:
                raw.close()
                raise
        return raw

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._server is not None:
            try:
                self._server.shutdown()
                self._server.server_close()
            except OSError:
                pass
        if self._thread.is_alive():
            self._thread.join(timeout=3)

    def _run(self) -> None:
        try:
            probe = self.open_upstream()
            probe.close()
            self._server = _BridgeServer(("127.0.0.1", self.local_port), self)
            self._ready_event.set()
            if self.event_queue is not None:
                self.event_queue.put(("ready", None, None))
            self._server.serve_forever(poll_interval=0.2)
        except OSError as exc:
            if self.event_queue is not None:
                self.event_queue.put(("error", "err_bridge_connect", {"error": str(exc)}))
        except Exception as exc:
            if self.event_queue is not None:
                self.event_queue.put(("error", "err_tunnel", {"error": str(exc)}))
        finally:
            if self._server is not None:
                try:
                    self._server.server_close()
                except OSError:
                    pass
            if self.event_queue is not None:
                self.event_queue.put(("stopped", None, None))


def extract_clash_proxy_server_nameservers(yaml_text: str) -> list[str]:
    """Extract dns.proxy-server-nameserver URLs/IPs from a Clash/Mihomo subscription YAML."""
    servers: list[str] = []
    lines = yaml_text.splitlines()
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped.startswith("proxy-server-nameserver:"):
            continue
        rest = stripped.split(":", 1)[1].strip()
        if rest.startswith("["):
            # Inline YAML list: ['https://...', 'https://...']
            inner = rest.strip("[]")
            for part in inner.split(","):
                item = part.strip().strip("'\"")
                if item and item not in servers:
                    servers.append(item)
        else:
            # Multi-line YAML list
            base_indent = len(line) - len(line.lstrip())
            for sub in lines[idx + 1 :]:
                if not sub.strip() or sub.strip().startswith("#"):
                    continue
                sub_indent = len(sub) - len(sub.lstrip())
                if sub_indent <= base_indent:
                    break
                s = sub.strip()
                if s.startswith("- "):
                    item = s[2:].strip().strip("'\"")
                    if item and item not in servers:
                        servers.append(item)
        break
    return servers


def build_mihomo_batch_probe_config(
    controller_port: int,
    proxies: list[dict[str, Any]],
    *,
    secret: str = "",
    interface_name: str | None = None,
    unified_delay: bool = True,
    extra_proxy_dns: list[str] | None = None,
) -> str:
    """Build a minimal Mihomo config exposing external-controller for batch node delay testing."""
    clean_iface = str(interface_name or "").strip()
    stamped: list[dict[str, Any]] = []
    for raw_p in proxies:
        p = dict(raw_p)
        if clean_iface and not p.get("dialer-proxy"):
            p["interface-name"] = clean_iface
        stamped.append(p)
    iface_line = f"interface-name: {_yaml_scalar(clean_iface)}\n" if clean_iface else ""
    secret_line = f"secret: {_yaml_scalar(secret)}\n" if secret else ""
    unified_line = "unified-delay: true\n" if unified_delay else "unified-delay: false\n"

    proxy_dns_list: list[str] = []
    for raw_dns in extra_proxy_dns or ():
        item = str(raw_dns or "").strip()
        if not item:
            continue
        if clean_iface and "#" not in item and (item.startswith("https://") or item.startswith("tls://")):
            item = f"{item}#DIRECT"
        if item not in proxy_dns_list:
            proxy_dns_list.append(item)

    if clean_iface:
        # Never mix domestic 223.5.5.5 into proxy-server-nameserver when the subscription
        # already provides anti-poisoning DoH servers — Mihomo queries them in parallel and
        # the faster domestic DNS would win the race and return stale/poisoned node IPs.
        if not proxy_dns_list:
            proxy_dns_list.extend(
                ("https://223.5.5.5/dns-query#DIRECT", "https://1.12.12.12/dns-query#DIRECT")
            )
        proxy_dns_yaml = "\n".join(f"    - {json.dumps(s)}" for s in proxy_dns_list)
        dns_servers_block = (
            "  default-nameserver:\n"
            "    - 223.5.5.5\n"
            "    - 119.29.29.29\n"
            "  proxy-server-nameserver:\n"
            f"{proxy_dns_yaml}\n"
            "  direct-nameserver:\n"
            '    - "https://223.5.5.5/dns-query#DIRECT"\n'
            '    - "https://1.12.12.12/dns-query#DIRECT"\n'
        )
    else:
        if not proxy_dns_list:
            proxy_dns_list.extend(("223.5.5.5", "119.29.29.29"))
        proxy_dns_yaml = "\n".join(f"    - {json.dumps(s)}" for s in proxy_dns_list)
        dns_servers_block = (
            "  default-nameserver:\n"
            "    - 223.5.5.5\n"
            "    - 119.29.29.29\n"
            "  proxy-server-nameserver:\n"
            f"{proxy_dns_yaml}\n"
            "  direct-nameserver:\n"
            "    - 223.5.5.5\n"
            "    - 119.29.29.29\n"
        )
    return (
        "mode: direct\n"
        "log-level: silent\n"
        "ipv6: false\n"
        f"{unified_line}"
        f"external-controller: 127.0.0.1:{int(controller_port)}\n"
        f"{secret_line}"
        f"{iface_line}"
        "dns:\n"
        "  enable: true\n"
        "  ipv6: false\n"
        "  enhanced-mode: normal\n"
        f"{dns_servers_block}"
        "proxies:\n"
        f"{dump_yaml_value(stamped, 2)}\n"
        "rules:\n"
        '  - "MATCH,DIRECT"\n'
    )


def probe_tcp_latency(
    host: str,
    port: int,
    *,
    timeout: float = 4.0,
    source_ip: str = "",
) -> tuple[int | None, str]:
    """Measure TCP handshake latency (ms), optionally bound to a specific local IPv4 address."""
    clean_host = str(host or "").strip()
    if not clean_host:
        return None, "missing host"
    try:
        port_int = int(port)
    except (TypeError, ValueError):
        return None, "invalid port"
    t0 = time.monotonic()
    try:
        src = (source_ip, 0) if source_ip else None
        with socket.create_connection((clean_host, port_int), timeout=timeout, source_address=src):
            ms = max(1, int(round((time.monotonic() - t0) * 1000)))
            return ms, ""
    except OSError as exc:
        return None, str(exc)


def _pick_free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def batch_test_nodes_via_mihomo(
    mihomo_exe: Path | str | None,
    entries: list[tuple[int, dict[str, Any]]],
    *,
    interface_name: str = "",
    source_ip: str = "",
    test_url: str = "http://www.gstatic.com/generate_204",
    timeout_ms: int = 5000,
    max_workers: int = 8,
    unified_delay: bool = True,
    extra_proxy_dns: list[str] | None = None,
    stop_event: threading.Event | None = None,
    on_result: Callable[[int, int | None, str], None] | None = None,
) -> dict[int, tuple[int | None, str]]:
    """Batch-test proxy entries through a single temporary Mihomo controller bound to interface_name.

    Returns {entry_idx: (delay_ms_or_None, error_msg)}.
    """
    results: dict[int, tuple[int | None, str]] = {}
    lock = threading.Lock()

    def _emit(idx: int, delay: int | None, err: str) -> None:
        with lock:
            results[idx] = (delay, err)
        if on_result is not None:
            try:
                on_result(idx, delay, err)
            except Exception:
                pass

    ssh_items: list[tuple[int, dict[str, Any]]] = []
    mihomo_proxies: list[tuple[int, str, dict[str, Any]]] = []
    for idx, entry in entries:
        if stop_event is not None and stop_event.is_set():
            return results
        ctype = normalize_connection_type(str(entry.get("connection_type", "ssh")))
        node = entry.get("node") or {}
        if ctype == "ssh":
            ssh_items.append((idx, node))
            continue
        probe_name = f"probe-{idx}"
        try:
            pdict = build_mihomo_proxy_dict(
                probe_name,
                ctype,
                node=node,
            )
            mihomo_proxies.append((idx, probe_name, pdict))
        except Exception as exc:
            _emit(idx, None, str(exc))

    # 1) Direct TCP probe for SSH entries (bound to source_ip if NIC locked)
    if ssh_items and not (stop_event is not None and stop_event.is_set()):
        with ThreadPoolExecutor(max_workers=min(8, len(ssh_items))) as pool:
            futs = {
                pool.submit(
                    probe_tcp_latency,
                    str(node.get("server", "")),
                    int(str(node.get("port", "22") or "22")),
                    timeout=max(1.0, timeout_ms / 1000.0),
                    source_ip=source_ip,
                ): idx
                for idx, node in ssh_items
            }
            for fut in as_completed(futs):
                if stop_event is not None and stop_event.is_set():
                    break
                idx = futs[fut]
                try:
                    ms, err = fut.result()
                except Exception as exc:
                    ms, err = None, str(exc)
                _emit(idx, ms, err)

    if not mihomo_proxies or (stop_event is not None and stop_event.is_set()):
        return results

    exe_path = Path(str(mihomo_exe or ""))
    if not exe_path.is_file():
        for idx, _name, _pdict in mihomo_proxies:
            _emit(idx, None, "mihomo.exe not found")
        return results

    ctrl_port = _pick_free_local_port()
    secret = secrets.token_hex(8)
    cfg_text = build_mihomo_batch_probe_config(
        ctrl_port,
        [pdict for _, _, pdict in mihomo_proxies],
        secret=secret,
        interface_name=interface_name or None,
        unified_delay=unified_delay,
        extra_proxy_dns=extra_proxy_dns,
    )
    tmp_path: Path | None = None
    proc: subprocess.Popen | None = None
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    headers = {"Authorization": f"Bearer {secret}"}
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            prefix="proxypilot-probe-",
            suffix=".yaml",
            delete=False,
        ) as fh:
            fh.write(cfg_text)
            tmp_path = Path(fh.name)

        proc = subprocess.Popen(
            [str(exe_path), "-d", str(tmp_path.parent), "-f", str(tmp_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        # Wait for controller /version
        ready = False
        deadline = time.monotonic() + 7.0
        while time.monotonic() < deadline:
            if stop_event is not None and stop_event.is_set():
                return results
            if proc.poll() is not None:
                err_tail = ""
                try:
                    err_tail = (proc.stderr.read() or b"").decode("utf-8", errors="replace").strip()[-240:]
                except Exception:
                    pass
                for idx, _name, _pdict in mihomo_proxies:
                    _emit(idx, None, err_tail or f"mihomo exited ({proc.returncode})")
                return results
            try:
                req = urllib.request.Request(f"http://127.0.0.1:{ctrl_port}/version", headers=headers)
                with opener.open(req, timeout=0.6) as resp:
                    if resp.status == 200:
                        ready = True
                        break
            except Exception:
                time.sleep(0.12)
        if not ready:
            for idx, _name, _pdict in mihomo_proxies:
                _emit(idx, None, "mihomo controller start timeout")
            return results

        encoded_url = urllib.parse.quote(test_url, safe="")
        http_timeout = max(2.0, timeout_ms / 1000.0 + 1.5)

        def _probe_one(probe_name: str) -> tuple[int | None, str]:
            if stop_event is not None and stop_event.is_set():
                return None, "cancelled"
            qname = urllib.parse.quote(probe_name, safe="")
            api_url = (
                f"http://127.0.0.1:{ctrl_port}/proxies/{qname}/delay"
                f"?timeout={int(timeout_ms)}&url={encoded_url}"
            )
            req = urllib.request.Request(api_url, headers=headers)
            try:
                with opener.open(req, timeout=http_timeout) as resp:
                    payload = json.loads(resp.read().decode("utf-8", errors="replace"))
                    delay = int(payload.get("delay", 0))
                    if delay > 0:
                        return delay, ""
                    return None, str(payload.get("message") or "no delay")
            except urllib.error.HTTPError as exc:
                try:
                    body = json.loads(exc.read().decode("utf-8", errors="replace"))
                    msg = str(body.get("message") or f"HTTP {exc.code}")
                except Exception:
                    msg = f"HTTP {exc.code}"
                return None, msg
            except Exception as exc:
                return None, str(exc)

        workers = max(1, min(int(max_workers), len(mihomo_proxies)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futs = {
                pool.submit(_probe_one, probe_name): idx
                for idx, probe_name, _pdict in mihomo_proxies
            }
            for fut in as_completed(futs):
                if stop_event is not None and stop_event.is_set():
                    break
                idx = futs[fut]
                try:
                    ms, err = fut.result()
                except Exception as exc:
                    ms, err = None, str(exc)
                _emit(idx, ms, err)
    finally:
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=2.0)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
    return results


def batch_check_google_via_mihomo(
    mihomo_exe: Path | str | None,
    entries: list[tuple[int, dict[str, Any]]],
    *,
    interface_name: str = "",
    extra_proxy_dns: list[str] | None = None,
    timeout: float = 6.5,
    stop_event: threading.Event | None = None,
    on_result: Callable[[int, Any], None] | None = None,
) -> dict[int, Any]:
    """Spin up a single temporary Mihomo with per-node local mixed listeners and run probe_google_geo concurrently."""
    from exit_guard import GoogleGeoInfo, probe_google_geo

    results: dict[int, Any] = {}
    exe_path = Path(str(mihomo_exe or ""))
    if not exe_path.is_file() or not entries:
        return results

    built: list[tuple[int, int, str, dict[str, Any]]] = []
    used_ports: set[int] = set()
    for idx, entry in entries:
        ctype = normalize_connection_type(str(entry.get("connection_type", "ssh")))
        if ctype == "ssh":
            continue
        pname = f"gcheck-{idx}"
        try:
            pdict = build_mihomo_proxy_dict(pname, ctype, node=entry.get("node") or {})
        except Exception as exc:
            info = GoogleGeoInfo(error=str(exc))
            results[idx] = info
            if on_result:
                on_result(idx, info)
            continue
        port = _pick_free_local_port()
        while port in used_ports:
            port = _pick_free_local_port()
        used_ports.add(port)
        built.append((idx, port, pname, pdict))

    if not built:
        return results

    main_port = _pick_free_local_port()
    while main_port in used_ports:
        main_port = _pick_free_local_port()
    port_listeners = [(port, pname) for _idx, port, pname, _pdict in built]
    cfg_text = build_mihomo_core_config(
        main_port,
        built[0][3],
        extra_proxies=[pdict for _idx, _port, _pname, pdict in built[1:]],
        port_listeners=port_listeners,
        interface_name=interface_name or None,
        extra_proxy_dns=extra_proxy_dns,
    )

    tmp_path: Path | None = None
    proc: subprocess.Popen | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", prefix="proxypilot-gcheck-", suffix=".yaml", delete=False
        ) as fh:
            fh.write(cfg_text)
            tmp_path = Path(fh.name)
        proc = subprocess.Popen(
            [str(exe_path), "-d", str(tmp_path.parent), "-f", str(tmp_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        # Wait for first listener port to open
        first_port = built[0][1]
        deadline = time.monotonic() + 7.0
        ready = False
        while time.monotonic() < deadline:
            if stop_event is not None and stop_event.is_set():
                return results
            if proc.poll() is not None:
                return results
            try:
                with socket.create_connection(("127.0.0.1", first_port), timeout=0.4):
                    ready = True
                    break
            except OSError:
                time.sleep(0.12)
        if not ready:
            return results

        def _probe_one(port: int) -> GoogleGeoInfo:
            if stop_event is not None and stop_event.is_set():
                return GoogleGeoInfo(error="cancelled")
            return probe_google_geo(f"http://127.0.0.1:{port}", timeout=timeout)

        with ThreadPoolExecutor(max_workers=min(5, len(built))) as pool:
            futs = {pool.submit(_probe_one, port): idx for idx, port, _pname, _pdict in built}
            for fut in as_completed(futs):
                if stop_event is not None and stop_event.is_set():
                    break
                idx = futs[fut]
                try:
                    info = fut.result()
                except Exception as exc:
                    info = GoogleGeoInfo(error=str(exc))
                results[idx] = info
                if on_result:
                    try:
                        on_result(idx, info)
                    except Exception:
                        pass
    finally:
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=2.0)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
    return results
