"""GitHub Releases auto-updater with mandatory SHA-256 verification and safe Windows self-replace."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from exit_guard import strip_pyinstaller_env
from mihomo_downloader import (
    build_download_url,
    compute_file_sha256,
    parse_sha256_digest,
)

APP_VERSION = "1.3.0"
APP_RELEASES_API = "https://api.github.com/repos/linuxlemon256/ProxyPilot/releases/latest"
APP_RELEASES_PAGE = "https://github.com/linuxlemon256/ProxyPilot/releases"
UPDATER_USER_AGENT = f"ProxyPilot-Updater/{APP_VERSION}"


@dataclass(frozen=True)
class AppReleaseInfo:
    tag: str
    version: str
    html_url: str
    notes: str
    asset_name: str
    download_url: str
    size: int
    sha256: str = ""
    sha256_asset_url: str = ""


def parse_version_tuple(version_text: str) -> tuple[int, ...]:
    """Parse a version/tag string like 'v1.2.3' into a comparable integer tuple."""
    cleaned = (version_text or "").strip()
    if cleaned.lower().startswith("v"):
        cleaned = cleaned[1:]
    core = cleaned.split("-", 1)[0].split("+", 1)[0]
    nums = [int(part) for part in re.findall(r"\d+", core)]
    return tuple(nums) if nums else (0,)


def is_newer_version(latest_tag: str, current_version: str = APP_VERSION) -> bool:
    """Return True if latest_tag represents a strictly newer version than current_version."""
    a = list(parse_version_tuple(latest_tag))
    b = list(parse_version_tuple(current_version))
    max_len = max(len(a), len(b))
    a.extend([0] * (max_len - len(a)))
    b.extend([0] * (max_len - len(b)))
    return tuple(a) > tuple(b)


def parse_sha256_file_text(content: str, target_filename: str = "ProxyPilot.exe") -> str:
    """Parse a .sha256 checksum file ('<64-hex>  ProxyPilot.exe' or bare '<64-hex>')."""
    target_l = target_filename.lower()
    fallback = ""
    for line in (content or "").splitlines():
        s = line.strip()
        if not s:
            continue
        parts = s.split()
        candidate = parse_sha256_digest(parts[0])
        if not candidate:
            continue
        if len(parts) >= 2 and Path(parts[-1].lstrip("*")).name.lower() == target_l:
            return candidate
        if not fallback:
            fallback = candidate
    return fallback


def _build_opener(proxy_url: str = "") -> urllib.request.OpenerDirector:
    handlers: list[urllib.request.BaseHandler] = []
    proxy = (proxy_url or "").strip()
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    return urllib.request.build_opener(*handlers)


def select_app_release_asset(payload: dict) -> AppReleaseInfo:
    """Extract ProxyPilot.exe release asset metadata from a GitHub Release API payload."""
    tag = str(payload.get("tag_name", "")).strip()
    if not tag:
        raise ValueError("GitHub Release payload is missing tag_name.")
    html_url = str(payload.get("html_url", "")).strip() or APP_RELEASES_PAGE
    notes = str(payload.get("body", "") or "").strip()
    assets = payload.get("assets") or []

    exe_asset: dict | None = None
    sha_asset_url = ""
    for item in assets:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", "")).strip()
        url = str(item.get("browser_download_url", "")).strip()
        low = name.lower()
        if low == "proxypilot.exe" and url:
            exe_asset = item
        elif low.endswith(".exe") and "proxypilot" in low and url and exe_asset is None:
            exe_asset = item
        elif low in ("proxypilot.exe.sha256", "sha256sums.txt") and url:
            sha_asset_url = url

    if exe_asset is None:
        raise ValueError(f"Release {tag} does not contain a ProxyPilot.exe asset.")

    return AppReleaseInfo(
        tag=tag,
        version=tag.lstrip("vV"),
        html_url=html_url,
        notes=notes,
        asset_name=str(exe_asset.get("name", "")).strip(),
        download_url=str(exe_asset.get("browser_download_url", "")).strip(),
        size=int(exe_asset.get("size") or 0),
        sha256=parse_sha256_digest(str(exe_asset.get("digest", ""))),
        sha256_asset_url=sha_asset_url,
    )


def fetch_latest_app_release(
    *,
    proxy_url: str = "",
    timeout: float = 15.0,
) -> AppReleaseInfo:
    """Query GitHub Releases API directly for the latest ProxyPilot release."""
    opener = _build_opener(proxy_url)
    req = urllib.request.Request(
        APP_RELEASES_API,
        headers={
            "User-Agent": UPDATER_USER_AGENT,
            "Accept": "application/vnd.github+json",
        },
    )
    with opener.open(req, timeout=timeout) as resp:
        payload = json.loads(resp.read().decode("utf-8", errors="replace"))
    info = select_app_release_asset(payload)

    if not info.sha256 and info.sha256_asset_url:
        try:
            sha_req = urllib.request.Request(
                info.sha256_asset_url,
                headers={"User-Agent": UPDATER_USER_AGENT},
            )
            with opener.open(sha_req, timeout=min(timeout, 12.0)) as sha_resp:
                sha_text = sha_resp.read(4096).decode("utf-8", errors="replace")
            parsed = parse_sha256_file_text(sha_text, info.asset_name)
            if parsed:
                info = AppReleaseInfo(
                    tag=info.tag,
                    version=info.version,
                    html_url=info.html_url,
                    notes=info.notes,
                    asset_name=info.asset_name,
                    download_url=info.download_url,
                    size=info.size,
                    sha256=parsed,
                    sha256_asset_url=info.sha256_asset_url,
                )
        except Exception:
            pass
    return info


def verify_staged_executable(
    exe_path: Path,
    *,
    expected_size: int = 0,
    expected_sha256: str = "",
    require_sha256: bool = True,
) -> str:
    """Verify PE magic header, byte size, and SHA-256 checksum of a downloaded ProxyPilot.exe."""
    actual_size = exe_path.stat().st_size
    if actual_size < 1024 * 100:
        raise ValueError("Downloaded executable is unexpectedly small.")
    if expected_size > 0 and actual_size != expected_size:
        raise ValueError(
            f"Downloaded file size mismatch (expected {expected_size} bytes, got {actual_size} bytes)."
        )
    with exe_path.open("rb") as handle:
        if handle.read(2) != b"MZ":
            raise ValueError("Downloaded file is not a valid Windows PE executable.")
    actual_sha = compute_file_sha256(exe_path)
    expected = parse_sha256_digest(expected_sha256)
    if require_sha256 and not expected:
        raise ValueError("Missing official SHA-256 checksum; refusing unverified self-update.")
    if expected and actual_sha != expected:
        raise ValueError(f"SHA-256 verification failed! Expected {expected}, got {actual_sha}.")
    return actual_sha


def download_app_update(
    release: AppReleaseInfo,
    staging_dir: Path,
    *,
    mirror_prefix: str = "",
    proxy_url: str = "",
    timeout: float = 45.0,
    progress_callback: Callable[[int, int], None] | None = None,
    cancel_check: Callable[[], bool] | None = None,
) -> Path:
    """Download and SHA-256-verify the release ProxyPilot.exe into staging_dir."""
    if not release.sha256:
        raise ValueError("Official release did not provide a SHA-256 checksum; update aborted.")

    staging_dir.mkdir(parents=True, exist_ok=True)
    final_url = build_download_url(release.download_url, mirror_prefix=mirror_prefix)
    opener = _build_opener(proxy_url)
    req = urllib.request.Request(final_url, headers={"User-Agent": UPDATER_USER_AGENT})

    fd, tmp_name = tempfile.mkstemp(prefix="ProxyPilot-update-", suffix=".tmp.exe", dir=str(staging_dir))
    os.close(fd)
    tmp_path = Path(tmp_name)
    staged_path = staging_dir / f"ProxyPilot-{release.tag}.update.exe"
    try:
        with opener.open(req, timeout=timeout) as resp, tmp_path.open("wb") as out:
            header_len = resp.headers.get("Content-Length")
            total = int(header_len) if header_len and header_len.isdigit() else release.size
            downloaded = 0
            if progress_callback:
                progress_callback(0, total)
            while True:
                if cancel_check and cancel_check():
                    raise InterruptedError("Update download cancelled.")
                chunk = resp.read(128 * 1024)
                if not chunk:
                    break
                out.write(chunk)
                downloaded += len(chunk)
                if progress_callback:
                    progress_callback(downloaded, total)

        verify_staged_executable(
            tmp_path,
            expected_size=release.size,
            expected_sha256=release.sha256,
            require_sha256=True,
        )
        os.replace(tmp_path, staged_path)
        return staged_path
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def build_windows_self_update_script(
    current_exe: Path,
    staged_exe: Path,
    parent_pid: int,
) -> str:
    """Build a Windows .cmd script that waits for parent_pid to exit, swaps the exe atomically, and relaunches."""
    cur = str(current_exe.resolve())
    new = str(staged_exe.resolve())
    bak = f"{cur}.old"
    return (
        "@echo off\r\n"
        "setlocal\r\n"
        f'set "TARGET={cur}"\r\n'
        f'set "STAGED={new}"\r\n'
        f'set "BACKUP={bak}"\r\n'
        f"set PID={int(parent_pid)}\r\n"
        "set /a TRIES=0\r\n"
        ":waitloop\r\n"
        'tasklist /FI "PID eq %PID%" /NH 2>nul | findstr /R /C:" %PID% " >nul\r\n'
        "if not errorlevel 1 (\r\n"
        "  set /a TRIES+=1\r\n"
        "  if %TRIES% GEQ 60 goto fail\r\n"
        "  timeout /t 1 /nobreak >nul\r\n"
        "  goto waitloop\r\n"
        ")\r\n"
        'if exist "%BACKUP%" del /f /q "%BACKUP%" >nul 2>&1\r\n'
        'move /y "%TARGET%" "%BACKUP%" >nul 2>&1\r\n'
        "if errorlevel 1 goto fail\r\n"
        'move /y "%STAGED%" "%TARGET%" >nul 2>&1\r\n'
        "if errorlevel 1 (\r\n"
        '  move /y "%BACKUP%" "%TARGET%" >nul 2>&1\r\n'
        "  goto fail\r\n"
        ")\r\n"
        'del /f /q "%BACKUP%" >nul 2>&1\r\n'
        'start "" "%TARGET%"\r\n'
        ":fail\r\n"
        '(goto) 2>nul & del /f /q "%~f0"\r\n'
    )


def launch_windows_self_update(
    current_exe: Path,
    staged_exe: Path,
    *,
    parent_pid: int | None = None,
) -> Path:
    """Write and launch the detached self-update helper script on Windows."""
    if sys.platform != "win32":
        raise OSError("Self-update binary replacement is only supported on Windows.")
    pid = os.getpid() if parent_pid is None else int(parent_pid)
    script_text = build_windows_self_update_script(current_exe, staged_exe, pid)
    fd, script_name = tempfile.mkstemp(prefix="proxypilot-updater-", suffix=".cmd")
    os.close(fd)
    script_path = Path(script_name)
    script_path.write_text(script_text, encoding="mbcs", errors="replace")

    cmd_exe = os.environ.get("COMSPEC", "cmd.exe")
    clean_env = strip_pyinstaller_env(os.environ)
    flags = (
        getattr(subprocess, "CREATE_NO_WINDOW", 0)
        | getattr(subprocess, "DETACHED_PROCESS", 0)
        | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    )
    subprocess.Popen(
        [cmd_exe, "/c", str(script_path)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=clean_env,
        creationflags=flags,
        close_fds=True,
    )
    return script_path
