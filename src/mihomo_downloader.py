"""One-click Mihomo (Clash.Meta) Windows binary downloader and installer."""

from __future__ import annotations

import json
import os
import platform
import shutil
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Callable

MIHOMO_RELEASES_API = "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest"
USER_AGENT = "ProxyPilot-MihomoDownloader/1.0"


def detect_windows_arch() -> str:
    machine = (platform.machine() or "").lower()
    if "arm64" in machine or "aarch64" in machine:
        return "arm64"
    if machine in ("x86", "i386", "i686"):
        return "386"
    return "amd64"


def default_mihomo_install_path(fallback_dir: Path | None = None) -> Path:
    if getattr(sys, "frozen", False):
        base_dir = Path(sys.executable).resolve().parent
    else:
        base_dir = Path(__file__).resolve().parent.parent
    preferred = base_dir / "bin" / "mihomo.exe"
    try:
        preferred.parent.mkdir(parents=True, exist_ok=True)
        probe = preferred.parent / ".proxypilot_write_test"
        probe.write_bytes(b"")
        probe.unlink(missing_ok=True)
        return preferred
    except OSError:
        if fallback_dir is not None:
            fb = fallback_dir / "bin" / "mihomo.exe"
            fb.parent.mkdir(parents=True, exist_ok=True)
            return fb
        raise


def build_download_url(raw_url: str, mirror_prefix: str = "") -> str:
    url = raw_url.strip()
    prefix = mirror_prefix.strip()
    if not prefix:
        return url
    if not prefix.startswith(("http://", "https://")):
        prefix = f"https://{prefix}"
    if not prefix.endswith("/"):
        prefix += "/"
    return f"{prefix}{url}"


def select_windows_mihomo_asset(assets: list[dict], arch: str = "amd64") -> tuple[str, str, int]:
    """Select the best Windows .zip release asset for the given CPU architecture."""
    arch_l = (arch or "amd64").lower()
    candidates: list[tuple[int, str, str, int]] = []
    for item in assets:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", "")).strip()
        url = str(item.get("browser_download_url", "")).strip()
        size = int(item.get("size") or 0)
        low = name.lower()
        if not name or not url or not low.endswith(".zip"):
            continue
        if f"windows-{arch_l}" not in low:
            continue
        if "alpha" in low or "go120" in low:
            priority = 90
        elif "compatible" in low:
            priority = 10
        elif f"windows-{arch_l}-v1-" in low:
            priority = 20
        elif any(tag in low for tag in ("-v2-", "-v3-", "-v4-")):
            priority = 40
        else:
            priority = 15
        candidates.append((priority, name, url, size))

    if not candidates:
        raise ValueError(f"No Windows ({arch_l}) .zip asset found in Mihomo release.")
    candidates.sort(key=lambda row: (row[0], row[1]))
    _, best_name, best_url, best_size = candidates[0]
    return best_name, best_url, best_size


def extract_mihomo_exe_from_zip(zip_path: Path, target_path: Path) -> Path:
    """Safely extract the mihomo .exe binary from a downloaded .zip archive."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "r") as zf:
        exe_entries = [
            info
            for info in zf.infolist()
            if not info.is_dir() and info.filename.lower().endswith(".exe")
        ]
        if not exe_entries:
            raise ValueError("Downloaded archive does not contain a .exe binary.")
        exe_entries.sort(
            key=lambda info: (0 if "mihomo" in Path(info.filename).name.lower() else 1, len(info.filename))
        )
        chosen = exe_entries[0]

        fd, tmp_name = tempfile.mkstemp(prefix="mihomo-", suffix=".tmp.exe", dir=str(target_path.parent))
        os.close(fd)
        tmp_path = Path(tmp_name)
        try:
            with zf.open(chosen, "r") as src, tmp_path.open("wb") as dst:
                shutil.copyfileobj(src, dst, length=256 * 1024)
            if tmp_path.stat().st_size < 1024:
                raise ValueError("Extracted binary is unexpectedly small.")
            os.replace(tmp_path, target_path)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise
    return target_path


def _build_opener(proxy_url: str = "") -> urllib.request.OpenerDirector:
    handlers: list[urllib.request.BaseHandler] = []
    proxy = proxy_url.strip()
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    return urllib.request.build_opener(*handlers)


def fetch_latest_mihomo_release(
    *,
    arch: str | None = None,
    proxy_url: str = "",
    timeout: float = 20.0,
) -> tuple[str, str, str, int]:
    """Return (tag_name, asset_name, download_url, size_bytes) for latest Mihomo release."""
    opener = _build_opener(proxy_url)
    req = urllib.request.Request(
        MIHOMO_RELEASES_API,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/vnd.github+json",
        },
    )
    with opener.open(req, timeout=timeout) as resp:
        payload = json.loads(resp.read().decode("utf-8", errors="replace"))
    tag = str(payload.get("tag_name", "")).strip() or "latest"
    assets = payload.get("assets") or []
    asset_name, download_url, size = select_windows_mihomo_asset(assets, arch=arch or detect_windows_arch())
    return tag, asset_name, download_url, size


def download_mihomo_core(
    target_path: Path,
    *,
    mirror_prefix: str = "",
    proxy_url: str = "",
    arch: str | None = None,
    timeout: float = 30.0,
    progress_callback: Callable[[str, int, int], None] | None = None,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[Path, str]:
    """Download and install the latest Mihomo Windows binary to target_path.

    Returns (installed_path, release_tag).
    """
    if progress_callback:
        progress_callback("fetching", 0, 0)
    tag, asset_name, raw_url, expected_size = fetch_latest_mihomo_release(
        arch=arch,
        proxy_url=proxy_url,
        timeout=min(timeout, 20.0),
    )
    if cancel_check and cancel_check():
        raise InterruptedError("Download cancelled.")

    final_url = build_download_url(raw_url, mirror_prefix=mirror_prefix)
    opener = _build_opener(proxy_url)
    req = urllib.request.Request(final_url, headers={"User-Agent": USER_AGENT})

    target_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_zip_name = tempfile.mkstemp(prefix="mihomo-dl-", suffix=".zip", dir=str(target_path.parent))
    os.close(fd)
    tmp_zip = Path(tmp_zip_name)
    try:
        with opener.open(req, timeout=timeout) as resp, tmp_zip.open("wb") as out:
            header_len = resp.headers.get("Content-Length")
            total = int(header_len) if header_len and header_len.isdigit() else expected_size
            downloaded = 0
            if progress_callback:
                progress_callback(f"downloading:{asset_name}", 0, total)
            while True:
                if cancel_check and cancel_check():
                    raise InterruptedError("Download cancelled.")
                chunk = resp.read(128 * 1024)
                if not chunk:
                    break
                out.write(chunk)
                downloaded += len(chunk)
                if progress_callback:
                    progress_callback(f"downloading:{asset_name}", downloaded, total)

        if progress_callback:
            progress_callback("extracting", 1, 1)
        installed = extract_mihomo_exe_from_zip(tmp_zip, target_path)
        if progress_callback:
            progress_callback(f"done:{tag}", 1, 1)
        return installed, tag
    finally:
        tmp_zip.unlink(missing_ok=True)
