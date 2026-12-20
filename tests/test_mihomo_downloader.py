"""Unit tests for the built-in Mihomo core downloader."""

from __future__ import annotations

import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

_SRC = str(Path(__file__).resolve().parent.parent / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from mihomo_downloader import (
    build_download_url,
    extract_mihomo_exe_from_zip,
    select_windows_mihomo_asset,
)


class MihomoDownloaderTests(unittest.TestCase):
    def test_select_windows_amd64_prefers_compatible_zip(self) -> None:
        assets = [
            {
                "name": "mihomo-linux-amd64-v1.19.0.gz",
                "browser_download_url": "https://example.com/linux.gz",
                "size": 100,
            },
            {
                "name": "mihomo-windows-amd64-v3-v1.19.0.zip",
                "browser_download_url": "https://example.com/win-v3.zip",
                "size": 200,
            },
            {
                "name": "mihomo-windows-amd64-compatible-v1.19.0.zip",
                "browser_download_url": "https://example.com/win-compat.zip",
                "size": 300,
            },
            {
                "name": "mihomo-windows-amd64-v1.19.0.zip",
                "browser_download_url": "https://example.com/win-default.zip",
                "size": 250,
            },
        ]
        name, url, size = select_windows_mihomo_asset(assets, arch="amd64")
        self.assertEqual(name, "mihomo-windows-amd64-compatible-v1.19.0.zip")
        self.assertEqual(url, "https://example.com/win-compat.zip")
        self.assertEqual(size, 300)

    def test_select_windows_asset_raises_when_missing(self) -> None:
        with self.assertRaises(ValueError):
            select_windows_mihomo_asset(
                [{"name": "mihomo-darwin-arm64.gz", "browser_download_url": "https://example.com/mac.gz"}],
                arch="amd64",
            )

    def test_build_download_url_with_and_without_mirror(self) -> None:
        raw = "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.0/mihomo.zip"
        self.assertEqual(build_download_url(raw, ""), raw)
        self.assertEqual(
            build_download_url(raw, "https://gh-proxy.com"),
            f"https://gh-proxy.com/{raw}",
        )
        self.assertEqual(
            build_download_url(raw, "gh-proxy.com/"),
            f"https://gh-proxy.com/{raw}",
        )

    def test_extract_mihomo_exe_from_zip_installs_atomically(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "mihomo.zip"
            payload = b"MZ" + b"\x00" * 2048
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("nested/mihomo-windows-amd64-compatible.exe", payload)
                zf.writestr("README.txt", "hello")
            target = root / "bin" / "mihomo.exe"
            installed = extract_mihomo_exe_from_zip(archive, target)
            self.assertEqual(installed, target)
            self.assertTrue(target.is_file())
            self.assertEqual(target.read_bytes(), payload)

    def test_extract_mihomo_exe_from_zip_rejects_missing_exe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "empty.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("LICENSE", "GPLv3")
            with self.assertRaises(ValueError):
                extract_mihomo_exe_from_zip(archive, root / "bin" / "mihomo.exe")


if __name__ == "__main__":
    unittest.main()
