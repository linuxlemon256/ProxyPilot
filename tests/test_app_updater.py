"""Unit tests for the GitHub Releases SHA-256 verified auto-updater."""

from __future__ import annotations

import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

_SRC = str(Path(__file__).resolve().parent.parent / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from app_updater import (
    build_windows_self_update_script,
    is_newer_version,
    parse_sha256_file_text,
    parse_version_tuple,
    select_app_release_asset,
    verify_staged_executable,
)


class AppUpdaterTests(unittest.TestCase):
    def test_version_comparison(self) -> None:
        self.assertEqual(parse_version_tuple("v1.2.10"), (1, 2, 10))
        self.assertTrue(is_newer_version("v1.3.0", "1.2.2"))
        self.assertTrue(is_newer_version("v1.2.10", "1.2.2"))
        self.assertTrue(is_newer_version("v2.0", "1.9.9"))
        self.assertFalse(is_newer_version("v1.3.0", "1.3.0"))
        self.assertFalse(is_newer_version("v1.2.2", "1.3.0"))

    def test_parse_sha256_file_text(self) -> None:
        h = "a1b2c3d4" * 8
        content = f"{h.upper()}  ProxyPilot.exe\n"
        self.assertEqual(parse_sha256_file_text(content, "ProxyPilot.exe"), h)
        self.assertEqual(parse_sha256_file_text(h, "ProxyPilot.exe"), h)

    def test_select_app_release_asset(self) -> None:
        h = "f" * 64
        payload = {
            "tag_name": "v1.3.0",
            "html_url": "https://github.com/linuxlemon256/ProxyPilot/releases/tag/v1.3.0",
            "body": "Release notes here",
            "assets": [
                {
                    "name": "ProxyPilot.exe",
                    "browser_download_url": "https://example.com/ProxyPilot.exe",
                    "size": 19000000,
                    "digest": f"sha256:{h}",
                },
                {
                    "name": "ProxyPilot.exe.sha256",
                    "browser_download_url": "https://example.com/ProxyPilot.exe.sha256",
                    "size": 82,
                },
            ],
        }
        info = select_app_release_asset(payload)
        self.assertEqual(info.tag, "v1.3.0")
        self.assertEqual(info.version, "1.3.0")
        self.assertEqual(info.sha256, h)
        self.assertEqual(info.sha256_asset_url, "https://example.com/ProxyPilot.exe.sha256")

        with self.assertRaises(ValueError):
            select_app_release_asset({"tag_name": "v1.3.0", "assets": []})

    def test_verify_staged_executable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "ProxyPilot.update.exe"
            payload = b"MZ" + b"\x90" * (120 * 1024)
            exe.write_bytes(payload)
            sha = hashlib.sha256(payload).hexdigest()

            self.assertEqual(
                verify_staged_executable(exe, expected_size=len(payload), expected_sha256=sha),
                sha,
            )
            with self.assertRaises(ValueError):
                verify_staged_executable(exe, expected_size=len(payload), expected_sha256="0" * 64)
            with self.assertRaises(ValueError):
                verify_staged_executable(exe, expected_size=len(payload) + 1, expected_sha256=sha)
            with self.assertRaises(ValueError):
                verify_staged_executable(exe, expected_size=len(payload), expected_sha256="", require_sha256=True)

            bad_pe = Path(tmp) / "bad.exe"
            bad_bytes = b"NO" + b"\x00" * (120 * 1024)
            bad_pe.write_bytes(bad_bytes)
            with self.assertRaises(ValueError):
                verify_staged_executable(
                    bad_pe,
                    expected_size=len(bad_bytes),
                    expected_sha256=hashlib.sha256(bad_bytes).hexdigest(),
                )

    def test_build_windows_self_update_script_contains_swap_and_rollback(self) -> None:
        script = build_windows_self_update_script(
            Path(r"C:\Apps\ProxyPilot.exe"),
            Path(r"C:\Temp\ProxyPilot-v1.3.0.update.exe"),
            parent_pid=12345,
        )
        self.assertIn("set PID=12345", script)
        self.assertIn('move /y "%TARGET%" "%BACKUP%"', script)
        self.assertIn('move /y "%STAGED%" "%TARGET%"', script)
        self.assertIn('move /y "%BACKUP%" "%TARGET%"', script)
        self.assertIn('start "" "%TARGET%"', script)
        self.assertIn('del /f /q "%~f0"', script)


if __name__ == "__main__":
    unittest.main()
