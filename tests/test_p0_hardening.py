"""Unit tests for P0 reliability and supply-chain hardening."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

_SRC = str(Path(__file__).resolve().parent.parent / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from exit_guard import build_isolated_env, strip_pyinstaller_env
from mihomo_downloader import (
    extract_mihomo_exe_from_zip,
    parse_sha256_digest,
    verify_downloaded_archive,
)
from process_guard import ChildProcessJobGuard
from proxypilot import (
    compute_reconnect_delay,
    load_json_settings_safe,
    save_json_settings_atomic,
)


class P0ConfigPersistenceTests(unittest.TestCase):
    def test_atomic_save_creates_backup_and_loads_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "profiles.json"
            save_json_settings_atomic(cfg, {"profiles": {"A": {"host": "1.2.3.4"}}})
            self.assertTrue(cfg.is_file())
            self.assertFalse(cfg.with_name("profiles.json.bak").exists())

            save_json_settings_atomic(cfg, {"profiles": {"A": {"host": "1.2.3.4"}, "B": {}}})
            bak = cfg.with_name("profiles.json.bak")
            self.assertTrue(bak.is_file())
            data, warn = load_json_settings_safe(cfg)
            self.assertIsNone(warn)
            self.assertIn("B", data["profiles"])

    def test_corrupt_config_is_quarantined_and_recovers_from_bak(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "profiles.json"
            bak = cfg.with_name("profiles.json.bak")
            bak.write_text(json.dumps({"profiles": {"Good": {"port": 17890}}}), encoding="utf-8")
            cfg.write_text("{corrupt-json", encoding="utf-8")

            data, warn = load_json_settings_safe(cfg)
            self.assertIsNotNone(warn)
            self.assertIn("Good", data["profiles"])
            quarantined = list(Path(tmp).glob("profiles.json.corrupt-*"))
            self.assertEqual(len(quarantined), 1)
            self.assertEqual(quarantined[0].read_text(encoding="utf-8"), "{corrupt-json")

    def test_corrupt_config_without_bak_preserves_corrupt_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "profiles.json"
            cfg.write_text("not-json!!!", encoding="utf-8")

            data, warn = load_json_settings_safe(cfg)
            self.assertIsNotNone(warn)
            self.assertEqual(data, {"profiles": {}})
            quarantined = list(Path(tmp).glob("profiles.json.corrupt-*"))
            self.assertEqual(len(quarantined), 1)


class P0MihomoIntegrityTests(unittest.TestCase):
    def test_parse_sha256_digest(self) -> None:
        valid = "a" * 64
        self.assertEqual(parse_sha256_digest(f"sha256:{valid.upper()}"), valid)
        self.assertEqual(parse_sha256_digest(valid), valid)
        self.assertEqual(parse_sha256_digest("sha256:short"), "")

    def test_verify_downloaded_archive_valid_and_tampered(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "mihomo.zip"
            payload = b"PK\x03\x04" + b"X" * 2048
            archive.write_bytes(payload)
            sha = hashlib.sha256(payload).hexdigest()

            verified = verify_downloaded_archive(
                archive,
                expected_size=len(payload),
                expected_sha256=f"sha256:{sha}",
                require_sha256=True,
            )
            self.assertEqual(verified, sha)

            with self.assertRaises(ValueError):
                verify_downloaded_archive(
                    archive,
                    expected_size=len(payload) + 1,
                    expected_sha256=sha,
                )

            with self.assertRaises(ValueError):
                verify_downloaded_archive(
                    archive,
                    expected_size=len(payload),
                    expected_sha256="0" * 64,
                )

            with self.assertRaises(ValueError):
                verify_downloaded_archive(
                    archive,
                    expected_size=len(payload),
                    expected_sha256="",
                    require_sha256=True,
                )

    def test_extract_rejects_non_pe_binary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "bad.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("mihomo.exe", b"NOT_A_PE_FILE" * 200)
            with self.assertRaises(ValueError):
                extract_mihomo_exe_from_zip(archive, root / "bin" / "mihomo.exe")


class P0ProcessGuardAndReconnectTests(unittest.TestCase):
    def test_job_object_guard_initializes_on_windows(self) -> None:
        guard = ChildProcessJobGuard()
        try:
            if sys.platform == "win32":
                self.assertTrue(guard.is_active)
            self.assertFalse(guard.assign_process(None))
        finally:
            guard.close()
            self.assertFalse(guard.is_active)

    def test_exponential_reconnect_backoff(self) -> None:
        seq = [compute_reconnect_delay(i) for i in range(1, 9)]
        self.assertEqual(seq, [1, 2, 4, 8, 16, 32, 60, 60])

    def test_strip_pyinstaller_env_removes_mei_from_child_path(self) -> None:
        base = {
            "PATH": r"C:\Users\Demo\AppData\Local\Temp\_MEI000082102;C:\Windows\System32;C:\Tools\_MEI999999\bin",
            "TCL_LIBRARY": r"C:\Users\Demo\AppData\Local\Temp\_MEI000082102\tcl",
            "TK_LIBRARY": r"C:\Users\Demo\AppData\Local\Temp\_MEI000082102\tk",
            "_MEIPASS2": r"C:\Users\Demo\AppData\Local\Temp\_MEI000082102",
        }
        cleaned = strip_pyinstaller_env(base, meipass=r"C:\Users\Demo\AppData\Local\Temp\_MEI000082102")
        self.assertEqual(cleaned["PATH"], r"C:\Windows\System32")
        self.assertNotIn("TCL_LIBRARY", cleaned)
        self.assertNotIn("TK_LIBRARY", cleaned)
        self.assertNotIn("_MEIPASS2", cleaned)

        isolated = build_isolated_env(base, "http://127.0.0.1:17890")
        self.assertNotIn("_MEI000082102", isolated["PATH"])
        self.assertEqual(isolated["HTTP_PROXY"], "http://127.0.0.1:17890")


if __name__ == "__main__":
    unittest.main()
