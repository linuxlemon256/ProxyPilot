import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

_SRC = str(Path(__file__).resolve().parent.parent / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from proxypilot import (
    APP_FINDERS,
    PRESETS,
    _find_antigravity_app,
    _find_chatgpt_app,
    _find_gemini_cli,
    build_launch_command,
    build_mihomo_tun_config,
    build_pac_script,
    find_mihomo_core,
    is_codex_app_path,
    is_valid_http_url,
    normalize_auth_mode,
    normalize_website,
    parse_local_system_proxy,
    sync_codex_app,
    tun_process_names,
    validate_port,
)


class PresetTests(unittest.TestCase):
    def test_grok_preset_covers_web_app_and_xai_api(self):
        preset = next(item for item in PRESETS if item["name"] == "Grok")
        self.assertIn("grok.com", preset["websites"])
        self.assertIn("x.ai", preset["websites"])
        self.assertEqual(preset["app_finders"], ())

    def test_gemini_preset_detects_antigravity_and_gemini_cli(self):
        preset = next(item for item in PRESETS if item["name"] == "Gemini")
        self.assertEqual(preset["app_finders"], ("antigravity", "gemini_cli"))
        self.assertIn("daily-cloudcode-pa.googleapis.com", preset["websites"])
        self.assertIn("antigravity", APP_FINDERS)
        self.assertIn("gemini_cli", APP_FINDERS)


class GeminiAppDetectionTests(unittest.TestCase):
    def test_detects_running_antigravity(self):
        path = r"C:\Users\Example\AppData\Local\Programs\antigravity\Antigravity.exe"
        with patch("proxypilot._powershell_lines", return_value=[path]), patch(
            "proxypilot.Path.is_file", return_value=True
        ):
            self.assertEqual(_find_antigravity_app(), path)

    def test_prefers_windows_gemini_command_shim(self):
        path = r"C:\Users\Example\AppData\Roaming\npm\gemini.cmd"
        with patch("proxypilot.shutil.which", side_effect=[path, None]), patch(
            "proxypilot.Path.is_file", return_value=True
        ):
            self.assertEqual(_find_gemini_cli(), path)


class CodexDetectionTests(unittest.TestCase):
    def test_recognizes_versioned_codex_msix_path(self):
        self.assertTrue(
            is_codex_app_path(
                r"C:\Program Files\WindowsApps\OpenAI.Codex_1.2.3.0_x64__abc\app\ChatGPT.exe"
            )
        )
        self.assertFalse(is_codex_app_path(r"C:\Tools\ChatGPT.exe"))

    def test_prefers_running_or_appx_detected_path(self):
        detected = (
            r"C:\Program Files\WindowsApps\OpenAI.Codex_2.0.0.0_x64__abc"
            r"\app\ChatGPT.exe"
        )
        with patch("proxypilot._powershell_lines", return_value=[detected]), patch(
            "proxypilot.Path.is_file", return_value=True
        ):
            self.assertEqual(_find_chatgpt_app(), detected)

    def test_refreshes_saved_codex_path_without_duplicates(self):
        old = (
            r"C:\Program Files\WindowsApps\OpenAI.Codex_1.0.0.0_x64__abc"
            r"\app\ChatGPT.exe"
        )
        new = (
            r"C:\Program Files\WindowsApps\OpenAI.Codex_2.0.0.0_x64__abc"
            r"\app\ChatGPT.exe"
        )
        apps, changed = sync_codex_app(
            [
                {"path": old, "args": "--example"},
                {"path": r"C:\Tools\Other.exe", "args": ""},
            ],
            new,
        )
        self.assertTrue(changed)
        self.assertEqual(sum(is_codex_app_path(app["path"]) for app in apps), 1)
        codex = next(app for app in apps if is_codex_app_path(app["path"]))
        self.assertEqual(codex, {"path": new, "args": "--example"})


class ValidatePortTests(unittest.TestCase):
    def test_accepts_boundary_values(self):
        self.assertEqual(validate_port("1", "port"), 1)
        self.assertEqual(validate_port("65535", "port"), 65535)

    def test_accepts_common_mihomo_port(self):
        self.assertEqual(validate_port("7890", "proxy port"), 7890)

    def test_rejects_non_numeric_value(self):
        with self.assertRaisesRegex(ValueError, "proxy port"):
            validate_port("abc", "proxy port")

    def test_rejects_values_outside_range(self):
        for value in ("0", "65536", "-1"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_port(value, "port")

    def test_uses_localized_message_template(self):
        with self.assertRaisesRegex(ValueError, "SSH 端口必须是"):
            validate_port("abc", "SSH 端口", "{label}必须是 1 到 65535 之间的数字。")


class AuthModeTests(unittest.TestCase):
    def test_accepts_internal_codes(self):
        self.assertEqual(normalize_auth_mode("key"), "key")
        self.assertEqual(normalize_auth_mode("password"), "password")

    def test_migrates_legacy_profile_values(self):
        self.assertEqual(normalize_auth_mode("Windows OpenSSH key/agent"), "key")
        self.assertEqual(normalize_auth_mode("SSH password (prompt)"), "password")

    def test_unknown_value_defaults_to_key(self):
        self.assertEqual(normalize_auth_mode("something else"), "key")


class TestUrlTests(unittest.TestCase):
    def test_accepts_http_and_https(self):
        self.assertTrue(is_valid_http_url("https://example.com/"))
        self.assertTrue(is_valid_http_url("http://127.0.0.1:8080/generate_204"))

    def test_rejects_missing_scheme_or_host(self):
        for value in ("", "example.com", "http://", "ftp://example.com"):
            with self.subTest(value=value):
                self.assertFalse(is_valid_http_url(value))


class PackagedLaunchTests(unittest.TestCase):
    path = r"C:\Program Files\WindowsApps\OpenAI.Codex_1_x64__2p2nqsd0c76g0\app\ChatGPT.exe"
    proxy = "http://127.0.0.1:17890"

    def launch(self, path):
        from proxypilot import _spawn_app_process
        return _spawn_app_process(path=path, raw_args="--example", proxy_url=self.proxy,
                                  chromium_isolation=True, strict_mode=True)

    @patch("subprocess.Popen")
    @patch.object(Path, "is_file", return_value=True)
    def test_package_preserves_isolation(self, exists, spawn):
        with patch.dict(os.environ, {"LOCALAPPDATA": r"C:\Local", "ALL_PROXY": "stale"}):
            self.assertIs(self.launch(self.path), spawn.return_value)
        args, kwargs = spawn.call_args
        self.assertEqual(kwargs["executable"],
                         r"C:\Local\Microsoft\WindowsApps\OpenAI.Codex_2p2nqsd0c76g0\chatgpt-desktop.exe")
        self.assertEqual(args[0][0], self.path)
        self.assertIn("--example", args[0])
        self.assertIn("--proxy-server=" + self.proxy, args[0])
        self.assertIn("--disable-quic", args[0])
        self.assertIn("--force-webrtc-ip-handling-policy=disable_non_proxied_udp", args[0])
        self.assertTrue(any(a.startswith("--host-resolver-rules=MAP * ~NOTFOUND") for a in args[0]))
        env = kwargs["env"]
        for key in ("HTTP_PROXY", "HTTPS_PROXY", "FTP_PROXY"):
            self.assertEqual(env[key], self.proxy)
        self.assertEqual(env["NO_PROXY"], "localhost,127.0.0.1,::1")
        self.assertNotIn("ALL_PROXY", env)

    @patch("subprocess.Popen")
    @patch.object(Path, "is_file", return_value=False)
    def test_missing_alias_does_not_retry_unprotected(self, exists, spawn):
        with self.assertRaises(FileNotFoundError):
            self.launch(self.path)
        spawn.assert_not_called()
        self.launch(r"C:\Tools\ChatGPT.exe")
        self.assertNotIn("executable", spawn.call_args.kwargs)


class LaunchCommandTests(unittest.TestCase):
    def test_exe_runs_directly_from_its_folder(self):
        command, flags, cwd = build_launch_command(r"C:\Tools\App.exe", ["--x"])
        self.assertEqual(command, [r"C:\Tools\App.exe", "--x"])
        self.assertEqual(flags, 0)
        self.assertEqual(cwd, r"C:\Tools")

    def test_batch_script_uses_cmd_and_home(self):
        command, flags, cwd = build_launch_command(r"C:\Tools\run.cmd", ["a", "b"])
        self.assertTrue(os.path.basename(command[0]).lower().startswith("cmd"))
        self.assertEqual(command[1:4], ["/d", "/c", r"C:\Tools\run.cmd"])
        self.assertEqual(command[3:], [r"C:\Tools\run.cmd", "a", "b"])
        self.assertEqual(flags, getattr(subprocess, "CREATE_NEW_CONSOLE", 0))
        self.assertEqual(cwd, str(Path.home()))


class PacScriptTests(unittest.TestCase):
    def test_routes_openai_domains_through_the_tunnel_only(self):
        script = build_pac_script(17890)
        self.assertIn("PROXY 127.0.0.1:17890", script)
        for domain in ("openai.com", "chatgpt.com", "oaistatic.com"):
            with self.subTest(domain=domain):
                self.assertIn(f'"{domain}"', script)
        self.assertIn('return "DIRECT";', script)

    def test_uses_custom_websites(self):
        script = build_pac_script(17890, ["example.com", "api.example.net"])
        self.assertIn('"example.com"', script)
        self.assertIn('"api.example.net"', script)
        self.assertNotIn('"chatgpt.com"', script)


class TunModeTests(unittest.TestCase):
    def test_antigravity_adds_language_server_process(self):
        names = tun_process_names([{"path": r"C:\Tools\Antigravity.exe", "args": ""}])
        self.assertIn("Antigravity.exe", names)
        self.assertIn("language_server.exe", names)
        self.assertIn("language_server_windows_x64.exe", names)

    def test_config_routes_selected_apps_and_domains_only(self):
        config = build_mihomo_tun_config(
            17890,
            ["daily-cloudcode-pa.googleapis.com"],
            [{"path": r"C:\Tools\Antigravity.exe", "args": ""}],
        )
        self.assertIn("type: http", config)
        self.assertIn("port: 17890", config)
        self.assertIn("PROCESS-NAME,Antigravity.exe,ProxyPilot-SSH", config)
        self.assertIn("DOMAIN-SUFFIX,daily-cloudcode-pa.googleapis.com,ProxyPilot-SSH", config)
        self.assertIn("PROCESS-NAME,ssh.exe,DIRECT", config)
        self.assertTrue(config.rstrip().endswith('"MATCH,DIRECT"'))

    def test_finds_saved_mihomo_before_path(self):
        with patch("proxypilot.Path.is_file", return_value=True):
            self.assertEqual(find_mihomo_core(r"C:\Tools\mihomo.exe"), r"C:\Tools\mihomo.exe")


class ExistingProxyTests(unittest.TestCase):
    def test_detects_plain_local_proxy(self):
        self.assertEqual(
            parse_local_system_proxy(1, "127.0.0.1:7896"),
            ("127.0.0.1", 7896),
        )

    def test_prefers_https_from_per_protocol_proxy(self):
        self.assertEqual(
            parse_local_system_proxy(
                1, "http=127.0.0.1:8080;https=localhost:8443;socks=127.0.0.1:1080"
            ),
            ("127.0.0.1", 8443),
        )

    def test_rejects_disabled_remote_and_socks_only_proxies(self):
        self.assertIsNone(parse_local_system_proxy(0, "127.0.0.1:7896"))
        self.assertIsNone(parse_local_system_proxy(1, "proxy.example.com:7896"))
        self.assertIsNone(parse_local_system_proxy(1, "socks=127.0.0.1:1080"))


class WebsiteTests(unittest.TestCase):
    def test_accepts_urls_and_wildcards(self):
        self.assertEqual(normalize_website("https://chatgpt.com/path"), "chatgpt.com")
        self.assertEqual(normalize_website("*.example.com"), "example.com")
        self.assertEqual(normalize_website("Example.COM."), "example.com")

    def test_rejects_invalid_values(self):
        for value in ("", "localhost", "not a host", "http://"):
            with self.subTest(value=value):
                self.assertIsNone(normalize_website(value))


if __name__ == "__main__":
    unittest.main()
