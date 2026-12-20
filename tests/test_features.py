import json
import socket
import socketserver
import sys
import threading
import unittest
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import Mock, call, patch

_SRC = str(Path(__file__).resolve().parent.parent / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from credential_store import is_protected_secret, protect_secret, unprotect_secret
from exit_guard import (
    ExitInfo,
    GoogleGeoInfo,
    Ipv6Status,
    build_chromium_isolation_args,
    build_isolated_env,
    is_global_ipv6,
    normalize_app_entry,
    parse_exit_probe_payload,
    parse_google_search_region,
    parse_ipv6_probe_response,
    parse_youtube_gl,
    verify_exit_consistency,
)
from proxy_protocols import (
    LocalProxyBridge,
    build_mihomo_core_config,
    build_mihomo_proxy_dict,
    compute_ipv4_complement_ranges,
    remove_windows_firewall_nic_lock,
    parse_proxy_input,
)
from proxypilot import ProxyPilot, build_mihomo_tun_config, build_pac_script


class FirewallSessionTests(unittest.TestCase):
    def setUp(self):
        # Exercise the GUI handlers without creating a Tk window or touching the host firewall.
        app = self.app = ProxyPilot.__new__(ProxyPilot)
        app.settings = {"auto_firewall_nic_lock": True}
        app.auto_firewall_nic_lock_var = Mock()
        app.outbound_iface_display = Mock()
        app.outbound_interface_var = Mock()
        app.outbound_interface_var.get.return_value = "Ethernet"
        app.firewall_badge_var = Mock()
        app.status_var = Mock()
        app.t = Mock(side_effect=lambda key, **params: key)
        app._sync_outbound_iface_display = Mock()
        app._save_settings = Mock()
        app._firewall_worker = ThreadPoolExecutor(max_workers=1)
        self.addCleanup(app._firewall_worker.shutdown)
        app._firewall_future = None
        app._firewall_pending_apply = False
        app._firewall_applied = None
        app._firewall_auto_target = None
        app._firewall_next_check = 0.0
        app._firewall_badge = ("fw_off", {})
        app._firewall_core_path = Mock(return_value="mihomo.exe")
        app._tunnel_is_connected = Mock(return_value=True)

        self.admin = self.enterContext(patch("proxypilot.is_windows_admin", return_value=True))
        self.interfaces = self.enterContext(patch("proxypilot.list_windows_ipv4_interfaces"))
        self.interfaces.return_value = [{"name": "Ethernet", "ip": "192.0.2.10"}]
        self.apply = self.enterContext(patch("proxypilot.apply_windows_firewall_nic_lock", return_value=(True, "")))
        self.remove = self.enterContext(patch("proxypilot.remove_windows_firewall_nic_lock", return_value=(True, "")))

    def test_selecting_auto_removes_rules(self):
        self.app.outbound_iface_display.get.return_value = "outbound_iface_auto"
        self.app._on_outbound_iface_selected()
        self.app._firewall_future.result(timeout=2)
        self.app.outbound_interface_var.set.assert_called_once_with("")
        self.remove.assert_called_once_with()
        self.apply.assert_not_called()

    def test_poll_throttles_and_only_reapplies_for_changed_ipv4(self):
        with patch("proxypilot.time.monotonic") as clock:
            for now, ip in [(0, "192.0.2.10"), (3, "192.0.2.10"),
                            (25, "192.0.2.10"), (50, "192.0.2.20")]:
                clock.return_value = now
                self.interfaces.return_value = [{"name": "Ethernet", "ip": ip}]
                self.app._poll_firewall_guard()
                if self.app._firewall_future is not None:
                    self.app._firewall_future.result(timeout=2)
            self.app._poll_firewall_guard()
        self.assertEqual(self.interfaces.call_count, 3)
        self.assertEqual(self.apply.call_args_list, [
            call(["mihomo.exe"], "192.0.2.10"),
            call(["mihomo.exe"], "192.0.2.20"),
        ])
        self.app.status_var.set.assert_called_once_with("fw_ip_changed")

    def _prepare_shutdown(self):
        app = self.app
        app.main_session = Mock()
        app._system_proxy_is_enabled = Mock(return_value=False)
        app._tun_is_running = Mock(return_value=False)
        app.exit_status_var = Mock()
        app.google_status_var = Mock()
        app.tunnel_state = None
        app._sync_tray = Mock()
        app._stop_tray = Mock()
        app._stop_pac_server = Mock()
        app.bound_sessions = {}
        app._instance_guard = Mock()
        app.destroy = Mock()

    def test_disconnect_clears_firewall_after_pending_apply(self):
        self._prepare_shutdown()
        started = threading.Event()
        finish = threading.Event()
        order = []

        def apply(*_):
            started.set()
            if not finish.wait(2):
                raise RuntimeError("Test did not release the firewall write")
            order.append("apply")
            return True, ""

        self.apply.side_effect = apply
        self.remove.side_effect = lambda: (order.append("remove") is None, "")
        self.app._poll_firewall_guard()
        try:
            self.assertTrue(started.wait(2))
            self.app._stop_tunnel()
        finally:
            finish.set()
        self.app._firewall_future.result(timeout=2)
        self.assertEqual(order, ["apply", "remove"])

    def test_exit_waits_for_cleanup_before_destroying_application(self):
        self._prepare_shutdown()
        order = Mock()
        order.remove.return_value = (True, "")
        self.remove.side_effect = order.remove
        self.app.destroy = order.destroy
        self.app._exit_completely()
        self.assertEqual(order.mock_calls, [call.remove(), call.destroy()])

    def test_non_admin_cancel_disables_auto_with_no_firewall_write(self):
        self.admin.return_value = False
        with patch("proxypilot.messagebox.askyesno", return_value=False) as prompt:
            self.app._on_auto_firewall_toggled()
        prompt.assert_called_once()
        self.app.auto_firewall_nic_lock_var.set.assert_called_once_with(False)
        self.assertFalse(self.app.settings["auto_firewall_nic_lock"])
        self.app.firewall_badge_var.set.assert_called_once_with("fw_admin")
        self.app._save_settings.assert_called_once_with()
        self.apply.assert_not_called()
        self.remove.assert_not_called()

    def test_non_admin_startup_reports_residual_rules_without_writing(self):
        self.admin.return_value = False
        with patch("proxypilot.get_windows_firewall_nic_lock_status", return_value={"active": True}):
            with self.assertLogs(level="WARNING"):
                self.app._clear_firewall_guard()
                self.app._firewall_future.result(timeout=2)
        self.app._poll_firewall_guard()
        self.app.firewall_badge_var.set.assert_called_once_with("fw_admin")
        self.remove.assert_not_called()

    def test_firewall_remove_checks_admin_before_spawning_powershell(self):
        with patch("proxy_protocols.is_windows_admin", return_value=False):
            with patch("proxy_protocols.subprocess.run") as run:
                self.assertFalse(remove_windows_firewall_nic_lock()[0])
        run.assert_not_called()

    def test_firewall_ranges_leave_loopback_and_selected_ip_open(self):
        self.assertEqual(compute_ipv4_complement_ranges("192.0.2.10"), [
            "0.0.0.1-126.255.255.255", "128.0.0.0-192.0.2.9", "192.0.2.11-255.255.255.254",
        ])


class CredentialStoreTests(unittest.TestCase):
    def test_dpapi_roundtrip_and_tamper_detection(self):
        token = protect_secret("s3cr3t-ssh-pw!")
        self.assertTrue(is_protected_secret(token))
        self.assertNotIn("s3cr3t", token)
        self.assertEqual(unprotect_secret(token), "s3cr3t-ssh-pw!")
        self.assertEqual(protect_secret(""), "")
        self.assertEqual(unprotect_secret(""), "")

        tampered = token[:-4] + ("AAAA" if token[-4:] != "AAAA" else "BBBB")
        with self.assertRaises(ValueError):
            unprotect_secret(tampered)
        with self.assertRaises(ValueError):
            unprotect_secret("plaintext-not-dpapi")


class ProxyUriParserTests(unittest.TestCase):
    def test_parses_vless_reality_uri(self):
        uri = (
            "vless://11111111-1111-1111-1111-111111111111@edge.example.com:443"
            "?type=tcp&security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            "&sid=1a2b&sni=www.microsoft.com&fp=chrome&flow=xtls-rprx-vision#US-Node"
        )
        res = parse_proxy_input(uri)
        self.assertEqual(res["connection_type"], "vless")
        self.assertEqual(res["profile_name"], "US-Node")
        node = res["node"]
        self.assertEqual(node["server"], "edge.example.com")
        self.assertEqual(node["port"], "443")
        self.assertEqual(node["security"], "reality")
        self.assertEqual(node["reality_short_id"], "1a2b")
        proxy_dict = build_mihomo_proxy_dict("ProxyPilot-Upstream", "vless", node=node)
        self.assertEqual(proxy_dict["type"], "vless")
        self.assertEqual(proxy_dict["reality-opts"]["short-id"], "1a2b")

    def test_parses_vmess_trojan_ss_hy2_http_socks5(self):
        import base64

        vmess_json = json.dumps(
            {
                "v": "2",
                "ps": "Tokyo-VMess",
                "add": "vm.example.com",
                "port": "443",
                "id": "22222222-2222-2222-2222-222222222222",
                "aid": "0",
                "net": "ws",
                "path": "/ws",
                "host": "cdn.example.com",
                "tls": "tls",
            }
        )
        vmess_uri = "vmess://" + base64.b64encode(vmess_json.encode()).decode()
        self.assertEqual(parse_proxy_input(vmess_uri)["connection_type"], "vmess")

        trojan = parse_proxy_input("trojan://pw123@tr.example.com:443?sni=tr.example.com#JP-Trojan")
        self.assertEqual(trojan["connection_type"], "trojan")
        self.assertEqual(trojan["node"]["password"], "pw123")

        ss_cred = base64.b64encode(b"aes-256-gcm:my-ss-pass").decode()
        ss = parse_proxy_input(f"ss://{ss_cred}@ss.example.com:8388#SG-SS")
        self.assertEqual(ss["connection_type"], "ss")
        self.assertEqual(ss["node"]["cipher"], "aes-256-gcm")
        self.assertEqual(ss["node"]["password"], "my-ss-pass")

        hy2 = parse_proxy_input("hy2://hy-pw@hy.example.com:8443?sni=hy.example.com&insecure=1#HK-Hy2")
        self.assertEqual(hy2["connection_type"], "hysteria2")
        self.assertTrue(hy2["node"]["skip_cert_verify"])

        http_res = parse_proxy_input("https://alice:pw@proxy.example.com:8443#Corp-HTTPS")
        self.assertEqual(http_res["connection_type"], "http")
        self.assertTrue(http_res["node"]["tls"])
        self.assertEqual(http_res["node"]["username"], "alice")

        socks_res = parse_proxy_input("socks5://bob:pw@10.0.0.2:1080#Lab-SOCKS5")
        self.assertEqual(socks_res["connection_type"], "socks5")
        self.assertEqual(socks_res["node"]["port"], "1080")

    def test_parses_clash_yaml_block(self):
        yaml_block = """
        proxies:
          - name: "Codex-US"
            type: vless
            server: us.example.com
            port: 443
            uuid: 33333333-3333-3333-3333-333333333333
            tls: true
            network: ws
            servername: us.example.com
            ws-opts:
              path: /vless
              headers:
                Host: us.example.com
        """
        res = parse_proxy_input(yaml_block)
        self.assertEqual(res["connection_type"], "vless")
        self.assertEqual(res["profile_name"], "Codex-US")
        self.assertEqual(res["node"]["ws_path"], "/vless")
        self.assertEqual(res["node"]["ws_host"], "us.example.com")

    def test_parses_mieru_uri_and_clash_yaml(self):
        uri = (
            "mierus://alice:secret@192.168.1.100:2999"
            "?transport=udp&multiplexing=high&handshake-mode=no_wait#Mieru-Home"
        )
        res = parse_proxy_input(uri)
        self.assertEqual(res["connection_type"], "mieru")
        self.assertEqual(res["profile_name"], "Mieru-Home")
        n = res["node"]
        self.assertEqual(n["username"], "alice")
        self.assertEqual(n["password"], "secret")
        self.assertEqual(n["transport"], "UDP")
        self.assertEqual(n["multiplexing"], "MULTIPLEXING_HIGH")
        self.assertEqual(n["handshake_mode"], "HANDSHAKE_NO_WAIT")

        entry = build_mihomo_proxy_dict("ProxyPilot-Mieru", "mieru", node=n)
        self.assertEqual(entry["type"], "mieru")
        self.assertEqual(entry["port"], 2999)
        self.assertEqual(entry["handshake-mode"], "HANDSHAKE_NO_WAIT")

        yaml_block = """
        proxies:
          - name: "Mieru-Range"
            type: mieru
            server: 192.168.1.100
            port-range: 2090-2099
            transport: TCP
            username: alice
            password: secret
            multiplexing: MULTIPLEXING_LOW
        """
        res2 = parse_proxy_input(yaml_block)
        self.assertEqual(res2["connection_type"], "mieru")
        entry2 = build_mihomo_proxy_dict("ProxyPilot-Mieru", "mieru", node=res2["node"])
        self.assertEqual(entry2["port-range"], "2090-2099")
        self.assertNotIn("port", entry2)


class LocalProxyBridgeTests(unittest.TestCase):
    def test_bridges_http_connect_with_upstream_auth(self):
        seen_auth = []

        class MockUpstreamHandler(socketserver.BaseRequestHandler):
            def handle(self):
                data = self.request.recv(4096)
                seen_auth.append(data.decode("latin-1", errors="replace"))
                self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\nPING-OK")

        upstream = socketserver.ThreadingTCPServer(("127.0.0.1", 0), MockUpstreamHandler)
        up_port = upstream.server_address[1]
        up_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        up_thread.start()

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            bridge_port = s.getsockname()[1]

        bridge = LocalProxyBridge(
            local_port=bridge_port,
            upstream_type="http",
            upstream_host="127.0.0.1",
            upstream_port=up_port,
            username="u1",
            password="p1",
        )
        bridge.start()
        try:
            deadline = 50
            while not bridge.is_ready and deadline > 0:
                threading.Event().wait(0.05)
                deadline -= 1
            self.assertTrue(bridge.is_ready)

            with socket.create_connection(("127.0.0.1", bridge_port), timeout=3) as client:
                client.sendall(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
                resp = client.recv(4096)
                self.assertIn(b"200 Connection Established", resp)
                if b"PING-OK" not in resp:
                    resp += client.recv(4096)
                self.assertIn(b"PING-OK", resp)
            self.assertTrue(any("Proxy-Authorization: Basic" in item for item in seen_auth))
        finally:
            bridge.stop()
            upstream.shutdown()
            upstream.server_close()


class ExitGuardAndIsolationTests(unittest.TestCase):
    def test_chromium_isolation_args_and_env(self):
        args = build_chromium_isolation_args(
            "http://127.0.0.1:17890",
            ["--user-data-dir=C:\\Data", "--disable-quic"],
        )
        self.assertEqual(args.count("--disable-quic"), 1)
        self.assertIn("--proxy-server=http://127.0.0.1:17890", args)
        self.assertIn("--proxy-bypass-list=localhost;127.0.0.1;[::1];::1", args)
        self.assertNotIn("<-loopback>", " ".join(args))
        self.assertIn(
            "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE localhost , EXCLUDE 127.0.0.1 , EXCLUDE ::1",
            args,
        )
        self.assertIn("--force-webrtc-ip-handling-policy=disable_non_proxied_udp", args)

        env = build_isolated_env(
            {
                "PATH": "C:\\Windows",
                "ALL_PROXY": "socks5://127.0.0.1:9999",
                "SOCKS_PROXY": "socks5://127.0.0.1:9999",
            },
            "http://127.0.0.1:17890",
            strict_mode=True,
        )
        self.assertEqual(env["HTTP_PROXY"], "http://127.0.0.1:17890")
        self.assertEqual(env["HTTPS_PROXY"], "http://127.0.0.1:17890")
        self.assertNotIn("ALL_PROXY", env)
        self.assertNotIn("all_proxy", env)
        self.assertNotIn("SOCKS_PROXY", env)
        self.assertEqual(env["NODE_USE_ENV_PROXY"], "1")
        self.assertEqual(env["ELECTRON_NO_ATTACH_CONSOLE"], "1")

        env_all = build_isolated_env(
            {"PATH": "C:\\Windows"},
            "http://127.0.0.1:17890",
            set_all_proxy=True,
        )
        self.assertEqual(env_all["ALL_PROXY"], "http://127.0.0.1:17890")

    def test_build_shortcut_spec(self):
        from proxypilot import build_shortcut_spec

        exe, args, work_dir, icon = build_shortcut_spec(
            r"C:\Apps\Antigravity.exe", "Default"
        )
        self.assertTrue(exe)
        self.assertIn("--launch", args)
        self.assertIn("--restart", args)
        self.assertIn('--profile "Default"', args)
        self.assertIn('--app "Antigravity.exe"', args)
        self.assertTrue(work_dir)
        self.assertEqual(icon, r"C:\Apps\Antigravity.exe,0")

    def test_exit_consistency_verification(self):
        info = parse_exit_probe_payload(
            "ipinfo.io",
            {"ip": "203.0.113.5", "country": "us", "region": "California", "city": "SJ", "org": "AS1"},
        )
        assert info is not None
        ok, reasons = verify_exit_consistency(info, expected_ip="203.0.113.5", expected_country="US")
        self.assertTrue(ok)
        self.assertEqual(reasons, [])

        ok2, reasons2 = verify_exit_consistency(info, expected_ip="203.0.113.6", expected_country="JP")
        self.assertFalse(ok2)
        self.assertEqual(len(reasons2), 2)

        v6_mismatch = Ipv6Status(
            direct_reachable=False,
            proxy_reachable=True,
            proxy_ip="2001:db8::1",
            proxy_country="HK",
        )
        ok3, reasons3 = verify_exit_consistency(
            info, expected_country="US", ipv6_status=v6_mismatch
        )
        self.assertFalse(ok3)
        self.assertTrue(any("IPv6 Country" in r for r in reasons3))

    def test_ipv6_parsing_and_global_classification(self):
        self.assertTrue(is_global_ipv6("240e:390:1234::1"))
        self.assertFalse(is_global_ipv6("fe80::1"))
        self.assertFalse(is_global_ipv6("::1"))
        self.assertFalse(is_global_ipv6("fdfe:dcba:9876::1"))
        self.assertFalse(is_global_ipv6("192.168.1.1"))

        ip1, cc1 = parse_ipv6_probe_response('{"ip":"2001:4860:4860::8888","country_code":"US"}')
        self.assertEqual(ip1, "2001:4860:4860::8888")
        self.assertEqual(cc1, "US")

        ip2, cc2 = parse_ipv6_probe_response("240e:390:abcd::2\n")
        self.assertEqual(ip2, "240e:390:abcd::2")
        self.assertEqual(cc2, "")

        # Reject IPv4 returned on an IPv6 endpoint
        self.assertEqual(parse_ipv6_probe_response('{"ip":"1.2.3.4"}'), ("", ""))

    def test_google_geo_parsing_and_consistency(self):
        self.assertEqual(parse_youtube_gl('{"INNERTUBE_CONTEXT_GL":"SG"}'), "SG")
        self.assertEqual(parse_youtube_gl('{"gl":"JP"}'), "JP")
        self.assertEqual(
            parse_google_search_region("https://www.google.com.hk/?hl=en"),
            ("HK", "www.google.com.hk"),
        )
        self.assertEqual(
            parse_google_search_region("https://www.google.co.jp/?hl=en"),
            ("JP", "www.google.co.jp"),
        )
        self.assertEqual(
            parse_google_search_region("https://www.google.com/?hl=en"),
            ("US", "www.google.com"),
        )

        g_hk = GoogleGeoInfo(
            youtube_gl="SG",
            search_region="HK",
            search_host="www.google.com.hk",
            gemini_available=True,
            oauth2_ok=True,
            latency_ms=320,
        )
        self.assertTrue(g_hk.has_restricted_region)
        self.assertIn("[RESTRICTED]", g_hk.summary())

        info = ExitInfo(ip="156.229.167.163", country="US")
        ok, reasons = verify_exit_consistency(info, expected_country="US", google_geo=g_hk)
        self.assertFalse(ok)
        self.assertTrue(any("Google Region" in r for r in reasons))

        g_eof = GoogleGeoInfo(youtube_gl="US", search_region="US", gemini_available=False, oauth2_ok=False)
        ok2, reasons2 = verify_exit_consistency(info, expected_country="US", google_geo=g_eof)
        self.assertFalse(ok2)
        self.assertTrue(any("Gemini" in r for r in reasons2))
        self.assertTrue(any("OAuth2" in r for r in reasons2))

    def test_fail_closed_pac_and_strict_tun_config(self):
        pac = build_pac_script(17890, ["openai.com"], fail_closed=True)
        self.assertNotIn("PROXY 127.0.0.1:17890; DIRECT", pac)
        self.assertIn("PROXY 127.0.0.1:17890; PROXY 127.0.0.1:0", pac)

        app = normalize_app_entry(
            {
                "path": r"C:\Tools\ChatGPT.exe",
                "args": "",
                "profile": "US-VLESS",
                "strict_mode": True,
            }
        )
        assert app is not None
        primary = build_mihomo_proxy_dict(
            "ProxyPilot-Upstream",
            "vless",
            node={
                "server": "edge.example.com",
                "port": "443",
                "uuid": "11111111-1111-1111-1111-111111111111",
                "security": "tls",
                "sni": "edge.example.com",
            },
        )
        extra = build_mihomo_proxy_dict(
            "ProxyPilot-App-1",
            "socks5",
            node={"server": "10.0.0.2", "port": "1080"},
        )
        cfg = build_mihomo_tun_config(
            17890,
            ["openai.com"],
            [app],
            strict_anti_leak=True,
            primary_proxy=primary,
            extra_proxies=[extra],
            app_upstreams={app["path"].lower(): "ProxyPilot-App-1"},
            include_mixed_port=True,
            bypass_hosts=["edge.example.com"],
        )
        self.assertIn("mixed-port: 17890", cfg)
        self.assertIn("ipv6: true", cfg)
        self.assertIn("https://1.1.1.1/dns-query#ProxyPilot-Upstream", cfg)
        self.assertIn("direct-nameserver:", cfg)
        self.assertIn("default-nameserver:", cfg)
        self.assertIn("DOMAIN,edge.example.com,DIRECT", cfg)
        self.assertIn("AND,((PROCESS-NAME,ChatGPT.exe),(IP-CIDR6,::/0)),REJECT", cfg)
        self.assertIn("PROCESS-NAME,ChatGPT.exe,ProxyPilot-App-1", cfg)
        self.assertIn("IP-CIDR6,::/0,REJECT,no-resolve", cfg)

        core_cfg = build_mihomo_core_config(17890, primary)
        self.assertIn("mixed-port: 17890", core_cfg)
        self.assertIn("MATCH,ProxyPilot-Upstream", core_cfg)

    def test_gemini_preset_includes_google_and_oauth_domains(self):
        from proxypilot import PRESETS

        gemini = next(p for p in PRESETS if p["name"] == "Gemini")
        for domain in (
            "google.com",
            "googleapis.com",
            "googleusercontent.com",
            "gstatic.com",
            "oauth2.googleapis.com",
            "accounts.google.com",
            "daily-cloudcode-pa.googleapis.com",
            "run.app",
        ):
            self.assertIn(domain, gemini["websites"])

    def test_chain_proxy_dialer_and_anti_leak_dns(self):
        from proxy_protocols import build_chained_mihomo_proxies, is_private_or_loopback_host
        from proxypilot import find_mihomo_core

        self.assertTrue(is_private_or_loopback_host("192.168.1.100"))
        self.assertTrue(is_private_or_loopback_host("10.0.0.1"))
        self.assertFalse(is_private_or_loopback_host("93.184.216.34"))
        self.assertFalse(is_private_or_loopback_host("sg01.example.com"))

        hop1 = build_mihomo_proxy_dict(
            "ProxyPilot-Hop-1-LAN",
            "socks5",
            node={"server": "192.168.1.100", "port": "17892"},
        )
        hop2 = build_mihomo_proxy_dict(
            "ProxyPilot-Hop-2-SG",
            "mieru",
            node={"server": "sg01.example.com", "port": "443", "username": "u", "password": "p"},
        )
        exit_node = build_mihomo_proxy_dict(
            "ProxyPilot-Upstream",
            "socks5",
            node={"server": "93.184.216.34", "port": "7085", "username": "u2", "password": "p2"},
        )
        final_exit, chained_hops = build_chained_mihomo_proxies([hop1, hop2], exit_node)
        self.assertNotIn("dialer-proxy", chained_hops[0])
        self.assertEqual(chained_hops[1]["dialer-proxy"], "ProxyPilot-Hop-1-LAN")
        self.assertEqual(final_exit["dialer-proxy"], "ProxyPilot-Hop-2-SG")

        cfg = build_mihomo_core_config(
            17899,
            final_exit,
            extra_proxies=chained_hops,
            chain_entry_proxy="ProxyPilot-Hop-1-LAN",
        )
        self.assertIn("dialer-proxy: ProxyPilot-Hop-1-LAN", cfg)
        self.assertIn("dialer-proxy: ProxyPilot-Hop-2-SG", cfg)
        self.assertIn("https://1.1.1.1/dns-query#ProxyPilot-Hop-1-LAN", cfg)
        self.assertNotIn("223.5.5.5", cfg)

        import tempfile
        with tempfile.TemporaryDirectory() as td:
            fake_exe = Path(td) / "mihomo.exe"
            fake_exe.write_bytes(b"")
            found = find_mihomo_core(str(fake_exe))
            self.assertEqual(found, str(fake_exe))

    def test_parse_clash_subscription_proxies(self):
        from proxy_protocols import clash_proxy_to_pilot_entry, parse_clash_yaml_proxies

        sample = """mixed-port: 7890
proxies:
    - { name: '剩余流量：160.17 G', type: mieru, server: 8.8.8.8, port: 443, username: u, password: p, transport: TCP }
    - { name: '🇸🇬 新加坡01', type: mieru, server: sg01.example.com, port: 443, username: u, password: p, transport: TCP }
    - { name: '🇭🇰 香港02', type: anytls, server: hk01.example.com, port: 28883, password: 'pw:1', udp: true, sni: www.intel.com, skip-cert-verify: true }
    - { name: '🇭🇰 香港01', type: ss, server: ss.example.com, port: 2052, cipher: 2022-blake3-aes-128-gcm, password: 'a:b', udp: true, plugin: gost-plugin, plugin-opts: { mode: websocket, host: h.example.com, path: /ws, mux: true } }
proxy-groups:
    - { name: G, type: select, proxies: ['🇸🇬 新加坡01'] }
"""
        proxies = parse_clash_yaml_proxies(sample)
        self.assertEqual(len(proxies), 3)
        self.assertEqual(proxies[0]["name"], "🇸🇬 新加坡01")
        self.assertEqual(proxies[1]["type"], "anytls")
        self.assertEqual(proxies[2]["plugin"], "gost-plugin")

        entry = clash_proxy_to_pilot_entry(proxies[1])
        self.assertEqual(entry["connection_type"], "anytls")
        mihomo_dict = build_mihomo_proxy_dict("Test-AnyTLS", entry["connection_type"], node=entry["node"])
        self.assertEqual(mihomo_dict["type"], "anytls")
        self.assertEqual(mihomo_dict["sni"], "www.intel.com")
        self.assertEqual(mihomo_dict["password"], "pw:1")

        # Verify nested null (e.g. REALITY short-id: null) is stripped cleanly
        reality_yaml = """proxies:
    - { name: '🇯🇵 日本01', type: vless, server: jp.example.com, port: 58877, uuid: 11111111-1111-1111-1111-111111111111, tls: true, servername: nakano-am.co.jp, reality-opts: { public-key: 4BcAT2t_F4cHwL6fSjhqL8QbiB_PyCuTRCE6dYrsaiA, short-id: null }, client-fingerprint: chrome, network: tcp }
"""
        r_proxies = parse_clash_yaml_proxies(reality_yaml)
        r_entry = clash_proxy_to_pilot_entry(r_proxies[0])
        r_dict = build_mihomo_proxy_dict("JP01", r_entry["connection_type"], node=r_entry["node"])
        r_cfg = build_mihomo_core_config(17899, r_dict)
        self.assertNotIn("short-id: None", r_cfg)
        self.assertNotIn("short-id", r_cfg)

        # Verify socks5 password is restored even when stripped from raw_mihomo
        s5 = build_mihomo_proxy_dict(
            "US-S5",
            "socks5",
            node={
                "server": "93.184.216.34",
                "port": "7085",
                "username": "u",
                "password": "secret-pw",
                "raw_mihomo": {"name": "US", "type": "socks5", "server": "93.184.216.34", "port": 7085, "username": "u", "udp": False},
            },
        )
        self.assertEqual(s5.get("password"), "secret-pw")

    def test_outbound_interface_lock_config(self):
        from proxy_protocols import build_chained_mihomo_proxies

        hop1 = build_mihomo_proxy_dict(
            "Hop1-LAN", "socks5", node={"server": "192.168.1.100", "port": "17892"}
        )
        exit_node = build_mihomo_proxy_dict(
            "Exit-US", "socks5", node={"server": "93.184.216.34", "port": "7085"}
        )
        final_exit, chained = build_chained_mihomo_proxies([hop1], exit_node)
        cfg = build_mihomo_core_config(
            17899,
            final_exit,
            extra_proxies=chained,
            chain_entry_proxy="Hop1-LAN",
            interface_name="以太网 4",
        )
        self.assertIn('interface-name: "以太网 4"', cfg)
        self.assertEqual(cfg.count('interface-name: "以太网 4"'), 2)

    def test_three_stage_pipeline_with_relay_pool(self):
        from proxy_protocols import build_pipeline_mihomo_proxies

        entry = build_mihomo_proxy_dict(
            "Entry-LAN", "socks5", node={"server": "192.168.1.100", "port": "17892"}
        )
        relay1 = build_mihomo_proxy_dict(
            "Relay-SG", "mieru", node={"server": "sg01.example.com", "port": "443", "username": "u", "password": "p"}
        )
        relay2 = build_mihomo_proxy_dict(
            "Relay-JP", "vless", node={"server": "jp.example.com", "port": "443", "uuid": "11111111-1111-1111-1111-111111111111"}
        )
        exit_node = build_mihomo_proxy_dict(
            "Exit-US", "socks5", node={"server": "93.184.216.34", "port": "7085"}
        )
        final_exit, extra, groups, chain_entry = build_pipeline_mihomo_proxies(
            entry, [relay1, relay2], exit_node, relay_strategy="fallback"
        )
        self.assertEqual(chain_entry, "Entry-LAN")
        self.assertEqual(final_exit["dialer-proxy"], "ProxyPilot-Relay-Pool")
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["type"], "fallback")
        self.assertEqual(groups[0]["proxies"], ["Relay-SG", "Relay-JP"])
        self.assertEqual(extra[1]["dialer-proxy"], "Entry-LAN")
        self.assertEqual(extra[2]["dialer-proxy"], "Entry-LAN")

        cfg = build_mihomo_core_config(
            17899,
            final_exit,
            extra_proxies=extra,
            proxy_groups=groups,
            chain_entry_proxy=chain_entry,
            interface_name="以太网 4",
        )
        self.assertIn("proxy-groups:", cfg)
        self.assertIn("name: ProxyPilot-Relay-Pool", cfg)
        self.assertIn("dialer-proxy: ProxyPilot-Relay-Pool", cfg)
        self.assertIn('interface-name: "以太网 4"', cfg)
        self.assertNotIn("223.5.5.5", cfg)

    def test_wifi_direct_multi_relay_locks_all_relays_and_doh(self):
        from proxy_protocols import build_pipeline_mihomo_proxies

        relay1 = build_mihomo_proxy_dict(
            "Relay-SG", "mieru", node={"server": "sg01.example.com", "port": "443", "username": "u", "password": "p"}
        )
        relay2 = build_mihomo_proxy_dict(
            "Relay-JP", "vless", node={"server": "jp.example.com", "port": "443", "uuid": "11111111-1111-1111-1111-111111111111"}
        )
        exit_node = build_mihomo_proxy_dict(
            "Exit-US", "socks5", node={"server": "93.184.216.34", "port": "7085"}
        )
        final_exit, extra, groups, chain_entry = build_pipeline_mihomo_proxies(
            None, [relay1, relay2], exit_node, relay_strategy="url-test"
        )
        self.assertIsNone(chain_entry)
        self.assertEqual(final_exit["dialer-proxy"], "ProxyPilot-Relay-Pool")
        cfg = build_mihomo_core_config(
            17899,
            final_exit,
            extra_proxies=extra,
            proxy_groups=groups,
            chain_entry_proxy=chain_entry,
            interface_name="WLAN",
        )
        # Top-level + both relays (entry nodes) locked to WLAN; Exit-US uses dialer-proxy
        self.assertEqual(cfg.count("interface-name: WLAN"), 3)
        self.assertIn("https://223.5.5.5/dns-query#DIRECT", cfg)

    def test_ipv4_complement_ranges_for_firewall_lock(self):
        from proxy_protocols import compute_ipv4_complement_ranges

        r1 = compute_ipv4_complement_ranges("192.168.100.100")
        self.assertEqual(
            r1,
            [
                "0.0.0.1-126.255.255.255",
                "128.0.0.0-192.168.100.99",
                "192.168.100.101-255.255.255.254",
            ],
        )
        r2 = compute_ipv4_complement_ranges("10.0.0.5")
        self.assertEqual(
            r2,
            [
                "0.0.0.1-10.0.0.4",
                "10.0.0.6-126.255.255.255",
                "128.0.0.0-255.255.255.254",
            ],
        )

    def test_tray_icon_and_single_instance_guard(self):
        import os
        import threading
        from tray_helper import SingleInstanceGuard, SystemTrayController, build_status_icon_bgra

        bgra = build_status_icon_bgra((22, 163, 74), size=16)
        self.assertEqual(len(bgra), 16 * 16 * 4)
        # Center pixel must be opaque green
        center_offset = (8 * 16 + 8) * 4
        self.assertEqual(bgra[center_offset + 3], 255)
        self.assertEqual(bgra[center_offset + 1], 163)

        tag = f"Test_{os.getpid()}_{id(self)}"
        g1 = SingleInstanceGuard(
            mutex_name=f"Local\\ProxyPilot_TestMutex_{tag}",
            event_name=f"Local\\ProxyPilot_TestEvent_{tag}",
        )
        g2 = SingleInstanceGuard(
            mutex_name=f"Local\\ProxyPilot_TestMutex_{tag}",
            event_name=f"Local\\ProxyPilot_TestEvent_{tag}",
        )
        woke = threading.Event()
        try:
            self.assertTrue(g1.acquire())
            g1.start_listener(woke.set)
            self.assertFalse(g2.acquire())
            self.assertTrue(woke.wait(timeout=2.0))
        finally:
            g2.release()
            g1.release()

        tray = SystemTrayController(
            on_show=lambda: None,
            get_menu_items=lambda: [{"label": "Show", "callback": lambda: None}],
            initial_state="connected",
            initial_tooltip="ProxyPilot Test",
        )
        self.assertTrue(tray.start())
        try:
            tray.update_status("disconnected", "ProxyPilot Disconnected")
        finally:
            tray.stop()

    def test_batch_probe_config_and_tcp_latency(self):
        import socket
        from proxy_protocols import (
            batch_test_nodes_via_mihomo,
            build_mihomo_batch_probe_config,
            build_mihomo_proxy_dict,
            extract_clash_proxy_server_nameservers,
            probe_tcp_latency,
        )

        sample_yaml = "dns:\n  proxy-server-nameserver: ['https://198.51.100.10/dns-query', 'https://198.51.100.20/store']\n"
        extracted = extract_clash_proxy_server_nameservers(sample_yaml)
        self.assertEqual(extracted, ["https://198.51.100.10/dns-query", "https://198.51.100.20/store"])

        p1 = build_mihomo_proxy_dict(
            "probe-0", "vless", node={"server": "example.com", "port": "443", "uuid": "11111111-1111-1111-1111-111111111111"}
        )
        p2 = build_mihomo_proxy_dict(
            "probe-1", "socks5", node={"server": "192.168.1.100", "port": "17893"}
        )
        cfg = build_mihomo_batch_probe_config(
            19099, [p1, p2], secret="tok123", interface_name="WLAN", unified_delay=True, extra_proxy_dns=extracted
        )
        self.assertIn("external-controller: 127.0.0.1:19099", cfg)
        self.assertIn("secret: tok123", cfg)
        self.assertIn("unified-delay: true", cfg)
        self.assertIn("https://198.51.100.10/dns-query#DIRECT", cfg)
        # Subscription anti-poisoning DoH must not race with 223.5.5.5 inside proxy-server-nameserver
        psn_section = cfg.split("proxy-server-nameserver:\n", 1)[1].split("direct-nameserver:\n", 1)[0]
        self.assertNotIn("223.5.5.5", psn_section)
        # Top-level + both proxies stamped with interface-name: WLAN
        self.assertEqual(cfg.count("interface-name: WLAN"), 3)
        self.assertIn("https://223.5.5.5/dns-query#DIRECT", cfg)

        # Also verify build_mihomo_core_config respects subscription proxy-server-nameserver without 223.5.5.5 race
        from proxy_protocols import build_mihomo_core_config
        core_cfg = build_mihomo_core_config(
            17890, p1, interface_name="WLAN", extra_proxy_dns=extracted
        )
        self.assertIn("unified-delay: true", core_cfg)
        self.assertIn("tcp-concurrent: true", core_cfg)
        core_psn = core_cfg.split("proxy-server-nameserver:\n", 1)[1].split("direct-nameserver:\n", 1)[0]
        self.assertIn("https://198.51.100.10/dns-query#DIRECT", core_psn)
        self.assertNotIn("223.5.5.5", core_psn)

        # Real loopback TCP probe
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)
        port = srv.getsockname()[1]
        try:
            ms, err = probe_tcp_latency("127.0.0.1", port, timeout=2.0)
            self.assertIsNotNone(ms)
            self.assertGreaterEqual(ms, 1)
            self.assertEqual(err, "")

            seen = {}
            res = batch_test_nodes_via_mihomo(
                None,
                [(0, {"connection_type": "ssh", "node": {"server": "127.0.0.1", "port": str(port)}})],
                on_result=lambda idx, d, e: seen.setdefault(idx, (d, e)),
            )
            self.assertIn(0, res)
            self.assertIsNotNone(res[0][0])
            self.assertEqual(seen[0], res[0])
        finally:
            srv.close()

    def test_active_outbound_info_supports_bridge_and_ssh_sessions(self):
        import os
        import sys
        from unittest.mock import Mock
        from proxypilot import ManagedSession, ProxyPilot

        app = ProxyPilot.__new__(ProxyPilot)
        app.mihomo = None
        app._tun_is_running = Mock(return_value=False)

        # 1) LAN-SOCKS5 / LAN-HTTP in-process bridge
        bridge = Mock(is_alive=True)
        app.main_session = ManagedSession(
            profile_name="LAN-SOCKS5",
            connection_type="socks5",
            local_port=17890,
            bridge=bridge,
        )
        info = app._active_outbound_process_info()
        self.assertIsNotNone(info)
        self.assertEqual(info[0], os.getpid())
        self.assertEqual(app._firewall_core_path(), str(Path(sys.executable).resolve()))

        # 2) LAN-SSH password mode (in-process Paramiko)
        pw_tun = Mock(is_alive=True)
        app.main_session = ManagedSession(
            profile_name="LAN-SSH",
            connection_type="ssh",
            local_port=17890,
            password_tunnel=pw_tun,
        )
        info2 = app._active_outbound_process_info()
        self.assertIsNotNone(info2)
        self.assertEqual(info2[0], os.getpid())
        self.assertIn("SSH", info2[2])

        # 3) LAN-SSH key mode (subprocess)
        proc = Mock()
        proc.poll.return_value = None
        proc.pid = 42424
        proc.args = [sys.executable, "-N"]
        app.main_session = ManagedSession(
            profile_name="LAN-SSH",
            connection_type="ssh",
            local_port=17890,
            process=proc,
        )
        info3 = app._active_outbound_process_info()
        self.assertIsNotNone(info3)
        self.assertEqual(info3[0], 42424)
        self.assertEqual(app._firewall_core_path(), str(Path(sys.executable).resolve()))


if __name__ == "__main__":
    unittest.main()
