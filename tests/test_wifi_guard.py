# -*- coding: utf-8 -*-
"""wifi_guard.py 验收与安全回归测试。

全部使用假 netsh / 回环 HTTP 服务 / 假凭据，不触碰真实 Wi-Fi 或校园网。
运行：python tests/test_wifi_guard.py -v
"""
import base64
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
import wifi_guard as W  # noqa: E402


class WifiGuardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="wifi-guard-test-")
        self.tmpdir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    # ---------- 模块 A ----------
    def test_netsh_multibyte_decoding_and_two_level_parse(self):
        gbk_zh = (u"系统上有 1 个接口:\r\n\r\n    名称 : WLAN\r\n"
                  u"    状态 : 已连接\r\n    SSID : 校园网\r\n"
                  u"    BSSID : AA-BB-CC-DD-EE-01\r\n").encode("gbk")
        self.assertIn(u"名称", W.decode_netsh(gbk_zh))
        self.assertEqual(W.decode_netsh(u"already".encode("utf-8")), "already")
        zh = gbk_zh.decode("gbk")
        with mock.patch.object(W, "_run_netsh", return_value=(0, zh)):
            self.assertEqual(W.get_wifi_interfaces(), ["WLAN"])
            st = W.get_interface_status("wlan")
            self.assertEqual(st["ssid"], u"校园网")
            self.assertEqual(st["bssid"], "aa:bb:cc:dd:ee:01")
            self.assertTrue(W._is_connected_state(st["state"]))

        en = ("There is 1 interface on the system:\n\n"
              "    Name                   : Wi-Fi\n"
              "    State                  : connected\n"
              "    SSID                   : Campus-WiFi\n"
              "    AP BSSID               : 11:22:33:44:55:66\n"
              "    Radio type             : 802.11ax\n")
        with mock.patch.object(W, "_run_netsh", return_value=(0, en)):
            self.assertEqual(W.get_wifi_interfaces(), ["Wi-Fi"])
            st = W.get_interface_status("")
            self.assertEqual(st["bssid"], "11:22:33:44:55:66")
            self.assertEqual(st["ssid"], "Campus-WiFi")

        scan = u"""
接口名称: WLAN
当前可见的网络有 2 个

SSID 1 : Campus-WiFi
    网络类型             : 基础结构
    身份验证             : WPA2-个人
    BSSID 1              : aa:bb:cc:dd:ee:01
         信号                 : 92%
         无线电类型           : 802.11ac
         频道                 : 149
    BSSID 2              : aa:bb:cc:dd:ee:02
         信号                 : 61%
         无线电类型           : 802.11n
         频道                 : 6
SSID 2 : Other-Net
    BSSID 1              : 00:11:22:33:44:55
         信号                 : 80%
         无线电类型           : 802.11ax
         频道                 : 36

SSID 3 : HiddenCampus
    信号                     : 30%
    频道                     : 1
"""
        with mock.patch.object(W, "_run_netsh", return_value=(0, scan)):
            aps = W.scan_aps()
        self.assertEqual(len(aps), 3)
        self.assertEqual(aps[0], {"ssid": "Campus-WiFi", "bssid": "aa:bb:cc:dd:ee:01",
                                  "rssi": 92, "band": "5", "channel": 149})
        self.assertEqual(aps[1]["bssid"], "aa:bb:cc:dd:ee:02")
        self.assertEqual(aps[1]["band"], "2.4")
        self.assertEqual(aps[1]["rssi"], 61)
        # 跨 SSID 不能把上一条的 BSSID 或上一条 SSID 的信号串进来
        self.assertEqual(aps[2]["ssid"], "Other-Net")
        self.assertEqual(aps[2]["bssid"], "00:11:22:33:44:55")
        self.assertEqual(aps[2]["band"], "5")

    def test_connect_xml_escape_temp_delete_and_saved_profile(self):
        seen = {}
        calls = []

        def fake_run(args, timeout=25):
            calls.append(list(args))
            if args and args[0] == "add":
                fn = [a for a in args if a.startswith("filename=")][0].split("=", 1)[1]
                seen["file_exists_during_add"] = os.path.isfile(fn)
                seen["xml"] = Path(fn).read_text("utf-8")
                seen["tmp"] = fn
                return 0, "ok"
            if args and args[0] == "connect":
                return 0, "ok"
            return 0, ""

        with mock.patch.object(W, "_run_netsh", side_effect=fake_run), \
                mock.patch.object(W, "is_admin", return_value=True), \
                mock.patch.object(W, "get_interface_status",
                                  return_value={"state": "已连接", "ssid": "A&B<Campus>",
                                                "bssid": "aa:bb:cc:dd:ee:ff"}):
            ok, code, msg = W.connect_wifi("A&B<Campus>", "p<&\"'>w", "WLAN", timeout=1)
        self.assertTrue(ok, msg)
        self.assertEqual(code, "CONNECTED")
        self.assertTrue(seen["file_exists_during_add"])
        self.assertFalse(os.path.exists(seen["tmp"]))
        self.assertIn("&amp;", seen["xml"])
        self.assertIn("&lt;", seen["xml"])
        self.assertIn("&gt;", seen["xml"])
        self.assertNotIn("A&B<Campus>", seen["xml"])

        calls.clear()
        with mock.patch.object(W, "_run_netsh", side_effect=fake_run), \
                mock.patch.object(W, "is_admin", side_effect=AssertionError("不应要求管理员")), \
                mock.patch.object(W, "get_interface_status",
                                  return_value={"state": "connected", "ssid": "SavedWiFi",
                                                "bssid": "11:22:33:44:55:66"}):
            ok2, code2, _ = W.connect_wifi("SavedWiFi", None, "Wi-Fi", timeout=1)
        self.assertTrue(ok2)
        self.assertEqual(code2, "CONNECTED")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0], "connect")

    def test_connect_timeout_classification_and_no_admin(self):
        with mock.patch.object(W, "is_admin", return_value=False), \
                mock.patch.object(W, "_run_netsh", side_effect=AssertionError("不应调用 netsh")):
            ok, code, msg = W.connect_wifi("Campus", "secret", "WLAN")
        self.assertFalse(ok)
        self.assertEqual(code, "NO_ADMIN")
        self.assertIn(u"写入新 Wi-Fi 需要管理员", msg)
        with mock.patch.object(W, "_run_netsh", return_value=(0, "ok")), \
                mock.patch.object(W, "get_interface_status",
                                  return_value={"state": "已断开连接", "ssid": "", "bssid": ""}):
            ok, code, msg = W.connect_wifi("Campus", None, "WLAN", timeout=0.01)
        self.assertEqual((ok, code), (False, "ASSOC_FAILED"))
        with mock.patch.object(W, "_run_netsh", return_value=(0, "ok")), \
                mock.patch.object(W, "get_interface_status",
                                  return_value={"state": "正在连接", "ssid": "", "bssid": ""}):
            ok, code, msg = W.connect_wifi("Campus", None, "WLAN", timeout=0.01)
        self.assertEqual((ok, code), (False, "TIMEOUT"))

    # ---------- 模块 B ----------
    def test_ssid_normalize_clone_and_infer(self):
        self.assertEqual(W.normalize_ssid(u"  Ｃａｍｐｕｓ-WiFi\t"), "campus-wifi")
        self.assertFalse(W.is_visual_clone("Campus-WiFi", ["Campus-WiFi"]))
        self.assertTrue(W.is_visual_clone("Campus-WiF1", ["Campus-WiFi"]))
        self.assertTrue(W.is_visual_clone("C0mpus-WiFi", ["Compus-WiFi"]))
        self.assertTrue(W.is_visual_clone("Campu5-WiFi", ["Campus-WiFi"]) is False)
        self.assertFalse(W.is_visual_clone("CMCC-EDU", ["Campus-WiFi"]))
        aps = [{"ssid": "CMCC-EDU"}, {"ssid": "Campus-WiFi"}, {"ssid": "Student-Dorm"},
               {"ssid": "campus-wifi"}, {"ssid": "CoffeeShop"}]
        self.assertEqual(W.infer_target_ssids(aps, W.DEFAULT_SSID_KEYWORDS),
                         ["CMCC-EDU", "Campus-WiFi", "Student-Dorm"])
        self.assertEqual(W.infer_target_ssids([{"ssid": "CMCC-xxx"}], W.DEFAULT_SSID_KEYWORDS), [])

    # ---------- 模块 C ----------
    def test_whitelist_roundtrip_structure(self):
        p = self.tmpdir / "known_aps.json"
        wl = W.load_whitelist(str(p))
        self.assertEqual(wl, {})
        W.add_trusted_bssid(wl, "Campus-WiFi", "AA:BB:CC:DD:EE:01")
        W.add_trusted_bssid(wl, "Campus-WiFi", "aa:bb:cc:dd:ee:01")
        self.assertTrue(W.save_whitelist(str(p), wl))
        raw = json.loads(p.read_text("utf-8"))
        self.assertEqual(raw["Campus-WiFi"]["trusted"], ["aa:bb:cc:dd:ee:01"])
        self.assertRegex(raw["Campus-WiFi"]["last_success"],
                         r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
        wl2 = W.load_whitelist(str(p))
        self.assertEqual(W.trusted_bssids_for(wl2, "Campus-WiFi"),
                         ["aa:bb:cc:dd:ee:01"])
        self.assertEqual(W.trusted_bssids_for(wl2, "campus-wifi"),
                         ["aa:bb:cc:dd:ee:01"])
        self.assertEqual(W.load_whitelist(str(self.tmpdir / "missing.json")), {})
        bad = self.tmpdir / "bad.json"
        bad.write_text("{broken", "utf-8")
        self.assertEqual(W.load_whitelist(str(bad)), {})

    # ---------- 模块 D ----------
    def test_score_ap_trust_priority(self):
        trusted = ["aa:bb:cc:dd:ee:01"]
        a = {"bssid": "AA:BB:CC:DD:EE:01", "rssi": 90, "band": "5"}
        self.assertAlmostEqual(W.score_ap(a, W.DEFAULT_WEIGHTS, trusted),
                               0.4 * 0.9 + 0.2 * 1 + 0.4 * 1, places=6)
        b = {"bssid": "aa:bb:cc:dd:ee:02", "rssi": 50, "band": "2.4"}
        self.assertAlmostEqual(W.score_ap(b, W.DEFAULT_WEIGHTS, trusted),
                               0.4 * 0.5 + 0.2 * 0.6 + 0.4 * 0.3, places=6)
        clone = {"bssid": "66:66:66:66:66:66", "rssi": 100, "band": "5"}
        weak_trusted = {"bssid": "aa:bb:cc:dd:ee:01", "rssi": 55, "band": "2.4"}
        self.assertGreater(W.score_ap(weak_trusted, W.DEFAULT_WEIGHTS, trusted),
                           W.score_ap(clone, W.DEFAULT_WEIGHTS, trusted))

    # ---------- 模块 E ----------
    def test_detect_portal_three_way_with_real_loopback(self):
        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/204":
                    self.send_response(204); self.end_headers()
                elif self.path == "/redirect":
                    self.send_response(302); self.send_header("Location", "/portal"); self.end_headers()
                elif self.path == "/portal":
                    b = "<html>校园网认证 登录</html>".encode("utf-8")
                    self.send_response(200); self.send_header("Content-Length", str(len(b)))
                    self.end_headers(); self.wfile.write(b)
                elif self.path == "/ok":
                    b = b"hello world"
                    self.send_response(200); self.send_header("Content-Length", str(len(b)))
                    self.end_headers(); self.wfile.write(b)
                elif self.path == "/srun":
                    b = b"<script>var x='srun_portal'</script>"
                    self.send_response(200); self.send_header("Content-Length", str(len(b)))
                    self.end_headers(); self.wfile.write(b)
                else:
                    self.send_response(500); self.end_headers()
            def log_message(self, *a):
                pass
        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        srv.daemon_threads = True
        th = threading.Thread(target=srv.serve_forever, daemon=True); th.start()
        base = "http://127.0.0.1:%d" % srv.server_address[1]
        try:
            r = W.detect_portal(base + "/204")
            self.assertEqual(r["status"], "ONLINE"); self.assertEqual(r["location"], "")
            r = W.detect_portal(base + "/redirect")
            self.assertEqual(r["status"], "PORTAL"); self.assertEqual(r["location"], "/portal")
            r = W.detect_portal(base + "/portal")
            self.assertEqual(r["status"], "PORTAL")
            r = W.detect_portal(base + "/srun")
            self.assertEqual(r["status"], "PORTAL")
            r = W.detect_portal(base + "/ok")
            self.assertEqual(r["status"], "ONLINE")
            r = W.detect_portal(base + "/err")
            self.assertEqual(r["status"], "NO_NETWORK")
            r = W.detect_portal("http://127.0.0.1:1/none", timeout=0.4)
            self.assertEqual(r["status"], "NO_NETWORK")
        finally:
            srv.shutdown(); srv.server_close()

    # ---------- 模块 G/H/J ----------
    def test_countdown_interrupt_and_classification(self):
        logs = []
        ev = threading.Event()
        t0 = time.monotonic()
        threading.Timer(0.15, ev.set).start()
        ok = W.countdown(5, log_func=logs.append, stop_event=ev)
        dt = time.monotonic() - t0
        self.assertFalse(ok)
        self.assertLess(dt, 1.0)
        self.assertEqual(logs[0], u"[检测到弹窗] 5s 后自动登录")
        self.assertTrue(W.countdown(0.2, log_func=lambda s: None, stop_event=threading.Event()))
        self.assertFalse(W.countdown(5, log_func=lambda s: None, stop_event=ev))

        self.assertEqual(W.classify_auth_message(u"密码错误，请重试"), "STOP")
        self.assertEqual(W.classify_auth_message(u"账号已在线"), "ONLINE")
        self.assertEqual(W.classify_auth_message("already online"), "ONLINE")
        self.assertEqual(W.classify_auth_message(u"系统繁忙 busy"), "RETRY")
        self.assertEqual(W.classify_auth_message(u"gateway timeout"), "RETRY")
        self.assertEqual(W.classify_auth_message("HTTP 503"), "RETRY")
        self.assertEqual(W.classify_auth_message(u"未知失败"), "RETRY")

        for attempt, lo, hi in ((0, 10, 13), (1, 20, 23), (2, 40, 43), (3, 60, 63), (9, 60, 63)):
            v = W.backoff_seconds(attempt)
            self.assertGreaterEqual(v, lo); self.assertLessEqual(v, hi)
        self.assertGreaterEqual(W.backoff_seconds(0, base=5, cap=12), 5)

    # ---------- 模块 F：RSA + 锐捷 + 通用表单 ----------
    def test_rsa_padding_interoperable_with_cryptography(self):
        try:
            from cryptography.hazmat.primitives.asymmetric import rsa, padding
        except Exception as exc:
            self.skipTest("cryptography unavailable: %s" % exc)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        nums = key.public_key().public_numbers()
        msg = b"P@ssw0rd>AA:BB:CC:DD:EE:FF"
        ct = W.rsa_encrypt_pkcs1v15(msg, nums.n, nums.e)
        self.assertEqual(len(ct), 256)
        plain = key.decrypt(ct, padding.PKCS1v15())
        self.assertEqual(plain, msg)
        # 随机填充必须非零且长度 >= 8
        self.assertGreaterEqual(len(ct) - len(msg) - 3, 8)
        # 确定性填充：验证实现严格采用 00 02 || 非零 PS || 00 || M 再做模幂
        ps_len = 256 - len(msg) - 3
        ct2 = W.rsa_encrypt_pkcs1v15(msg, nums.n, nums.e,
                                     randbytes=lambda n: bytes([7]) * n)
        em = b"\x00\x02" + bytes([7]) * ps_len + b"\x00" + msg
        self.assertEqual(ct2, pow(int.from_bytes(em, "big"), nums.e, nums.n).to_bytes(256, "big"))
        # 随机源含 0 时必须跳过，不能产生提前终止 PS 的 00 字节
        class ZeroFirst(object):
            def __init__(self): self.done = False
            def __call__(self, n):
                if not self.done:
                    self.done = True
                    return b"\x00" * n
                return b"\x05" * n
        ct3 = W.rsa_encrypt_pkcs1v15(msg, nums.n, nums.e, randbytes=ZeroFirst())
        em3 = b"\x00\x02" + bytes([5]) * ps_len + b"\x00" + msg
        self.assertEqual(ct3, pow(int.from_bytes(em3, "big"), nums.e, nums.n).to_bytes(256, "big"))
        with self.assertRaises(ValueError):
            W.rsa_encrypt_pkcs1v15(b"x" * 300, nums.n, nums.e)

        nhex, ehex = format(nums.n, "x"), format(nums.e, "x")
        self.assertEqual(W.extract_rsa_params({"publicKeyModulus": nhex,
                                                "publicKeyExponent": ehex}), (nums.n, nums.e))
        self.assertEqual(W.extract_rsa_params({"pubkey": nhex, "exponent": "10001"}),
                         (nums.n, 65537))
        self.assertEqual(W.extract_rsa_params({"publicKey": {"modulus": nhex, "exponent": "65537"}}),
                         (nums.n, 65537))
        self.assertIsNone(W.extract_rsa_params({"queryString": "abc"}))

    def test_ruijie_rsa_and_no_key_fallback(self):
        try:
            from cryptography.hazmat.primitives.asymmetric import rsa, padding
        except Exception as exc:
            self.skipTest("cryptography unavailable: %s" % exc)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        nums = key.public_key().public_numbers()
        captured = []
        state = {"with_key": True}

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def _send(self, code, obj, ctype="application/json"):
                if isinstance(obj, bytes):
                    b = obj
                elif isinstance(obj, str):
                    b = obj.encode("utf-8")
                else:
                    b = json.dumps(obj).encode("utf-8")
                self.send_response(code); self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
            def do_GET(self):
                u = urlsplit(self.path)
                if u.path == "/portal":
                    self._send(200, '<script>var queryString="q-123";</script>', "text/html")
                elif u.path == "/eportal/InterFace.do":
                    q = parse_qs(u.query)
                    if q.get("method") == ["pageInfo"]:
                        info = {"queryString": "q-123", "publicKeyExponent": "10001"}
                        if state["with_key"]:
                            info["publicKeyModulus"] = format(nums.n, "x")
                        self._send(200, info)
                    else:
                        self._send(200, {"result": "fail", "message": "bad"})
                else:
                    self._send(404, {})
            def do_POST(self):
                ln = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(ln).decode("utf-8")
                form = parse_qs(raw, keep_blank_values=True)
                captured.append(form)
                self._send(200, {"result": "success", "message": "成功"})

        srv = ThreadingHTTPServer(("127.0.0.1", 0), H); srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = "http://127.0.0.1:%d" % srv.server_address[1]
        try:
            eng = W.RuijieEngine(timeout=3)
            r = eng.login(base + "/portal", "u-test", "P@ss>word",
                          cfg={"client_mac": "AA:BB:CC:DD:EE:FF"})
            self.assertTrue(r.ok, r)
            self.assertEqual(r.engine, "ruijie")
            f = captured[-1]
            self.assertEqual(f["passwordEncrypt"], ["true"])
            ct = bytes.fromhex(f["password"][0])
            self.assertEqual(key.decrypt(ct, padding.PKCS1v15()).decode("utf-8"),
                             "P@ss>word>AA:BB:CC:DD:EE:FF")
            self.assertEqual(f["userId"], ["u-test"])
            self.assertEqual(f["service"], [""])
            self.assertEqual(f["validcode"], [""])
            # 没返回 RSA 公钥 → 降级明文提交 + passwordEncrypt=false
            state["with_key"] = False
            r2 = eng.login(base + "/portal", "u-test", "plain-pw",
                           cfg={"client_mac": "AA:BB:CC:DD:EE:FF"})
            self.assertTrue(r2.ok, r2)
            self.assertFalse(eng.last_encrypted)
            f2 = captured[-1]
            self.assertEqual(f2["passwordEncrypt"], ["false"])
            self.assertEqual(f2["password"], ["plain-pw"])
            self.assertEqual(r2.engine, "ruijie")
            self.assertIn("成功", r2.message)
        finally:
            srv.shutdown(); srv.server_close()

    def test_generic_form_engine_post_and_get(self):
        captured = []
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def _send(self, b, code=200):
                if isinstance(b, str): b = b.encode("utf-8")
                self.send_response(code); self.send_header("Content-Length", str(len(b)))
                self.end_headers(); self.wfile.write(b)
            def do_GET(self):
                u = urlsplit(self.path)
                if u.path == "/form":
                    self._send('<form action="/login" method="post">'
                               '<input type="hidden" name="csrf" value="xyz">'
                               '<input name="username"><input type="password" name="passwd">'
                               '</form>')
                elif u.path == "/getform":
                    self._send('<form action="/getlogin" method="get">'
                               '<input name="account"><input type="password" name="pwd"></form>')
                elif u.path in ("/login", "/getlogin"):
                    captured.append((u.path, u.query))
                    self._send("<html>登录成功</html>")
                else: self._send("no", 404)
            def do_POST(self):
                ln = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(ln).decode("utf-8")
                captured.append((urlsplit(self.path).path, body))
                self._send("<html>登录成功 success</html>")
        srv = ThreadingHTTPServer(("127.0.0.1", 0), H); srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = "http://127.0.0.1:%d" % srv.server_address[1]
        try:
            eng = W.GenericFormEngine(timeout=3)
            r = eng.login(base + "/form", "u-test", "s3cret")
            self.assertTrue(r.ok, r); self.assertEqual(r.engine, "generic")
            self.assertEqual(captured[-1][0], "/login")
            self.assertEqual(parse_qs(captured[-1][1])["username"], ["u-test"])
            self.assertEqual(parse_qs(captured[-1][1])["passwd"], ["s3cret"])
            self.assertEqual(parse_qs(captured[-1][1])["csrf"], ["xyz"])
            r2 = eng.login(base + "/getform", "u-get", "p-get")
            self.assertTrue(r2.ok, r2)
            q = parse_qs(captured[-1][1])
            self.assertEqual(q["account"], ["u-get"]); self.assertEqual(q["pwd"], ["p-get"])
        finally:
            srv.shutdown(); srv.server_close()

    def test_choose_engine(self):
        self.assertIsInstance(W.choose_engine({"location": "http://x/eportal/InterFace.do"}, {}),
                              W.RuijieEngine)
        self.assertIsInstance(W.choose_engine({"detail": "普通登录页"}, {}), W.GenericFormEngine)
        self.assertEqual(W.choose_engine({"location": "srun_portal"}, {"engine": "auto"}),
                         W.SRUN_EXTERNAL)
        sentinel = object()
        self.assertIs(W.choose_engine({"detail": "深澜门户"}, {"srun_engine": sentinel}), sentinel)
        self.assertIsInstance(W.choose_engine({"detail": "eportal"}, {"engine": "generic"}),
                              W.GenericFormEngine)

    def test_detect_connection_medium_wired_vs_wifi_for_first_run(self):
        class FakeSock(object):
            def settimeout(self, t): pass
            def connect(self, a): pass
            def getsockname(self): return ("192.168.50.23", 55555)
            def close(self): pass
        from types import SimpleNamespace
        with mock.patch.object(W, "get_wifi_interfaces", return_value=["WLAN"]), \
                mock.patch.object(W, "get_interface_status", return_value={"state": "已连接", "ssid": "Campus-WiFi", "bssid": "aa:bb:cc:dd:ee:01"}), \
                mock.patch.object(W.socket, "socket", return_value=FakeSock()), \
                mock.patch("psutil.net_if_addrs", return_value={"WLAN": [SimpleNamespace(address="192.168.50.23")]}):
            med = W.detect_connection_medium()
        self.assertEqual(med["kind"], "wifi")
        self.assertEqual(med["ssid"], "Campus-WiFi")
        # 默认路由出口在以太网：即使无线网卡存在，也应判定 wired → 首次运行忽略 Wi-Fi
        with mock.patch.object(W, "get_wifi_interfaces", return_value=["WLAN"]), \
                mock.patch.object(W, "get_interface_status", return_value={"state": "已断开连接", "ssid": "", "bssid": ""}), \
                mock.patch.object(W.socket, "socket", return_value=FakeSock()), \
                mock.patch("psutil.net_if_addrs", return_value={"以太网": [SimpleNamespace(address="192.168.50.23")]}):
            med2 = W.detect_connection_medium()
        self.assertEqual(med2["kind"], "wired")
        with mock.patch.object(W, "get_wifi_interfaces", return_value=[]), \
                mock.patch.object(W.socket, "socket", return_value=FakeSock()):
            med3 = W.detect_connection_medium()
        self.assertEqual(med3["kind"], "wired")

    # ---------- run_once 验收 ----------
    def _base_run(self, **overrides):
        wl = str(self.tmpdir / "known_aps.json")
        cfg = {"target_ssids": ["Campus-WiFi"], "ssid_auto_keywords": W.DEFAULT_SSID_KEYWORDS,
               "reject_visual_clone": True, "interface": "WLAN", "wifi_password": "wifi-pass",
               "reject_untrusted_ap": True, "allow_first_time": True,
               "ap_score_weights": dict(W.DEFAULT_WEIGHTS), "max_ap_attempts": 3,
               "disable_autoswitch": True, "portal_delay_seconds": 0,
               "probe_url": "http://probe.test/generate_204", "engine": "auto",
               "whitelist_file": wl, "account": "u-test", "password": "portal-pass",
               "portal_timeout": 0.1, "wifi_connect_timeout": 0.01,
               "prefer_campus_when_online": False}
        cfg.update(overrides)
        return cfg

    def test_run_once_already_online_never_touches_wifi(self):
        cfg = self._base_run()
        with mock.patch.object(W, "detect_portal", return_value={"status": "ONLINE",
                                                                  "detail": "204", "location": ""}) as dp, \
                mock.patch.object(W, "get_wifi_interfaces", side_effect=AssertionError("不应扫描")), \
                mock.patch.object(W, "scan_aps", side_effect=AssertionError("不应扫描")):
            rep = W.run_once(cfg)
        self.assertTrue(rep.verified_online)
        self.assertIsNone(rep.wifi)
        self.assertEqual(dp.call_count, 1)

    def test_run_once_no_matching_ssid(self):
        cfg = self._base_run(target_ssids=[])
        aps = [{"ssid": "CMCC-xxx", "bssid": "aa:bb:cc:dd:ee:01", "rssi": 80,
                "band": "5", "channel": 36}]
        with mock.patch.object(W, "detect_portal", return_value={"status": "PORTAL",
                                                                  "detail": "login", "location": ""}), \
                mock.patch.object(W, "get_wifi_interfaces", return_value=["WLAN"]), \
                mock.patch.object(W, "get_interface_status", return_value={"state": "已断开连接", "ssid": "", "bssid": ""}), \
                mock.patch.object(W, "scan_aps", return_value=aps), \
                mock.patch.object(W, "connect_wifi", side_effect=AssertionError("不应连接")):
            rep = W.run_once(cfg)
        self.assertFalse(rep.verified_online)
        self.assertIn(u"未确认目标认证环境，暂不发送认证包", rep.message)
        self.assertFalse(Path(cfg["whitelist_file"]).exists())

    def test_run_once_visual_clone_filtered(self):
        cfg = self._base_run(max_ap_attempts=1)
        wl = {  # 只信任精确 SSID；仿冒 SSID 不应进入候选
            "Campus-WiFi": {"trusted": ["aa:bb:cc:dd:ee:02"], "last_success": "x"}}
        W.save_whitelist(cfg["whitelist_file"], wl)
        aps = [{"ssid": "Campus-WiF1", "bssid": "aa:bb:cc:dd:ee:01", "rssi": 99,
                "band": "5", "channel": 149},
               {"ssid": "Campus-WiFi", "bssid": "aa:bb:cc:dd:ee:02", "rssi": 55,
                "band": "5", "channel": 149}]
        connect_calls = []
        with mock.patch.object(W, "detect_portal", return_value={"status": "PORTAL",
                                                                  "detail": "login", "location": ""}), \
                mock.patch.object(W, "get_wifi_interfaces", return_value=["WLAN"]), \
                mock.patch.object(W, "get_interface_status", return_value={"state": "已断开连接", "ssid": "", "bssid": ""}), \
                mock.patch.object(W, "scan_aps", return_value=aps), \
                mock.patch.object(W, "connect_wifi", side_effect=lambda s, p, i, timeout=20:
                                  (connect_calls.append((s, p, i)) or (False, "ASSOC_FAILED", "stop"))) as cw:
            rep = W.run_once(cfg)
        self.assertEqual(len(connect_calls), 1)
        self.assertEqual(connect_calls[0][0], "Campus-WiFi")
        self.assertNotIn("Campus-WiF1", [c[0] for c in connect_calls])
        self.assertFalse(rep.verified_online)

    def test_run_once_whitelist_priority_and_bssid_mismatch_disconnect(self):
        cfg = self._base_run(max_ap_attempts=2)
        wl = {"Campus-WiFi": {"trusted": ["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"],
                              "last_success": "old"}}
        W.save_whitelist(cfg["whitelist_file"], wl)
        aps = [
            # 非白名单但信号最强
            {"ssid": "Campus-WiFi", "bssid": "66:66:66:66:66:66", "rssi": 100, "band": "5", "channel": 149},
            # 白名单中信号较弱但 trust 权重高
            {"ssid": "Campus-WiFi", "bssid": "aa:bb:cc:dd:ee:01", "rssi": 62, "band": "5", "channel": 149},
            {"ssid": "Campus-WiFi", "bssid": "aa:bb:cc:dd:ee:02", "rssi": 60, "band": "2.4", "channel": 6},
        ]
        connect_calls = []
        disc_calls = []
        status_seq = [
            {"state": "已断开连接", "ssid": "", "bssid": ""},
            {"state": "已连接", "ssid": "Campus-WiFi", "bssid": "aa:bb:cc:dd:ee:02"},
            {"state": "已连接", "ssid": "Campus-WiFi", "bssid": "aa:bb:cc:dd:ee:02"},
        ]
        with mock.patch.object(W, "detect_portal", side_effect=[
                {"status": "PORTAL", "detail": "login", "location": "http://portal/login"},
                {"status": "ONLINE", "detail": "204", "location": ""}]), \
                mock.patch.object(W, "get_wifi_interfaces", return_value=["WLAN"]), \
                mock.patch.object(W, "scan_aps", return_value=aps), \
                mock.patch.object(W, "connect_wifi", side_effect=lambda s, p, i, timeout=20:
                                  (connect_calls.append((s, p, i)) or (True, "CONNECTED", "ok"))) , \
                mock.patch.object(W, "get_interface_status", side_effect=status_seq), \
                mock.patch.object(W, "disconnect_wifi", side_effect=lambda i: (disc_calls.append(i) or True)), \
                mock.patch.object(W, "set_autoswitch", return_value=True) as sw, \
                mock.patch.object(W, "_wait_seconds", return_value=True):
            rep = W.run_once(cfg)
        self.assertTrue(rep.verified_online, rep)
        # 白名单的两个都排在克隆/非白名单之前
        self.assertEqual([c[0] for c in connect_calls], ["Campus-WiFi", "Campus-WiFi"])
        # 第一次连上 ee:01 却实际漂到 ee:02：必须断开，再试下一个候选 ee:02 并锁定
        self.assertEqual(disc_calls, ["WLAN"])
        self.assertEqual(rep.wifi["bssid"], "aa:bb:cc:dd:ee:02")
        self.assertTrue(Path(cfg["whitelist_file"]).exists())

    def test_run_once_auth_success_writes_whitelist_only_after_204(self):
        cfg = self._base_run()
        wl_path = Path(cfg["whitelist_file"])
        aps = [{"ssid": "Campus-WiFi", "bssid": "aa:bb:cc:dd:ee:01", "rssi": 80,
                "band": "5", "channel": 149}]
        cb_calls = []
        def cb(**kw):
            cb_calls.append(kw)
            return W.AuthResult(True, "shifu", "登录成功", "OK")
        with mock.patch.object(W, "detect_portal", side_effect=[
                {"status": "PORTAL", "detail": "login", "location": "http://gw/login"},
                {"status": "PORTAL", "detail": "login", "location": "http://gw/login"},
                {"status": "ONLINE", "detail": "204", "location": ""}]), \
                mock.patch.object(W, "get_wifi_interfaces", return_value=["WLAN"]), \
                mock.patch.object(W, "scan_aps", return_value=aps), \
                mock.patch.object(W, "connect_wifi", return_value=(True, "CONNECTED", "ok")), \
                mock.patch.object(W, "get_interface_status",
                                  return_value={"state": "已连接", "ssid": "Campus-WiFi",
                                                "bssid": "aa:bb:cc:dd:ee:01"}), \
                mock.patch.object(W, "set_autoswitch", return_value=True), \
                mock.patch.object(W, "countdown", return_value=True), \
                mock.patch.object(W, "_wait_seconds", return_value=True):
            rep = W.run_once(cfg, log_func=lambda s: None, login_callback=cb)
        self.assertTrue(rep.verified_online, rep)
        self.assertEqual(len(cb_calls), 1)
        self.assertEqual(rep.auth["engine"], "shifu")
        data = json.loads(wl_path.read_text("utf-8"))
        self.assertIn("aa:bb:cc:dd:ee:01", data["Campus-WiFi"]["trusted"])
        self.assertNotIn("portal-pass", wl_path.read_text("utf-8"))
        self.assertNotIn("wifi-pass", wl_path.read_text("utf-8"))

    def test_run_once_auth_failure_never_pollutes_whitelist(self):
        cfg = self._base_run()
        wl_path = Path(cfg["whitelist_file"])
        aps = [{"ssid": "Campus-WiFi", "bssid": "aa:bb:cc:dd:ee:01", "rssi": 80,
                "band": "5", "channel": 149}]
        with mock.patch.object(W, "detect_portal", side_effect=[
                {"status": "PORTAL", "detail": "login", "location": "http://gw/login"},
                {"status": "PORTAL", "detail": "login", "location": "http://gw/login"}]), \
                mock.patch.object(W, "get_wifi_interfaces", return_value=["WLAN"]), \
                mock.patch.object(W, "scan_aps", return_value=aps), \
                mock.patch.object(W, "connect_wifi", return_value=(True, "CONNECTED", "ok")), \
                mock.patch.object(W, "get_interface_status",
                                  return_value={"state": "已连接", "ssid": "Campus-WiFi",
                                                "bssid": "aa:bb:cc:dd:ee:01"}), \
                mock.patch.object(W, "set_autoswitch", return_value=True), \
                mock.patch.object(W, "_wait_seconds", return_value=True):
            rep = W.run_once(cfg, login_callback=lambda **k: W.AuthResult(False, "shifu", "密码错误", "BAD"))
        self.assertFalse(rep.verified_online)
        self.assertIn("密码错误", rep.message)
        self.assertFalse(wl_path.exists(), "失败时绝不能写白名单")

    def test_new_bssid_of_same_campus_ssid_is_allowed_as_first_time_then_whitelisted(self):
        """v9.32：已有旧 BSSID 白名单时，同 SSID 的新 AP 不能被永久拒绝。"""
        cfg = self._base_run(max_ap_attempts=1, reject_untrusted_ap=True, allow_first_time=True)
        W.save_whitelist(cfg["whitelist_file"], {"Campus-WiFi": {"trusted": ["aa:bb:cc:dd:ee:01"]}})
        new_b = "66:77:88:99:aa:bb"
        aps = [{"ssid": "Campus-WiFi", "bssid": new_b, "rssi": 90, "band": "5", "channel": 149}]
        logs = []
        with mock.patch.object(W, "detect_portal", side_effect=[
                {"status": "PORTAL", "detail": "login", "location": "http://gw/login"},
                {"status": "PORTAL", "detail": "login", "location": "http://gw/login"},
                {"status": "ONLINE", "detail": "204", "location": ""}]), \
                mock.patch.object(W, "get_wifi_interfaces", return_value=["WLAN"]), \
                mock.patch.object(W, "scan_aps", return_value=aps), \
                mock.patch.object(W, "connect_wifi", return_value=(True, "CONNECTED", "ok")) as cw, \
                mock.patch.object(W, "get_interface_status", side_effect=[
                    {"state": "已断开连接", "ssid": "", "bssid": ""},
                    {"state": "已连接", "ssid": "Campus-WiFi", "bssid": new_b}]), \
                mock.patch.object(W, "set_autoswitch", return_value=True), \
                mock.patch.object(W, "countdown", return_value=True), \
                mock.patch.object(W, "_wait_seconds", return_value=True):
            rep = W.run_once(cfg, log_func=logs.append,
                             login_callback=lambda **k: W.AuthResult(True, "shifu", "登录成功", "OK"))
        self.assertTrue(rep.verified_online, rep)
        self.assertEqual(cw.call_count, 1)
        self.assertTrue(any("新 BSSID" in x and "允许首次验证" in x for x in logs), logs)
        data = json.loads(Path(cfg["whitelist_file"]).read_text("utf-8"))
        self.assertIn("aa:bb:cc:dd:ee:01", data["Campus-WiFi"]["trusted"])
        self.assertIn(new_b, data["Campus-WiFi"]["trusted"])

    def test_run_once_stop_retry_and_ruijie_generic_fallback(self):
        cfg = self._base_run(max_ap_attempts=1)
        aps = [{"ssid": "Campus-WiFi", "bssid": "aa:bb:cc:dd:ee:01",
                "rssi": 80, "band": "5", "channel": 149}]
        # 密码错误：STOP，只尝试一次
        _disc = {"state": "已断开连接", "ssid": "", "bssid": ""}
        _conn = {"state": "已连接", "ssid": "Campus-WiFi", "bssid": "aa:bb:cc:dd:ee:01"}
        with mock.patch.object(W, "connect_wifi", return_value=(True, "CONNECTED", "ok")) as cw, \
                mock.patch.object(W, "get_wifi_interfaces", return_value=["WLAN"]), \
                mock.patch.object(W, "get_interface_status", side_effect=[_disc, _conn]), \
                mock.patch.object(W, "scan_aps", return_value=aps), \
                mock.patch.object(W, "set_autoswitch", return_value=True), \
                mock.patch.object(W, "_wait_seconds", return_value=True), \
                mock.patch.object(W, "detect_portal", return_value={"status": "PORTAL",
                                                                    "detail": "login", "location": "http://gw"}):
            rep = W.run_once(cfg, login_callback=lambda **k: {"ok": False, "message": "密码错误"})
        self.assertFalse(rep.verified_online)
        self.assertEqual(cw.call_count, 1)
        self.assertIn("密码错误", rep.message)

        # RETRY：Ruijie 繁忙 → GenericFormEngine 兜底一次，再失败 → 换下一个 AP
        ruijie_calls = []
        generic_calls = []
        fake_ruijie = W.RuijieEngine(timeout=1)
        with mock.patch.object(W, "get_wifi_interfaces", return_value=["WLAN"]), \
                mock.patch.object(W, "get_interface_status", side_effect=[_disc, _conn]), \
                mock.patch.object(W, "scan_aps", return_value=aps), \
                mock.patch.object(W, "detect_portal", side_effect=[
                    {"status": "PORTAL", "detail": "eportal", "location": "http://gw/eportal"},
                    {"status": "PORTAL", "detail": "eportal", "location": "http://gw/eportal"},
                    {"status": "PORTAL", "detail": "eportal", "location": "http://gw/eportal"},
                    {"status": "PORTAL", "detail": "eportal", "location": "http://gw/eportal"},
                    {"status": "PORTAL", "detail": "eportal", "location": "http://gw/eportal"},
                    {"status": "PORTAL", "detail": "eportal", "location": "http://gw/eportal"}]), \
                mock.patch.object(W, "connect_wifi", return_value=(True, "CONNECTED", "ok")), \
                mock.patch.object(W, "set_autoswitch", return_value=True), \
                mock.patch.object(W, "_wait_seconds", return_value=True), \
                mock.patch.object(W, "choose_engine", return_value=fake_ruijie), \
                mock.patch.object(W.RuijieEngine, "login",
                                  side_effect=lambda *a, **k: (ruijie_calls.append(1) or W.AuthResult(False, "ruijie", "系统繁忙", "fail"))), \
                mock.patch.object(W.GenericFormEngine, "login",
                                  side_effect=lambda *a, **k: (generic_calls.append(1) or W.AuthResult(False, "generic", "仍然繁忙", "fail"))):
            rep2 = W.run_once(cfg)
        self.assertFalse(rep2.verified_online)
        self.assertEqual(rep2.auth["engine"], "generic")
        self.assertIn("繁忙", rep2.message)
        # 第一个候选触发了锐捷+通用兜底；后续 RETRY 换 AP 仍继续
        self.assertGreaterEqual(len(ruijie_calls), 1)
        self.assertGreaterEqual(len(generic_calls), 1)
        self.assertEqual(len(ruijie_calls), len(generic_calls))
        self.assertEqual(len(ruijie_calls), 1)

    def test_run_once_countdown_interrupted(self):
        cfg = self._base_run(portal_delay_seconds=25)
        aps = [{"ssid": "Campus-WiFi", "bssid": "aa:bb:cc:dd:ee:01", "rssi": 80,
                "band": "5", "channel": 149}]
        ev = threading.Event()
        logs = []
        real_countdown = W.countdown
        def cd_side(sec, log_func=None, stop_event=None):
            return real_countdown(0.3, log_func=logs.append, stop_event=ev)
        threading.Timer(0.08, ev.set).start()
        with mock.patch.object(W, "detect_portal", return_value={"status": "PORTAL",
                                                                  "detail": "login", "location": "http://gw"}), \
                mock.patch.object(W, "get_wifi_interfaces", return_value=["WLAN"]), \
                mock.patch.object(W, "get_interface_status", return_value={"state": "已断开连接", "ssid": "", "bssid": ""}), \
                mock.patch.object(W, "scan_aps", return_value=aps), \
                mock.patch.object(W, "connect_wifi", return_value=(True, "CONNECTED", "ok")), \
                mock.patch.object(W, "get_interface_status",
                                  return_value={"state": "已连接", "ssid": "Campus-WiFi", "bssid": "aa:bb:cc:dd:ee:01"}), \
                mock.patch.object(W, "set_autoswitch", return_value=True), \
                mock.patch.object(W, "_wait_seconds", return_value=True), \
                mock.patch.object(W, "countdown", side_effect=cd_side):
            rep = W.run_once(cfg, log_func=logs.append, stop_event=ev,
                             login_callback=lambda **k: self.fail("被中断后不应认证"))
        self.assertFalse(rep.verified_online)
        self.assertIn(u"倒计时被中断", rep.message)
        self.assertTrue(any(u"检测到弹窗" in x for x in logs))

    def test_run_once_no_admin_propagates(self):
        cfg = self._base_run()
        aps = [{"ssid": "Campus-WiFi", "bssid": "aa:bb:cc:dd:ee:01", "rssi": 80,
                "band": "5", "channel": 149}]
        with mock.patch.object(W, "detect_portal", return_value={"status": "PORTAL",
                                                                  "detail": "login", "location": "http://gw"}), \
                mock.patch.object(W, "get_wifi_interfaces", return_value=["WLAN"]), \
                mock.patch.object(W, "get_interface_status", return_value={"state": "已断开连接", "ssid": "", "bssid": ""}), \
                mock.patch.object(W, "scan_aps", return_value=aps), \
                mock.patch.object(W, "is_admin", return_value=False):
            rep = W.run_once(cfg)
        self.assertFalse(rep.verified_online)
        self.assertIn(u"管理员", rep.message)
        self.assertEqual(rep.wifi["ok"], False)

    def test_online_on_personal_hotspot_switches_back_to_campus(self):
        cfg = self._base_run(prefer_campus_when_online=True, reject_untrusted_ap=False)
        aps = [{"ssid": "MyPhoneHotspot", "bssid": "11:22:33:44:55:66", "rssi": 100,
                "band": "5", "channel": 149},
               {"ssid": "Campus-WiFi", "bssid": "aa:bb:cc:dd:ee:01", "rssi": 68,
                "band": "5", "channel": 149}]
        status = [
            {"state": "已连接", "ssid": "MyPhoneHotspot", "bssid": "11:22:33:44:55:66"},
            {"state": "已连接", "ssid": "Campus-WiFi", "bssid": "aa:bb:cc:dd:ee:01"},
        ]
        connects = []
        with mock.patch.object(W, "detect_portal", side_effect=[
                {"status": "ONLINE", "detail": "HTTP 204", "location": ""},
                {"status": "PORTAL", "detail": "login", "location": "http://gw/login"},
                {"status": "ONLINE", "detail": "HTTP 204", "location": ""}]), \
                mock.patch.object(W, "get_wifi_interfaces", return_value=["WLAN"]), \
                mock.patch.object(W, "get_interface_status", side_effect=status), \
                mock.patch.object(W, "scan_aps", return_value=aps), \
                mock.patch.object(W, "connect_wifi", side_effect=lambda s, p, i, timeout=20:
                                  (connects.append(s) or (True, "CONNECTED", "ok"))), \
                mock.patch.object(W, "set_autoswitch", return_value=True), \
                mock.patch.object(W, "_wait_seconds", return_value=True), \
                mock.patch.object(W, "countdown", return_value=True):
            rep = W.run_once(cfg, login_callback=lambda **k: {"ok": True, "message": u"认证成功"})
        self.assertTrue(rep.verified_online, rep)
        self.assertEqual(connects, ["Campus-WiFi"], "即使热点更强且可上网，也应切回目标校园网")
        self.assertEqual(rep.wifi["bssid"], "aa:bb:cc:dd:ee:01")
        self.assertEqual(rep.portal["status"], "ONLINE")

    def test_online_on_target_campus_does_not_touch_wifi(self):
        cfg = self._base_run(prefer_campus_when_online=True)
        with mock.patch.object(W, "detect_portal", return_value={"status": "ONLINE",
                                                                  "detail": "204", "location": ""}), \
                mock.patch.object(W, "get_wifi_interfaces", return_value=["WLAN"]), \
                mock.patch.object(W, "get_interface_status", return_value={
                    "state": "已连接", "ssid": "Campus-WiFi", "bssid": "aa:bb:cc:dd:ee:01"}), \
                mock.patch.object(W, "scan_aps", side_effect=AssertionError("目标已在线不应扫描")), \
                mock.patch.object(W, "connect_wifi", side_effect=AssertionError("目标已在线不应重连")):
            rep = W.run_once(cfg)
        self.assertTrue(rep.verified_online)
        self.assertEqual(rep.wifi["ssid"], "Campus-WiFi")

    def test_online_hotspot_but_no_campus_visible_keeps_current_network(self):
        cfg = self._base_run(prefer_campus_when_online=True)
        aps = [{"ssid": "MyPhoneHotspot", "bssid": "11:22:33:44:55:66", "rssi": 100,
                "band": "5", "channel": 149}]
        with mock.patch.object(W, "detect_portal", return_value={"status": "ONLINE",
                                                                  "detail": "204", "location": ""}), \
                mock.patch.object(W, "get_wifi_interfaces", return_value=["WLAN"]), \
                mock.patch.object(W, "get_interface_status", return_value={
                    "state": "已连接", "ssid": "MyPhoneHotspot", "bssid": "11:22:33:44:55:66"}), \
                mock.patch.object(W, "scan_aps", return_value=aps), \
                mock.patch.object(W, "connect_wifi", side_effect=AssertionError("无目标不应断热点")):
            rep = W.run_once(cfg)
        self.assertTrue(rep.verified_online)
        self.assertEqual(rep.wifi["ssid"], "MyPhoneHotspot")
        self.assertIn(u"保留现有网络", rep.message)

    def test_portal_confirmed_without_target_binding_authenticates_current_wifi(self):
        """v9.27：首次未绑定 target_ssids 不得锁死；Portal 确认后直接认证当前网络。"""
        cfg = self._base_run(target_ssids=[],
                             ssid_auto_keywords=["definitely-not-in-this-ssid"])
        current = "Campus-WiFi-Real-Name"
        aps_should_not_scan = AssertionError("Portal 已确认且当前 Wi-Fi 已连接时不应扫描/要求目标 SSID")
        with mock.patch.object(W, "detect_portal", side_effect=[
                {"status": "PORTAL", "detail": "HTTP 302 重定向到认证页", "location": "https://auth.example/webauth.do"},
                {"status": "PORTAL", "detail": "HTTP 200 认证关键词", "location": "https://auth.example/webauth.do"},
                {"status": "ONLINE", "detail": "HTTP 204 正文为空", "location": ""}]), \
                mock.patch.object(W, "get_wifi_interfaces", return_value=["WLAN"]), \
                mock.patch.object(W, "get_interface_status", return_value={
                    "state": "已连接", "ssid": current, "bssid": "aa:bb:cc:dd:ee:09"}), \
                mock.patch.object(W, "scan_aps", side_effect=aps_should_not_scan), \
                mock.patch.object(W, "connect_wifi", side_effect=AssertionError("已连接当前网络不应重连")), \
                mock.patch.object(W, "set_autoswitch", return_value=True), \
                mock.patch.object(W, "countdown", return_value=True):
            rep = W.run_once(cfg, login_callback=lambda **k: W.AuthResult(True, "shifu", "登录成功"))
        self.assertTrue(rep.verified_online, rep)
        self.assertEqual(rep.wifi["ssid"], current)
        self.assertEqual(rep.wifi["bssid"], "aa:bb:cc:dd:ee:09")
        self.assertTrue(rep.auth["ok"])
        self.assertIn("204", rep.message)
        data = json.loads(Path(cfg["whitelist_file"]).read_text("utf-8"))
        self.assertIn("aa:bb:cc:dd:ee:09", data[current]["trusted"])

    def test_no_target_and_no_confirmed_portal_does_not_send_auth_packet(self):
        cfg = self._base_run(target_ssids=[])
        aps = [{"ssid": "CoffeeShop", "bssid": "aa:bb:cc:dd:ee:01", "rssi": 80,
                "band": "5", "channel": 36}]
        cb = mock.Mock(side_effect=AssertionError("未确认 Portal 不应调用认证"))
        with mock.patch.object(W, "detect_portal", return_value={"status": "NO_NETWORK", "detail": "HTTP 0", "location": ""}), \
                mock.patch.object(W, "get_wifi_interfaces", return_value=["WLAN"]), \
                mock.patch.object(W, "get_interface_status", return_value={"state": "已断开连接", "ssid": "", "bssid": ""}), \
                mock.patch.object(W, "scan_aps", return_value=aps):
            rep = W.run_once(cfg, login_callback=cb)
        self.assertFalse(rep.verified_online)
        self.assertIn(u"未确认目标认证环境，暂不发送认证包", rep.message)
        self.assertEqual(cb.call_count, 0)

    # ---------- v9.33：未就绪等待 / 倒计时节流 ----------
    def test_connected_target_ssid_dns_not_ready_waits_without_reconnect_or_scan(self):
        """开机已连上目标 WiFi 但 DNS 未生效：等待 IPv4/Portal 就绪，绝不扫描/重连/断线。"""
        cfg = self._base_run(target_ssids=["Campus-WiFi"], prefer_campus_when_online=True,
                             assoc_ready_timeout=0.6)
        logs = []
        no_net = {"status": "NO_NETWORK",
                  "detail": u"探测失败：<urlopen error [Errno 11001] getaddrinfo failed>",
                  "location": ""}
        with mock.patch.object(W, "detect_portal", side_effect=[
                no_net, no_net, {"status": "ONLINE", "detail": "HTTP 204", "location": ""}]), \
                mock.patch.object(W, "get_wifi_interfaces", return_value=["WLAN"]), \
                mock.patch.object(W, "get_interface_status", return_value={
                    "state": "已连接", "ssid": "Campus-WiFi", "bssid": "aa:bb:cc:dd:ee:09"}), \
                mock.patch.object(W, "get_interface_ipv4", side_effect=["", "10.0.1.23", "10.0.1.23"]), \
                mock.patch.object(W, "_wait_seconds", return_value=True), \
                mock.patch.object(W, "scan_aps", side_effect=AssertionError("未就绪等待不应扫描")), \
                mock.patch.object(W, "connect_wifi", side_effect=AssertionError("已连目标网不应重连")), \
                mock.patch.object(W, "disconnect_wifi", side_effect=AssertionError("不应断开已连目标网")):
            rep = W.run_once(cfg, log_func=logs.append)
        self.assertTrue(rep.verified_online, rep)
        self.assertEqual(rep.wifi["ssid"], "Campus-WiFi")
        self.assertIn(u"不重连", u"\n".join(logs))

    def test_connected_target_ssid_never_ready_returns_not_ready_without_touching_wifi(self):
        cfg = self._base_run(target_ssids=["Campus-WiFi"], prefer_campus_when_online=True,
                             assoc_ready_timeout=0.15)
        logs = []
        no_net = {"status": "NO_NETWORK", "detail": "getaddrinfo failed", "location": ""}
        with mock.patch.object(W, "detect_portal", return_value=no_net), \
                mock.patch.object(W, "get_wifi_interfaces", return_value=["WLAN"]), \
                mock.patch.object(W, "get_interface_status", return_value={
                    "state": "已连接", "ssid": "Campus-WiFi", "bssid": "aa:bb:cc:dd:ee:09"}), \
                mock.patch.object(W, "get_interface_ipv4", return_value="10.0.1.23"), \
                mock.patch.object(W, "_wait_seconds", return_value=True), \
                mock.patch.object(W, "scan_aps", side_effect=AssertionError("不应扫描")), \
                mock.patch.object(W, "connect_wifi", side_effect=AssertionError("不应重连")):
            rep = W.run_once(cfg, log_func=logs.append)
        self.assertFalse(rep.verified_online)
        self.assertIn(u"网络未就绪", rep.message)
        self.assertEqual(rep.wifi["ssid"], "Campus-WiFi")

    def test_countdown_logs_only_every_five_seconds(self):
        now = [1000.0]
        logs = []
        def fake_sleep(s):
            now[0] += s
        with mock.patch.object(W, "_clock", side_effect=lambda: now[0]), \
                mock.patch.object(W, "_sleep", side_effect=fake_sleep):
            ok = W.countdown(12, log_func=logs.append)
        self.assertTrue(ok)
        self.assertEqual(logs, [u"[检测到弹窗] 12s 后自动登录",
                                u"[检测到弹窗] 7s 后自动登录",
                                u"[检测到弹窗] 2s 后自动登录"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
