# -*- coding: utf-8 -*-
"""v9.24 安全加固回归测试（只用标准库 + 项目运行依赖，假凭据/临时目录）。

运行：
    python tests/test_hardening.py -v
"""
import base64
import hashlib
import importlib.util
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if (ROOT / "匿名者上网助手").is_dir():
    PROJECT = ROOT / "匿名者上网助手"
    DEPS = ROOT / ".testdeps"
else:
    # 已位于发布包内部：<PROJECT>/tests/test_hardening.py
    PROJECT = ROOT
    DEPS = ROOT.parent / ".testdeps"
if DEPS.is_dir():
    sys.path.insert(0, str(DEPS))

SECRET = "UnitTest-DoNotLeak-9f3a!"


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class _DummySettings(object):
    def get(self, key, default=None):
        return default


class HardeningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="anon-v924-test-",
                                               ignore_cleanup_errors=True)
        cls.tmp = Path(cls._tmp.name)
        cls.app = cls.tmp / "app"
        shutil.copytree(
            str(PROJECT), str(cls.app),
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "auth.log",
                                          "startup.log", "anonymous.log", "cred.*",
                                          "settings.json", "accounts.dat",
                                          "self_session.json", "traffic.json"),
        )
        cls.auth = load_module("anon_auth_v924_test", cls.app / "AnonymousAuth.py")
        cls.shifu = load_module(
            "anon_shifu_v924_test", cls.app / "engines" / "shifu" / "ShifuAuth.py")
        cls.srun = load_module(
            "anon_srun_v924_test", cls.app / "engines" / "srun" / "SrunCore.py")
        cls.selfmod = load_module("anon_self_v927_test", cls.app / "AnonymousSelf.py")

    @classmethod
    def tearDownClass(cls):
        # ShifuAuth 在 import 时会给模块日志器挂 FileHandler；Windows 上
        # 不关闭句柄临时目录就删不掉 auth.log。
        try:
            for h in list(cls.shifu.logger.handlers):
                cls.shifu.logger.removeHandler(h)
                h.close()
        except Exception:
            pass
        cls._tmp.cleanup()

    # ---------- 版本 / 编码 / 启动器 ----------
    def test_version_and_original_encodings(self):
        self.assertEqual(self.auth.VERSION, "v9.33")
        self.assertEqual(self.shifu.VERSION, "6.15")
        self.assertEqual(self.srun.APP_VERSION, "v9.17")
        for p in PROJECT.rglob("*.py"):
            p.read_bytes().decode("utf-8", "strict")
        for rel in ("启动.cmd", "启动.vbs", "使用说明.txt", "校验清单.txt"):
            raw = (PROJECT / rel).read_bytes()
            text = raw.decode("gb18030", "strict")
            self.assertEqual(text.encode("gb18030"), raw, rel)
            self.assertIn("匿名者", text, rel)
        cmd_text = (PROJECT / "启动.cmd").read_bytes().decode("gb18030")
        self.assertNotIn("--trusted-host", cmd_text)

    # ---------- 根密钥 fallback 修复 ----------
    def test_key_material_non_dpapi_roundtrip_and_legacy_repair(self):
        a = self.auth
        old = (a.CRED_TXT, a.CRED_DP, a._dpapi_protect, a._dpapi_unprotect)
        try:
            a.CRED_TXT = str(self.tmp / "fallback-cred.txt")
            a.CRED_DP = str(self.tmp / "fallback-cred.dp")
            a._dpapi_protect = lambda data: None
            a._dpapi_unprotect = lambda blob: None
            a._MAT_CACHE["v"] = None
            mat1 = a.key_material()
            self.assertEqual(len(mat1), 48)
            self.assertTrue(all(c in b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" for c in mat1))
            self.assertEqual(Path(a.CRED_TXT).read_text("utf-8").strip(),
                             mat1.decode("ascii"))
            a._MAT_CACHE["v"] = None
            mat2 = a.key_material()
            self.assertEqual(mat1, mat2, "重启后读回的密钥材料必须逐字节一致")
            blob = a.seal_cred({"username": "u-test", "password": SECRET})
            self.assertTrue(blob)
            self.assertNotIn(SECRET, blob)
            a._MAT_CACHE["v"] = None
            self.assertEqual(a.open_cred(blob)["password"], SECRET)

            # 模拟旧版把 base32 串又编码一次留下的 80 字符 cred.txt
            legacy_inner = base64.b32encode(os.urandom(30))       # 48 字节材料
            legacy_outer = base64.b32encode(legacy_inner).decode("ascii")
            self.assertEqual(len(legacy_outer), 80)
            Path(a.CRED_TXT).write_text(legacy_outer + "\n", "utf-8")
            a._MAT_CACHE["v"] = None
            repaired = a.key_material()
            self.assertEqual(repaired, legacy_inner)
            self.assertEqual(Path(a.CRED_TXT).read_text("utf-8").strip(),
                             legacy_inner.decode("ascii"))
        finally:
            a.CRED_TXT, a.CRED_DP, a._dpapi_protect, a._dpapi_unprotect = old
            a._MAT_CACHE["v"] = None

    # ---------- 融合层不再把石斧密码写明文 ----------
    def test_sync_account_shifu_uses_encrypted_store_only(self):
        a = self.auth
        engdir = self.tmp / "sync-engine"
        engdir.mkdir(exist_ok=True)
        (engdir / "ShifuAuth.py").write_text("# dummy marker\n", "utf-8")
        cfgpath = engdir / "config.ini"
        cfgpath.write_text(
            "[account]\nusername =\npassword =\npassword_enc =\n"
            "[setting]\ncheck_interval = 900\ntls_verify = 1\n", "utf-8")
        old_engines = a.ENGINES
        old_push = a.shifu_upsert_account
        calls = []
        try:
            a.ENGINES = {
                "srun": old_engines["srun"],
                "shifu": {"name": u"石斧 / 中兴 ZX 引擎", "dir": str(engdir),
                          "file": "ShifuAuth.py", "config": "config.ini"},
            }
            a.shifu_upsert_account = lambda user, pwd: (
                calls.append((user, pwd)) or {"ok": True, "current_account_id": user})
            cfg = {
                "account": {"username": "u-test", "password": SECRET},
                "engines": {"shifu_check_interval": "900",
                            "shifu_tls_verify": "0"},
            }
            ok, _name = a.sync_account("shifu", cfg)
            self.assertTrue(ok)
            self.assertEqual(calls, [("u-test", SECRET)])
            text = cfgpath.read_text("utf-8")
            self.assertNotIn(SECRET, text)
            self.assertRegex(text, r"(?m)^password\s*=\s*$")
            self.assertIn("username=u-test", text)
            self.assertIn("tls_verify=0", text)

            # 引擎账号库写入失败：返回失败，且绝不把新密码落入 config.ini
            cfgpath.write_text("[account]\nusername =\npassword =\n", "utf-8")
            a.shifu_upsert_account = lambda user, pwd: {"ok": False, "error": "disk full"}
            ok2, msg2 = a.sync_account("shifu", cfg)
            self.assertFalse(ok2)
            self.assertIn("disk full", msg2)
            self.assertNotIn(SECRET, cfgpath.read_text("utf-8"))
        finally:
            a.ENGINES = old_engines
            a.shifu_upsert_account = old_push

    # ---------- Shifu：密码顺序 / 来源限制 / 默认严格 TLS ----------
    def test_shifu_password_order_and_source_restrictions(self):
        s = self.shifu
        c_auto = s.PortalClient({"password_md5": "auto"}, "u-test", SECRET)
        attempts = c_auto._password_attempts()
        self.assertEqual([x[0] for x in attempts], [u"MD5", u"明文"])
        self.assertEqual(attempts[0][1], hashlib.md5(SECRET.encode("utf-8")).hexdigest())
        self.assertNotEqual(attempts[0][1], SECRET)
        c_md5 = s.PortalClient({"password_md5": "md5"}, "u-test", SECRET)
        self.assertEqual([x[0] for x in c_md5._password_attempts()], [u"MD5"])
        c_plain = s.PortalClient({"password_md5": "plain"}, "u-test", SECRET)
        self.assertEqual([x[0] for x in c_plain._password_attempts()], [u"明文"])
        self.assertTrue(c_auto.verify_tls)
        self.assertFalse(c_auto.allow_query_password)
        self.assertFalse(c_auto.allow_cross_host_login)
        self.assertFalse(s.PortalClient({"tls_verify": "0"}, "u", "p").verify_tls)
        same = s.PortalClient._same_host
        self.assertTrue(same("http://10.20.30.40/login", "http://10.20.30.40/portal"))
        self.assertTrue(same("https://portal.school.edu.cn/auth", "http://portal.school.edu.cn/"))
        self.assertFalse(same("https://evil.example/collect", "http://portal.school.edu.cn/"))
        self.assertFalse(same("file:///etc/passwd", "http://portal.school.edu.cn/"))

    def test_shifu_config_scrub_and_plaintext_migration(self):
        s = self.shifu
        cfgp = self.tmp / "legacy-shifu-config.ini"
        raw = ("[account]\r\n# 注释保留\r\nusername = u-test\r\n"
               "password = " + SECRET + "\r\n[setting]\r\n"
               "password_md5 = auto\r\nallow_query_password = 0\r\n").encode("utf-8")
        cfgp.write_bytes(raw)
        self.assertTrue(s.scrub_config_password(str(cfgp)))
        out = cfgp.read_bytes()
        self.assertNotIn(SECRET.encode("utf-8"), out)
        txt = out.decode("utf-8")
        self.assertIn("# 注释保留\r\n", txt)
        self.assertRegex(txt, r"(?m)^password =\r?$")
        self.assertIn("password_md5 = auto", txt)
        self.assertIn("allow_query_password = 0", txt)
        self.assertFalse(s.scrub_config_password(str(cfgp)))

        # 真正跑一遍 prepare_account：config.ini 明文 -> accounts.dat 密文 -> 清空明文
        old = (s.CONFIG_FILE, s._read_key_material)
        try:
            migrate_cfg = self.tmp / "migrate-shifu-config.ini"
            migrate_cfg.write_text(
                "[account]\nusername = u-test\npassword = " + SECRET +
                "\n[setting]\ncheck_interval = 900\n", "utf-8")
            s.CONFIG_FILE = str(migrate_cfg)
            s._read_key_material = lambda: b"unit-test-material-32-bytes-0000"
            accounts = s.AccountsStore(path=str(self.tmp / "migrated-accounts.dat"))
            cfg = s.load_config()
            self.assertEqual(cfg.get("password"), SECRET)
            u, p = s.prepare_account(accounts, _DummySettings(), cfg)
            self.assertEqual((u, p), ("u-test", SECRET))
            self.assertNotIn(SECRET, migrate_cfg.read_text("utf-8"))
            self.assertEqual(accounts.active_pair(), ("u-test", SECRET))
            self.assertNotIn(SECRET.encode("utf-8"),
                             (self.tmp / "migrated-accounts.dat").read_bytes())
        finally:
            s.CONFIG_FILE, s._read_key_material = old

    def test_shifu_help_does_not_prompt_or_create_secrets(self):
        engdir = self.tmp / "help-engine"
        shutil.copytree(str(PROJECT / "engines" / "shifu"), str(engdir),
                        ignore=shutil.ignore_patterns("__pycache__", "auth.log",
                                                      "cred.*", "settings.json",
                                                      "accounts.dat", "session_report.txt"))
        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUTF8"] = "1"
        if DEPS.is_dir():
            env["PYTHONPATH"] = str(DEPS)
        cp = subprocess.run([sys.executable, str(engdir / "ShifuAuth.py"), "--help"],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=30, env=env)
        out = cp.stdout.decode("utf-8", "replace")
        self.assertEqual(cp.returncode, 0, out)
        self.assertIn("用法", out)
        self.assertNotIn("请输入上网账号", out)
        for name in ("cred.txt", "cred.dp", "settings.json", "accounts.dat"):
            self.assertFalse((engdir / name).exists(), name)

    def test_shifu_cli_upsert_account_is_encrypted(self):
        engdir = self.tmp / "cli-upsert-engine"
        shutil.copytree(str(PROJECT / "engines" / "shifu"), str(engdir),
                        ignore=shutil.ignore_patterns("__pycache__", "auth.log",
                                                      "cred.*", "settings.json",
                                                      "accounts.dat", "session_report.txt"))
        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUTF8"] = "1"
        env["PYTHONPATH"] = str(DEPS) if DEPS.is_dir() else env.get("PYTHONPATH", "")
        payload = json.dumps({"user": "u-test", "password": SECRET}).encode("utf-8")
        cp = subprocess.run([sys.executable, str(engdir / "ShifuAuth.py"),
                             "--upsert-account"],
                            input=payload, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=40, env=env)
        out = cp.stdout.decode("utf-8", "replace")
        self.assertEqual(cp.returncode, 0, out)
        self.assertIn('"ok": true', out)
        accounts = engdir / "accounts.dat"
        self.assertTrue(accounts.is_file())
        self.assertNotIn(SECRET.encode("utf-8"), accounts.read_bytes())
        self.assertNotIn(SECRET, (engdir / "config.ini").read_text("utf-8"))
        cp2 = subprocess.run([sys.executable, str(engdir / "ShifuAuth.py"),
                              "--accounts-json"],
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, timeout=40, env=env)
        out2 = cp2.stdout.decode("utf-8", "replace")
        self.assertEqual(cp2.returncode, 0, out2)
        self.assertIn("u-test", out2)
        self.assertNotIn(SECRET, out2)

    # ---------- Srun：默认严格 TLS，显式兼容才接受自签证书 ----------
    def test_srun_tls_default_and_self_signed_behaviour(self):
        c1 = self.srun.SrunClient({"srun": {"tls_verify": "1"}})
        c2 = self.srun.SrunClient({"srun": {"tls_verify": "0"}})
        c3 = self.srun.SrunClient({"srun": {}})
        self.assertTrue(c1.tls_verify)
        self.assertFalse(c2.tls_verify)
        self.assertTrue(c3.tls_verify)

        try:
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import rsa
            from cryptography.x509.oid import NameOID
            import datetime
        except Exception as exc:
            self.skipTest("cryptography unavailable: %s" % exc)

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, u"127.0.0.1")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(minutes=5))
                .not_valid_after(now + datetime.timedelta(days=1))
                .add_extension(x509.SubjectAlternativeName([x509.IPAddress(
                    __import__("ipaddress").ip_address("127.0.0.1"))]), critical=False)
                .sign(key, hashes.SHA256()))
        certfile = self.tmp / "selfsigned.pem"
        keyfile = self.tmp / "selfsigned.key"
        certfile.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        keyfile.write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption()))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(certfile), str(keyfile))

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")
            def log_message(self, *args):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        srv.daemon_threads = True
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = "https://127.0.0.1:%d/" % srv.server_address[1]
            status_strict, _h, _b = self.srun.http_get(url, timeout=4.0, tls_verify=True)
            self.assertEqual(status_strict, -1, "自签证书在严格默认下必须被拒绝")
            status_compat, _h2, body = self.srun.http_get(url, timeout=4.0,
                                                           tls_verify=False)
            self.assertEqual(status_compat, 200)
            self.assertIn("ok", body)
        finally:
            srv.shutdown()
            srv.server_close()

    # ---------- v9.25：Wi-Fi Guard 可选接入 ShifuAuth ----------
    def test_shifu_wifi_guard_adapter_is_optional_and_reuses_auth(self):
        s = self.shifu
        off = s.PortalClient({"password_md5": "auto"}, "u-test", "p-test")
        self.assertFalse(off.wifi_guard_enabled)
        on = s.PortalClient({"wifi_guard_enabled": "1", "wifi_guard_interval_seconds": "20",
                             "wifi_guard_config": "wifi_guard.example.json"},
                            "u-test", "p-test")
        self.assertTrue(on.wifi_guard_enabled)
        wg = on._wifi_guard_module()
        opts = on._wifi_guard_options(wg)
        self.assertEqual(opts["account"], "u-test")
        self.assertEqual(opts["password"], "p-test")
        self.assertEqual(opts["portal_delay_seconds"], 25)
        self.assertEqual(opts["engine"], "auto")
        self.assertTrue(opts["reject_untrusted_ap"])
        # 真正认证仍调用现有 do_login；失败时保留错误摘要用于 STOP/RETRY 分类
        with mock.patch.object(on, "do_login", return_value=True):
            rep = on._wifi_guard_login_cb(portal={"location": "http://gw/login"})
        self.assertTrue(rep["ok"])
        self.assertEqual(rep["engine"], "shifu")
        self.assertEqual(rep["message"], u"认证成功")
        def fake_fail():
            on.last_login_message = u"密码错误"
            return False
        with mock.patch.object(on, "do_login", side_effect=fake_fail), \
                mock.patch.object(on, "legacy_login", return_value=False):
            rep2 = on._wifi_guard_login_cb(portal={"location": "http://gw/login"})
        self.assertFalse(rep2["ok"])
        self.assertEqual(rep2["message"], u"密码错误")
        self.assertEqual(wg.classify_auth_message(rep2["message"]), "STOP")
        on.cfg["no_auth"] = "1"
        rep3 = on._wifi_guard_login_cb(portal={"location": "http://gw/login"})
        self.assertFalse(rep3["ok"])
        self.assertIn(u"只读模式", rep3["message"])

    def test_multi_account_checkbox_order_fallback_and_random_policy(self):
        s = self.shifu
        old_read = s._read_key_material
        old_set_cur = s.set_current_account
        try:
            s._read_key_material = lambda: b"multi-account-test-material-00000"
            accounts = s.AccountsStore(path=str(self.tmp / "multi-accounts.dat"))
            self.assertTrue(accounts.upsert("acct-A", "pass-A"))
            self.assertTrue(accounts.upsert("acct-B", "pass-B"))
            self.assertTrue(accounts.upsert("acct-C", "pass-C"))
            settings = s.Settings(path=str(self.tmp / "multi-settings.json"))
            client = s.PortalClient({"password_md5": "auto"}, "acct-A", "pass-A")
            client.accounts_store = accounts
            client.attach_settings(settings)
            # 单账号默认：只返回当前 active 一个
            self.assertEqual(client._account_candidates(), [("acct-C", "pass-C")])
            settings.set("multi_account_mode", True)
            settings.set("account_selection_mode", "ordered")
            settings.set("enabled_accounts", ["acct-B", "acct-A"])
            settings.set("account_order", ["acct-B", "acct-A", "acct-C"])
            settings.save(); client.attach_settings(settings)
            c = client._account_candidates()
            self.assertEqual(c, [("acct-B", "pass-B"), ("acct-A", "pass-A")])
            # B 失败后 A 回退：第一个是 B，第二个是 A；未勾选 C 不参与
            self.assertEqual([u for u, _ in c], ["acct-B", "acct-A"])
            # 取消勾选 B → 只剩 A
            settings.set("enabled_accounts", ["acct-A"])
            settings.save(); client.attach_settings(settings)
            self.assertEqual(client._account_candidates(), [("acct-A", "pass-A")])
            # 随机：在 A/B/C 中洗牌，每个账号恰好出现一次（每轮不重复）
            settings.set("account_selection_mode", "random")
            settings.set("enabled_accounts", ["acct-A", "acct-B", "acct-C"])
            settings.set("account_order", ["acct-A", "acct-B", "acct-C"])
            settings.save(); client.attach_settings(settings)
            c = client._account_candidates()
            self.assertEqual({u for u, _ in c}, {"acct-A", "acct-B", "acct-C"})
            self.assertEqual(len(c), 3)
            # manual：只使用 current_account_id
            settings.set("account_selection_mode", "manual")
            settings.set("current_account_id", "acct-A")
            settings.save(); accounts.set_active("acct-A"); client.attach_settings(settings)
            self.assertEqual(client._account_candidates(), [("acct-A", "pass-A")])
        finally:
            s._read_key_material = old_read
            s.set_current_account = old_set_cur

    def test_explicit_switch_pair_used_immediately_by_wifi_guard_callback(self):
        s = self.shifu
        old_read = s._read_key_material
        try:
            s._read_key_material = lambda: b"pair-switch-test-material-000000"
            store = s.AccountsStore(path=str(self.tmp / "pair-switch.dat"))
            store.upsert("acct-255", "pass-255")
            store.upsert("acct-233", "pass-233")
            settings = s.Settings(path=str(self.tmp / "pair-switch-settings.json"))
            settings.set("multi_account_mode", True)
            settings.set("account_selection_mode", "manual")
            settings.set("current_account_id", "acct-233")
            settings.save()
            store.set_active("acct-233")
            client = s.PortalClient({"password_md5": "auto"}, "acct-255", "pass-255")
            client.accounts_store = store
            client.attach_settings(settings)
            seen = {}
            def fake_login():
                seen["pair"] = (client.username, client.password)
                return True
            with mock.patch.object(client, "do_login", side_effect=fake_login):
                rep = client._wifi_guard_login_cb(portal={"location": "https://auth.example/webauth.do"})
            self.assertTrue(rep["ok"])
            self.assertEqual(seen["pair"], ("acct-233", "pass-233"),
                             "切换到233后必须成对使用233的用户名和密码，不能沿用255的密码")
            # 再切回255也立即成对生效
            settings.set("current_account_id", "acct-255"); settings.save(); store.set_active("acct-255")
            client.attach_settings(settings)
            with mock.patch.object(client, "do_login", side_effect=fake_login):
                rep2 = client._wifi_guard_login_cb(portal={"location": "https://auth.example/webauth.do"})
            self.assertTrue(rep2["ok"])
            self.assertEqual(seen["pair"], ("acct-255", "pass-255"))
        finally:
            s._read_key_material = old_read

    def test_engine_dns_not_ready_is_detected_and_short_circuits_probe_pool(self):
        """v9.33：DNS 解析失败要标记“未就绪”，连续两次即停止整池超时等待。"""
        s = self.shifu
        import socket as _socket
        client = s.PortalClient({"password_md5": "auto"}, "u", "p")
        calls = []
        class Sess(object):
            def get(self, url, **kw):
                calls.append(url)
                raise _socket.gaierror(11001, "getaddrinfo failed")
        client.session = Sess()
        client.probe_url = "http://probe.invalid/generate_204"
        client.backup_probes = []
        client._probe_region = ""
        ok, ms, size = client._probe_single("http://probe.invalid/generate_204")
        self.assertFalse(ok)
        self.assertTrue(client.last_probe_not_ready)
        ok2, _, _ = client.probe_once()
        self.assertFalse(ok2)
        self.assertTrue(client.last_probe_not_ready)
        self.assertEqual(len(calls), 3, "1 次单探 + 全池只探 2 个就应快速返回")

    def test_engine_probe_pool_not_marked_not_ready_on_plain_timeout(self):
        s = self.shifu
        client = s.PortalClient({"password_md5": "auto"}, "u", "p")
        class Sess(object):
            def get(self, url, **kw):
                raise TimeoutError("timed out")
        client.session = Sess()
        client.probe_url = "http://probe.invalid/generate_204"
        client.backup_probes = []
        client._probe_region = ""
        ok, _, _ = client._probe_single("http://probe.invalid/generate_204")
        self.assertFalse(ok)
        self.assertFalse(client.last_probe_not_ready)

    def test_engine_countdown_cancels_old_wait_when_delay_changed_to_instant(self):
        """v9.33：改“无感立即”后旧倒计时立刻退出，不再继续倒数旧延迟。"""
        s = self.shifu
        settings = s.Settings(path=str(self.tmp / "delay-cancel-settings.json"))
        settings.set("portal_delay_seconds", 25)
        settings.save()
        client = s.PortalClient({"password_md5": "auto"}, "u", "p")
        client.attach_settings(settings)
        result = {}
        def run():
            t0 = time.monotonic()
            result["ok"] = client._countdown_marquee(25)
            result["elapsed"] = time.monotonic() - t0
        th = threading.Thread(target=run, daemon=True)
        th.start()
        time.sleep(0.8)
        self.assertTrue(th.is_alive(), "25 秒倒计时此时应仍在等待")
        settings.set("portal_delay_seconds", 0)
        settings.save()
        th.join(timeout=4)
        self.assertFalse(th.is_alive(), "改成无感后旧倒计时必须立即退出")
        self.assertTrue(result.get("ok"))
        self.assertLess(result.get("elapsed"), 3.0)

    def test_self_service_address_discovered_from_real_portal_log(self):
        a = self.auth
        old_base = a.BASE_DIR
        old_validate = a.validate_self_base
        fake = self.tmp / "self-discovery"
        (fake / "engines" / "shifu").mkdir(parents=True, exist_ok=True)
        (fake / "engines" / "shifu" / "auth.log").write_text(
            "2026-12-19 17:16:35 [INFO] 认证页址: https://auth.example.edu.cn/webauth.do?x=1&y=2\n"
            "2026-12-19 17:16:36 [INFO] 网关返回 LOGINSUCC\n", "utf-8")
        try:
            a.BASE_DIR = str(fake)
            cfg = {"detect": {"self_url": "http://10.0.0.1", "portal_host": ""},
                   "advanced": {"auth_ip": "1.1.1.1", "gateway": ""}}
            cands = a._self_base_candidates(cfg)
            bases = [x[0] for x in cands]
            self.assertIn("https://auth.example.edu.cn", bases)
            self.assertLess(bases.index("https://auth.example.edu.cn"), len(bases))
            # 旧 self_url 不可达时，应跳过它并选中从真实认证日志得到的门户 host
            a.validate_self_base = lambda base, timeout=3.5: base == "https://auth.example.edu.cn"
            self.assertEqual(a.discover_self_url(cfg, timeout=0.1), "https://auth.example.edu.cn")
            # portal_last.json 记录的引擎最近真实门户优先于旧错误网关
            (fake / "engines" / "shifu" / "portal_last.json").write_text(
                json.dumps({"base": "https://auth2.example.edu.cn"}), "utf-8")
            a.validate_self_base = lambda base, timeout=3.5: base == "https://auth2.example.edu.cn"
            self.assertEqual(a.discover_self_url(cfg, timeout=0.1), "https://auth2.example.edu.cn")
        finally:
            a.BASE_DIR = old_base
            a.validate_self_base = old_validate

    def test_self_service_real_endpoints_parse_and_format_usage_devices_history(self):
        S = self.selfmod
        import types
        calls = []
        fake = object.__new__(S.ZaxSelf)
        fake.account = "233"
        fake.last_err = ""
        def post(path, payload, timeout=None):
            calls.append((path, payload))
            if path == S.CHART_ENDPOINT:
                return 200, {"errcode": 0, "baseUseVo": {
                    "sameDayFlow": 512, "sameDayTime": 2.5, "sameMonthFlow": 2048,
                    "sameMonthTime": 80.25, "cumulativeFlow": 10240, "cumulativeTime": 320,
                    "remainMoney": 25.5, "sameMonthMoney": 14.5, "cumulativeMoney": 134.5,
                    "accountStatus": "正常", "limtFlows": "不限", "limtTimes": "不限"},
                    "baseChartVo": {"dates": ["2026-12-18", "2026-12-19"],
                                    "allFlows": [100, 200], "allUseTime": [1.5, 2.0],
                                    "uploadFlows": [20, 30], "downloadFlows": [80, 170]}}
            if path == S.BASEINFO_ENDPOINT:
                return 200, {"errcode": 0, "data": {
                    "authMessageVo": {"flowtimeflag": "2", "currMonthFlow": 2048,
                                      "currMonthTime": 80.25, "currAccumulateFlow": 512,
                                      "currAccumulateTime": 2.5, "lastMonthFlow": 1024,
                                      "lastMonthTime": 40, "accumulateFlow": 10240,
                                      "accumulateTime": 320, "currMonthMoney": 14.5,
                                      "lastMonthMoney": 10, "accumulateMoney": 134.5,
                                      "remainflow": 30720, "remaintime": 100,
                                      "internetTacticsName": "校园套餐"},
                    "bindingMessageVo": {"bindMsgVo": [{"accountMac": "AA:BB:CC:DD:EE:01"}]}}}
            if path == S.BILLDETAIL_ENDPOINT:
                return 200, {"errcode": 0, "total": 23, "rows": [{
                    "startDate": "2026-12-19 08:00:00", "uploadFlows": 12.5,
                    "downloadFlows": 300.75, "chargingDuration": 3661, "fee": 1.23,
                    "internetTacticsName": "校园套餐", "areaName": "图书馆",
                    "terminateCause": "用户下线", "accountIp": "10.0.0.160",
                    "accountMac": "AA:BB:CC:DD:EE:01", "accountId": "233"}]}
            return 200, {"errcode": 0, "data": {"rows": [], "total": 0}}
        fake._post = post
        dash = fake.dashboard()
        self.assertEqual(dash["use"]["sameDayFlow"], 512)
        self.assertEqual(dash["chart"]["dates"][-1], "2026-12-19")
        base = fake.baseinfo()
        self.assertEqual(base["authMessageVo"]["currMonthFlow"], 2048)
        bill = fake.billdetail(page_size=10, current_page=1)
        self.assertEqual(bill["total"], 23)
        self.assertEqual(bill["rows"][0]["chargingDuration"], 3661)
        self.assertEqual([c[0] for c in calls], [S.CHART_ENDPOINT, S.BASEINFO_ENDPOINT, S.BILLDETAIL_ENDPOINT])
        self.assertTrue(all(c[1]["accountId"] == "233" for c in calls))
        self.assertEqual(calls[-1][1]["page"], {"pageSize": 10, "currentPage": 1})
        rep = {"ok": True,
               "usage": dash["use"], "chart": dash["chart"],
               "cycle": base["authMessageVo"], "baseinfo": base, "bindings": [{"accountMac": "AA:BB:CC:DD:EE:01"}],
               "rows": [{"accountId": "233", "accountIp": "10.0.0.160",
                         "accountMac": "AA:BB:CC:DD:EE:01", "onlineTime": "2026-12-19 16:00:00",
                         "terminalType": "手机"}],
               "history": bill["rows"], "history_total": bill["total"],
               "online_sec": 7260, "online_since": "2026-12-19 16:00:00"}
        text = "\n".join(S.format_report(rep))
        for expected in ("【流量与时长概览】", "512.00 MB", "2.50 小时", "2.00 GB",
                         "【在线设备】共 1 台", "10.0.0.160", "AA:BB:CC:DD:EE:01",
                         "【上网清单】共 23 条", "2026-12-19 08:00:00", "01:01:01", "1.23",
                         "图书馆", "用户下线", "10.00 GB", "【已绑定 MAC】"):
            self.assertIn(expected, text, expected)
        # v9.31：展示层匿名别名——零 MAC 占位可替换成自定义伪 MAC；不匹配真实网卡时仍可展示别名
        rep_alias = dict(rep)
        rep_alias["rows"] = [dict(rep["rows"][0], accountMac="00:00:00:00:00:00", hostName="REAL-PC"),
                             dict(rep["rows"][0], accountMac="AA:BB:CC:DD:EE:99", hostName="REAL-PC2")]
        rep_alias["history"] = [dict(bill["rows"][0], accountMac="00:00:00:00:00:00")]
        rep_alias["bindings"] = [{"accountMac": "00:00:00:00:00:00"}]
        atext = "\n".join(S.format_report(rep_alias, alias={"mac": "02:11:22:33:44:55", "hostname": "ANON-TEST"}))
        self.assertNotIn("00:00:00:00:00:00", atext)
        self.assertNotIn("AA:BB:CC:DD:EE:99", atext)
        self.assertNotIn("REAL-PC", atext)
        self.assertGreaterEqual(atext.count("02:11:22:33:44:55"), 4)
        self.assertGreaterEqual(atext.count("ANON-TEST"), 2)
        self.assertTrue(S.make_alias_mac("seed-x").startswith("02:"))
        self.assertEqual(len(S.make_alias_mac("seed-x").split(":")), 6)
        self.assertEqual(S.make_alias_hostname("seed-x")[:5], "ANON-")
        # 未配置别名时，全零占位不冒充真实 MAC，明确显示“未上报”
        self.assertIn("未上报", "\n".join(S.format_report(rep_alias)))
        # bill_all 自动遍历所有分页（10/页，共23条 → 3页）
        z = object.__new__(S.ZaxSelf)
        z.account = "233"; z.last_err = ""
        allrows = [{"id": i, "startDate": "2026-12-19 00:00:%02d" % (i % 60)} for i in range(23)]
        def fake_detail(start_time="", end_time="", page_size=10, current_page=1):
            ps = int(page_size); cp = int(current_page)
            sl = allrows[(cp - 1) * ps: cp * ps]
            return {"rows": sl, "total": len(allrows)}
        z.billdetail = fake_detail
        got = z.bill_all(page_size=10, max_records=100, page_delay=0)
        self.assertEqual(len(got["rows"]), 23)
        self.assertEqual(got["total"], 23)
        self.assertEqual(got["pages"], 3)
        self.assertFalse(got["truncated"])
        self.assertEqual(got["rows"][0]["id"], 0)
        self.assertEqual(got["rows"][-1]["id"], 22)
        small = z.bill_all(page_size=10, max_records=15, page_delay=0)
        self.assertEqual(len(small["rows"]), 15)  # 最终严格截到本地上限
        self.assertTrue(small["truncated"])
        # run() 集成：真实只读接口结果写入 report，面板可据此展示
        class FakeZax(S.ZaxSelf):
            def __init__(self, *a, **k):
                self.net = types.SimpleNamespace(session_age=None)
                self.last_err = ""
            def login(self, **k): return True, "ok"
            def online(self): return rep["rows"]
            def dashboard(self): return {"use": dash["use"], "chart": dash["chart"]}
            def baseinfo(self): return base
            def billdetail(self, **k): return bill
            def bill_all(self, **k): return {"rows": bill["rows"], "total": 23, "pages": 1}
            def probe_usage(self): return []
        old_cls, old_detect = S.ZaxSelf, S.detect_version
        try:
            S.ZaxSelf = FakeZax
            S.detect_version = lambda *a, **k: ("old", "fake old")
            rr = S.run("https://auth.example", "233", "pw")
        finally:
            S.ZaxSelf, S.detect_version = old_cls, old_detect
        self.assertTrue(rr["ok"], rr)
        self.assertEqual(rr["usage"]["sameDayFlow"], 512)
        self.assertEqual(len(rr["rows"]), 1)
        self.assertEqual(len(rr["history"]), 1)
        self.assertEqual(rr["history_total"], 23)
        self.assertEqual(rr["cycle"]["internetTacticsName"], "校园套餐")
        self.assertTrue(any(p == S.BILLDETAIL_ENDPOINT for p, _ in rr["found"]))

    def test_self_service_login_hashes_password_like_shifu_web_and_classifies_password_error(self):
        S = self.selfmod
        # 与石斧自助网页登录页 JS c(password) 的 MD5 小写十六进制一致
        self.assertEqual(S.ZaxSelf.password_digest("123456"),
                         "e10adc3949ba59abbe56e057f20f883e")
        self.assertEqual(S.ZaxSelf.password_digest("Abc!@#2026"),
                         __import__("hashlib").md5(b"Abc!@#2026").hexdigest())
        self.assertEqual(S.diagnose("old", None, [], u"登录失败,密码错误 (errcode=1)")[0], "bad_password")
        self.assertEqual(S.diagnose("old", None, [], u"验证码错误 (errcode=2)")[0], "captcha_wrong")
        # 发送的是原始密码的网页同款摘要，不是引擎加密库里的密文，也不是明文
        z = object.__new__(S.ZaxSelf)
        z.account = "233"
        z.password = "123456"
        z.logged = False
        z.last_err = ""
        z._last_try = 0.0
        z.captcha_saved = ""
        sent = []
        class FakeNet(object):
            def save_session(self):
                return True
            def post_json(self, path, payload=None, timeout=None):
                sent.append((path, payload))
                if path == "/self/tologin.do":
                    return 200, {"errcode": "0", "data": {"verifyCode": "aGVsbG8="}}
                if path == "/self/login.do":
                    return 200, {"errcode": "0", "errmsg": "登录成功", "success": True, "data": "X,SQRG,A"}
                return 200, {"errcode": "0"}
        z.net = FakeNet()
        ok, msg = z.login(captcha="8K7P")
        self.assertTrue(ok, msg)
        login_call = [p for p in sent if p[0] == "/self/login.do"][0][1]
        self.assertEqual(login_call["accountId"], "233")
        self.assertEqual(login_call["password"], "e10adc3949ba59abbe56e057f20f883e")
        self.assertNotEqual(login_call["password"], "123456")
        self.assertEqual(login_call["verifyCode"], "8K7P")
        # 服务端返回字符串 "0" 也必须判成功（真实接口 errcode 是字符串）
        self.assertTrue(z.logged)

    # ---------- 旧深澜入口：同步的密文能读回，配置文件无明文 ----------
    def test_legacy_srun_config_uses_password_enc(self):
        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUTF8"] = "1"
        env["PYTHONPATH"] = str(DEPS) if DEPS.is_dir() else env.get("PYTHONPATH", "")
        code = (
            "import os,sys,json;"
            "root=os.path.abspath(os.path.join(os.getcwd(),'..','..'));"
            "sys.path.insert(0,root);"
            "sys.path.insert(0,os.getcwd());"
            "import SrunAuth as S;"
            "c=S.load_config();"
            "c['account']['username']='u-test';"
            "c['account']['password']=" + repr(SECRET) + ";"
            "S.save_config(c);"
            "txt=open(S.CONFIG_FILE,'r',encoding='utf-8').read();"
            "assert " + repr(SECRET) + " not in txt, 'plaintext leaked';"
            "assert 'password_enc=' in txt and 'password=' in txt;"
            "c2=S.load_config();"
            "assert c2['account']['password']==" + repr(SECRET) + ", 'decrypt failed';"
            "assert c2['account']['username']=='u-test';"
            "print('LEGACY_SRUN_OK')"
        )
        cp = subprocess.run([sys.executable, "-c", code],
                            cwd=str(self.app / "engines" / "srun"),
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            timeout=40, env=env)
        out = cp.stdout.decode("utf-8", "replace")
        self.assertEqual(cp.returncode, 0, out)
        self.assertIn("LEGACY_SRUN_OK", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
