"""Automated tests for Sentinel Honeypot SOC (standard library only)."""

import http.client
import io
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import sentinel_honeypot as S


def reset_state():
    S.CONFIG = S.merge_config({})
    S.SESSIONS.clear()
    S.LOGIN_FAILS.clear()
    S.NEEDS_RESTART = []
    S.store.clear()
    S.LISTENERS.clear()


class ConfigValidationTests(unittest.TestCase):
    def setUp(self):
        reset_state()

    def test_default_config_valid(self):
        cfg = S.merge_config({})
        self.assertEqual(S.validate_config(cfg), [])

    def test_duplicate_honeypot_ports(self):
        cfg = S.merge_config({})
        cfg["honeypot_ports"]["telnet"] = cfg["honeypot_ports"]["ssh"]
        errors = S.validate_config(cfg)
        self.assertTrue(any("both use port" in e for e in errors))

    def test_port_out_of_range(self):
        cfg = S.merge_config({})
        cfg["honeypot_ports"]["ssh"] = 80
        errors = S.validate_config(cfg)
        self.assertTrue(any("outside 1024-65535" in e for e in errors))

    def test_dashboard_port_clash(self):
        cfg = S.merge_config({})
        cfg["dashboard_port"] = cfg["honeypot_ports"]["ssh"]
        errors = S.validate_config(cfg)
        self.assertTrue(any("also used by the" in e for e in errors))

    def test_string_ports_normalized(self):
        cfg = S.merge_config({})
        cfg["honeypot_ports"]["ssh"] = "2222"
        cfg["dashboard_port"] = "8080"
        S.validate_config(cfg)
        self.assertEqual(cfg["honeypot_ports"]["ssh"], 2222)
        self.assertEqual(cfg["dashboard_port"], 8080)

    def test_local_mode_requires_loopback(self):
        cfg = S.merge_config({})
        cfg["dashboard_bind"] = "0.0.0.0"
        errors = S.validate_config(cfg)
        self.assertTrue(any("local mode: dashboard_bind" in e for e in errors))

    def test_local_mode_requires_no_tls(self):
        cfg = S.merge_config({})
        cfg["tls_mode"] = "proxy"
        errors = S.validate_config(cfg)
        self.assertTrue(any("local mode: tls_mode" in e for e in errors))

    def test_remote_mode_requires_password(self):
        cfg = S.merge_config({})
        cfg["mode"] = "remote"
        cfg["tls_mode"] = "proxy"
        cfg["public_host"] = "example.com"
        cfg["trusted_proxies"] = ["127.0.0.1"]
        errors = S.validate_config(cfg)
        self.assertTrue(any("dashboard password is required" in e for e in errors))

    def test_remote_mode_requires_tls(self):
        cfg = S.merge_config({})
        cfg["mode"] = "remote"
        cfg["public_host"] = "example.com"
        cfg["auth_hash"] = "x"
        errors = S.validate_config(cfg)
        self.assertTrue(any("tls_mode must be" in e for e in errors))

    def test_proxy_mode_requires_trusted_proxy(self):
        cfg = S.merge_config({})
        cfg["mode"] = "remote"
        cfg["tls_mode"] = "proxy"
        cfg["public_host"] = "example.com"
        cfg["auth_hash"] = "x"
        cfg["trusted_proxies"] = []
        errors = S.validate_config(cfg)
        self.assertTrue(any("trusted_proxies must contain" in e for e in errors))

    def test_find_free_port(self):
        port = S.find_free_port("127.0.0.1")
        self.assertIsInstance(port, int)
        self.assertGreaterEqual(port, 49152)
        self.assertLessEqual(port, 65535)


class PasswordTests(unittest.TestCase):
    def test_hash_and_verify(self):
        h = S.hash_password("correct horse battery staple")
        self.assertTrue(h.startswith("scrypt$16384$8$1$"))
        self.assertTrue(S.verify_password("correct horse battery staple", h))
        self.assertFalse(S.verify_password("wrong", h))

    def test_verify_malformed(self):
        self.assertFalse(S.verify_password("x", ""))
        self.assertFalse(S.verify_password("x", "not-a-hash"))
        self.assertFalse(S.verify_password("x", "scrypt$1$2$3$bad$bad"))


class SessionTests(unittest.TestCase):
    def setUp(self):
        reset_state()

    def test_new_and_get_session(self):
        sid, sess = S.new_session("admin")
        self.assertTrue(sid)
        self.assertEqual(sess["user"], "admin")
        self.assertIn("csrf", sess)
        got = S.get_session(sid)
        self.assertEqual(got["user"], "admin")
        self.assertIsNone(S.get_session("nope"))

    def test_session_expiry(self):
        sid, sess = S.new_session("admin")
        # force expiry
        with S.SESSIONS_LOCK:
            S.SESSIONS[sid]["expires"] = time.time() - 1
        self.assertIsNone(S.get_session(sid))

    def test_drop_session(self):
        sid, sess = S.new_session("admin")
        S.drop_session(sid)
        self.assertIsNone(S.get_session(sid))

    def test_login_rate_limit(self):
        ip = "10.0.0.5"
        self.assertEqual(S.login_blocked(ip), 0)
        for _ in range(S.LOGIN_MAX_FAILS):
            S.login_failed(ip)
        wait = S.login_blocked(ip)
        self.assertGreater(wait, 0)


class TrustedProxyTests(unittest.TestCase):
    def setUp(self):
        reset_state()
        S.CONFIG["trusted_proxies"] = ["127.0.0.0/24"]

    def test_is_trusted(self):
        self.assertTrue(S.is_trusted("127.0.0.1"))
        self.assertFalse(S.is_trusted("8.8.8.8"))

    def test_trusted_networks_parse(self):
        nets = S.trusted_networks()
        self.assertEqual(len(nets), 1)


class CSRFTests(unittest.TestCase):
    def setUp(self):
        reset_state()
        S.CONFIG = S.merge_config({})

    def _make_handler(self, headers):
        h = S.UIHandler.__new__(S.UIHandler)
        h.client_address = ("127.0.0.1", 1234)
        h.headers = headers
        return h

    def test_csrf_ok_valid(self):
        sid, sess = S.new_session("admin")
        headers = {
            "X-CSRF-Token": sess["csrf"],
            "Host": "127.0.0.1:8080",
            "Origin": "http://127.0.0.1:8080",
        }
        h = self._make_handler(headers)
        self.assertTrue(h.csrf_ok(sess))

    def test_csrf_ok_missing_token(self):
        sid, sess = S.new_session("admin")
        headers = {"Host": "127.0.0.1:8080"}
        h = self._make_handler(headers)
        self.assertFalse(h.csrf_ok(sess))

    def test_csrf_ok_bad_origin(self):
        sid, sess = S.new_session("admin")
        headers = {
            "X-CSRF-Token": sess["csrf"],
            "Host": "127.0.0.1:8080",
            "Origin": "http://evil.example.com",
        }
        h = self._make_handler(headers)
        self.assertFalse(h.csrf_ok(sess))

    def test_csrf_ok_no_session(self):
        headers = {"X-CSRF-Token": "x", "Host": "127.0.0.1:8080"}
        h = self._make_handler(headers)
        self.assertFalse(h.csrf_ok(None))


class ListenerE2ETests(unittest.TestCase):
    def setUp(self):
        reset_state()
        S.CONFIG = S.merge_config({})
        self.port = S.find_free_port("127.0.0.1")

    def test_ftp_listener_connection(self):
        S.start_listener(self.port, "ftp", S.HANDLERS["ftp"])
        time.sleep(0.3)
        info = [i for i in S.listener_list() if i["port"] == self.port]
        self.assertTrue(info and info[0]["state"] == "listening",
                        "listener not listening: %r" % info)
        s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        banner = s.recv(200)
        self.assertIn(b"220 sentinel FTP server ready", banner)
        s.sendall(b"QUIT\r\n")
        s.close()
        # wait for event to be recorded
        deadline = time.time() + 3
        while time.time() < deadline and not S.store.all():
            time.sleep(0.1)
        events = S.store.all()
        self.assertTrue(events, "no event recorded")
        ev = events[-1]
        self.assertEqual(ev["service"], "ftp")
        self.assertEqual(ev["port"], self.port)
        self.assertEqual(ev["ip"], "127.0.0.1")


class CertTests(unittest.TestCase):
    def setUp(self):
        reset_state()

    def test_cert_check_missing_file(self):
        cfg = S.merge_config({})
        cfg["tls_cert"] = "/no/such/cert.pem"
        cfg["tls_key"] = "/no/such/key.pem"
        ok, message, details = S.cert_check(cfg)
        self.assertFalse(ok)
        self.assertIn("cannot read certificate", message)

    @unittest.skipUnless(shutil.which("openssl"), "openssl not available")
    def test_cert_check_valid_cert(self):
        d = tempfile.mkdtemp()
        try:
            cert = os.path.join(d, "cert.pem")
            key = os.path.join(d, "key.pem")
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                 "-keyout", key, "-out", cert, "-days", "10", "-subj", "/CN=localhost"],
                check=True, capture_output=True)
            cfg = S.merge_config({})
            cfg["tls_cert"] = cert
            cfg["tls_key"] = key
            ok, message, details = S.cert_check(cfg)
            self.assertTrue(ok, message)
            self.assertIsNotNone(details.get("days_left"))
        finally:
            import shutil as _sh
            _sh.rmtree(d, ignore_errors=True)


class StatusAndExportTests(unittest.TestCase):
    def setUp(self):
        reset_state()
        S.CONFIG = S.merge_config({})

    def test_status_json(self):
        sj = S.status_json()
        self.assertEqual(sj["mode"], "local")
        self.assertIn("listeners", sj)
        self.assertEqual(sj["total"], 0)

    def test_export_csv_empty(self):
        data = S.export_data("csv")
        self.assertIn("id,timestamp_utc", data)

    def test_caddyfile_generation(self):
        S.CONFIG = S.merge_config({})
        S.CONFIG["mode"] = "remote"
        S.CONFIG["tls_mode"] = "proxy"
        S.CONFIG["public_host"] = "honeypot.example.com"
        out = S.caddyfile(S.CONFIG)
        self.assertIn("honeypot.example.com", out)
        self.assertIn("reverse_proxy", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
