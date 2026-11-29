"""Автотести: python -m unittest discover -s tests -v. Піднімають справжній TLS-сервер на вільному порту."""
import json
import os
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
import warnings

warnings.simplefilter("ignore", ResourceWarning)
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import analyze_logs
import client
import server
import users_tool

PW = {"alice": "Alice-Test-Pass1", "bob": "Bob-Test-Pass22"}


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = cls.tmp.name
        subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "gencerts.py"), "--out", d], check=True, capture_output=True)
        cls.certs = d
        cls.users = os.path.join(d, "users.json")
        for u, role in (("alice", "user"), ("bob", "admin")):
            users_tool.USERS_FILE = cls.users
            data = users_tool.load(cls.users)
            data[u] = {"role": role, "hash": users_tool.hash_password(PW[u])}
            json.dump(data, open(cls.users, "w"))
        cls.log = os.path.join(d, "s.jsonl")
        cls.srv = server.TLSServer("127.0.0.1", 0, f"{d}/server.crt", f"{d}/server.key", users_file=cls.users,
                                   token_ttl=2, lock_threshold=3, lock_seconds=2, log_path=cls.log).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.tmp.cleanup()

    def cl(self, **kw):
        kw.setdefault("ca", f"{self.certs}/ca.crt")
        return client.TLSClient("127.0.0.1", self.srv.port, **kw).connect()

    def events(self):
        time.sleep(0.15)
        with open(self.log, encoding="utf-8") as f:
            return [json.loads(l) for l in f]


class TestTLS(Base):
    def test_handshake_params(self):
        c = self.cl()
        i = c.info()
        self.assertIn(i["tls"], ("TLSv1.2", "TLSv1.3"))
        self.assertIn("localhost", i["san"])
        self.assertIn("Lab6 Demo CA", i["issuer"])
        c.close()

    def test_unknown_ca_rejected(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.cl(ca=None)

    def test_hostname_mismatch_rejected(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.cl(server_name="wrong.example.com")

    def test_plain_connection_rejected_and_logged(self):
        c = client.TLSClient("127.0.0.1", self.srv.port, plain=True).connect()
        try:
            c.sock.sendall(b'{"op":"auth"}\n')
            c.f.readline()
        except OSError:
            pass
        c.close()
        # причина залежить від версії OpenSSL (WRONG_VERSION_NUMBER, RECORD_LAYER_FAILURE, HTTP_REQUEST ...);
        # запис робить потік сервера, тому коротко чекаємо на його появу
        plain = ("WRONG_VERSION", "RECORD_LAYER_FAILURE", "HTTP_REQUEST", "UNKNOWN_PROTOCOL", "PROTOCOL")
        for _ in range(20):
            ev = self.events()
            if any(e["event"] == "tls.fail" and any(x in e["reason"] for x in plain) for e in ev):
                break
        self.assertTrue(any(e["event"] == "tls.fail" and any(x in e["reason"] for x in plain) for e in ev))

    def test_old_tls_rejected(self):
        c = client.TLSClient("127.0.0.1", self.srv.port, ca=f"{self.certs}/ca.crt")
        ctx = c.context()
        ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        ctx.maximum_version = ssl.TLSVersion.TLSv1_1
        s = __import__("socket").create_connection(("127.0.0.1", self.srv.port))
        with self.assertRaises((ssl.SSLError, OSError)):
            ctx.wrap_socket(s, server_hostname="127.0.0.1")

    def test_expired_cert_rejected(self):
        s2 = server.TLSServer("127.0.0.1", 0, f"{self.certs}/server_expired.crt", f"{self.certs}/server_expired.key",
                              users_file=self.users, log_path=os.path.join(self.tmp.name, "e.jsonl")).start()
        try:
            with self.assertRaises(ssl.SSLCertVerificationError) as cm:
                client.TLSClient("127.0.0.1", s2.port, ca=f"{self.certs}/ca.crt").connect()
            self.assertIn("expired", str(cm.exception))
        finally:
            s2.shutdown()

    def test_mtls(self):
        s2 = server.TLSServer("127.0.0.1", 0, f"{self.certs}/server.crt", f"{self.certs}/server.key", ca=f"{self.certs}/ca.crt",
                              require_client_cert=True, users_file=self.users, log_path=os.path.join(self.tmp.name, "m.jsonl")).start()
        try:
            c = client.TLSClient("127.0.0.1", s2.port, ca=f"{self.certs}/ca.crt").connect()
            with self.assertRaises((ssl.SSLError, OSError)):
                c.auth("alice", PW["alice"])       # у TLS 1.3 відмова приходить після рукостискання
            c2 = client.TLSClient("127.0.0.1", s2.port, ca=f"{self.certs}/ca.crt", cert=f"{self.certs}/client.crt",
                                  key=f"{self.certs}/client.key").connect()
            self.assertEqual(c2.auth("alice", PW["alice"])["code"], 200)
            c2.close()
            time.sleep(0.2)
            ev = [json.loads(l) for l in open(os.path.join(self.tmp.name, "m.jsonl"))]
            self.assertTrue(any(e.get("client_cn") == "lab6-client" for e in ev))
        finally:
            s2.shutdown()


class TestAuth(Base):
    def test_good_login_and_signed_echo(self):
        c = self.cl()
        r = c.auth("alice", PW["alice"])
        self.assertEqual((r["code"], r["role"]), (200, "user"))
        d = c.send_data("hello")
        self.assertEqual(d["code"], 200)
        self.assertTrue(c.verify_response(d))
        self.assertEqual(d["bytes"], 5)
        c.close()

    def test_file_roundtrip(self):
        import hashlib
        data = os.urandom(5000)
        c = self.cl()
        c.auth("alice", PW["alice"])
        r = c.send_data(data, binary=True)
        self.assertEqual(r["sha256"], hashlib.sha256(data).hexdigest())
        c.close()

    def test_bad_password_same_message_for_unknown_user(self):
        c = self.cl()
        a = c.auth("alice", "wrong-password-1")
        b = c.auth("nosuchuser", "wrong-password-1")
        self.assertEqual(a, b)
        self.assertEqual(a["code"], 401)
        c.close()

    def test_tampered_hmac_and_bad_token(self):
        c = self.cl()
        c.auth("alice", PW["alice"])
        r = c.send_data("x", tamper=True)
        self.assertEqual((r["code"], r["err"]), (400, "bad_hmac"))
        self.assertTrue(c.verify_response(r))
        r = c.send_data("x", bad_token=True)
        self.assertEqual((r["code"], r["err"]), (401, "invalid_token"))
        c.close()

    def test_data_before_auth(self):
        c = self.cl()
        r = c.request({"op": "data", "token": "abc", "payload": "x", "hmac": "00"})
        self.assertEqual(r["code"], 401)
        c.close()

    def test_roles(self):
        c = self.cl()
        c.auth("alice", PW["alice"])
        r = c.admin_stats()
        self.assertEqual((r["code"], r["err"]), (403, "forbidden"))
        c.close()
        c = self.cl()
        c.auth("bob", PW["bob"])
        r = c.admin_stats()
        self.assertEqual(r["code"], 200)
        self.assertTrue(c.verify_response(r))
        c.close()

    def test_token_expiry(self):
        c = self.cl()
        c.auth("alice", PW["alice"])
        time.sleep(2.3)
        self.assertEqual(c.send_data("late")["err"], "token_expired")
        c.close()

    def test_token_not_valid_on_other_connection(self):
        a, b = self.cl(), self.cl()
        tok = a.auth("alice", PW["alice"])["token"]
        b.auth("bob", PW["bob"])
        r = b.request({"op": "data", "token": tok, "payload": "x", "hmac": "00"})
        self.assertEqual(r["err"], "invalid_token")
        a.close(); b.close()

    def test_lockout_and_unlock(self):
        codes = []
        for _ in range(5):
            c = self.cl(source_ip="127.0.0.9")
            codes.append(c.auth("carol", "wrong-password-1")["code"])
            c.close()
        self.assertEqual(codes[:3], [401, 401, 401])
        self.assertEqual(codes[3:], [429, 429])
        c = self.cl(source_ip="127.0.0.9")
        r = c.auth("alice", PW["alice"])              # блокування за IP зачіпає й правильний пароль
        self.assertEqual(r["code"], 429)
        c.close()
        time.sleep(2.3)
        c = self.cl(source_ip="127.0.0.9")
        self.assertEqual(c.auth("alice", PW["alice"])["code"], 200)
        c.close()

    def test_bad_json(self):
        c = self.cl()
        c.sock.sendall(b"not json\n")
        self.assertEqual(json.loads(c.f.readline())["err"], "bad_json")
        c.close()


class TestLogsAndStorage(Base):
    def test_no_secrets_in_log(self):
        c = self.cl()
        r = c.auth("alice", PW["alice"])
        c.send_data("secret message body")
        c.close()
        text = open(self.log, encoding="utf-8").read()
        for s in (PW["alice"], r["token"], r["hmac_key"], "secret message body"):
            self.assertNotIn(s, text)

    def test_event_log_masks_fields(self):
        p = os.path.join(self.tmp.name, "mask.jsonl")
        lg = server.EventLog(p)
        lg.write("x", password="p", token="t", hmac_key="k", user="u")
        lg.close()
        rec = json.loads(open(p).read())
        self.assertEqual((rec["password"], rec["token"], rec["hmac_key"], rec["user"]), ("***", "***", "***", "u"))

    def test_password_hashes_salted(self):
        h1, h2 = users_tool.hash_password("Same-Password-1"), users_tool.hash_password("Same-Password-1")
        self.assertNotEqual(h1, h2)
        self.assertTrue(users_tool.verify_password("Same-Password-1", h1))
        self.assertFalse(users_tool.verify_password("Other-Password-1", h1))
        self.assertNotIn("Same-Password-1", h1)

    def test_analyzer_detects_anomalies(self):
        ev, _ = analyze_logs.load([self.log])
        # створюємо серію подій для аналізу
        for _ in range(3):
            c = self.cl(source_ip="127.0.0.7")
            c.auth("dave", "wrong-password-1")
            c.close()
        ev, _ = analyze_logs.load([self.log])
        r = analyze_logs.analyze(ev)
        text = " ".join(t for _, t in r["anomalies"])
        self.assertIn("підбір", text)
        self.assertIn("127.0.0.7", text)


if __name__ == "__main__":
    unittest.main()
