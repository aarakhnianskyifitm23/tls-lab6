"""TLS-сервер: автентифікація (scrypt), токен сесії, HMAC даних, ролі, JSON-журнал.

Протокол (JSON-рядки всередині TLS):
  {"op":"auth","username":..,"password":..}            -> {"code":200,"token":..,"hmac_key":..,"role":..,"expires_in":..}
  {"op":"data","token":..,"payload":..,"encoding":"utf8|base64","hmac":hex(HMAC-SHA256(key, payload))}
  {"op":"admin_stats","token":..}                      (лише роль admin)
  {"op":"quit"}
Відповіді після автентифікації підписуються HMAC сесійного ключа (поле "hmac").
"""
import argparse
import base64
import binascii
import collections
import hashlib
import hmac
import json
import logging
import logging.handlers
import os
import secrets
import socket
import ssl
import threading
import time
from datetime import datetime, timezone

import users_tool

SECRET_FIELDS = {"password", "token", "hmac_key", "key", "secret", "hmac"}


# ------------------------------------------------------------------ журнал
class EventLog:
    """JSON Lines; ротація: 1 МБ, 5 архівних файлів; секрети маскуються."""

    def __init__(self, path, max_bytes=1_000_000, backups=5):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.logger = logging.getLogger(f"tlslab.{id(self)}")
        self.logger.setLevel(logging.INFO)
        self.logger.propagate = False
        h = logging.handlers.RotatingFileHandler(path, maxBytes=max_bytes, backupCount=backups, encoding="utf-8")
        h.setFormatter(logging.Formatter("%(message)s"))
        self.logger.addHandler(h)
        self.handler = h

    def write(self, event, level="INFO", **kw):
        rec = {"ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z", "level": level, "event": event}
        for k, v in kw.items():
            rec[k] = "***" if k in SECRET_FIELDS else v
        self.logger.info(json.dumps(rec, ensure_ascii=False))

    def close(self):
        self.handler.close()
        self.logger.removeHandler(self.handler)


# ------------------------------------------------------- захист від перебору
class Limiter:
    """Блокування за ім'ям користувача та за IP: threshold невдач за window секунд -> lock секунд."""

    def __init__(self, threshold=5, window=60, lock=60):
        self.threshold, self.window, self.lock = threshold, window, lock
        self.fails = collections.defaultdict(collections.deque)
        self.locked = {}
        self.mu = threading.Lock()

    def retry_after(self, keys):
        now = time.time()
        with self.mu:
            left = [self.locked[k] - now for k in keys if self.locked.get(k, 0) > now]
        return int(max(left) + 0.999) if left else 0

    def fail(self, keys):
        now = time.time()
        newly = []
        with self.mu:
            for k in keys:
                dq = self.fails[k]
                dq.append(now)
                while dq and now - dq[0] > self.window:
                    dq.popleft()
                if len(dq) >= self.threshold and self.locked.get(k, 0) <= now:
                    self.locked[k] = now + self.lock
                    dq.clear()
                    newly.append(k)
        return newly

    def reset(self, keys):
        with self.mu:
            for k in keys:
                self.fails.pop(k, None)


# ------------------------------------------------------------------- сервер
class TLSServer:
    def __init__(self, host="127.0.0.1", port=8443, cert="certs/server.crt", key="certs/server.key", ca=None,
                 require_client_cert=False, users_file=users_tool.USERS_FILE, token_ttl=300, lock_threshold=5,
                 lock_window=60, lock_seconds=60, log_path="logs/server.jsonl", idle_timeout=30):
        self.host, self.port, self.token_ttl, self.idle_timeout = host, port, token_ttl, idle_timeout
        self.users = users_tool.load(users_file)
        self.log = EventLog(log_path)
        self.limiter = Limiter(lock_threshold, lock_window, lock_seconds)
        self.require_client_cert = require_client_cert
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2          # TLS 1.0/1.1 та SSL відхиляються
        ctx.load_cert_chain(cert, key)
        if ca:
            ctx.load_verify_locations(cafile=ca)
        if require_client_cert:
            ctx.verify_mode = ssl.CERT_REQUIRED                 # mTLS
        self.ctx = ctx
        self.sock = None
        self.stop = threading.Event()
        self.sessions = {}
        self.sess_mu = threading.Lock()
        self.stats = collections.Counter()

    # -- життєвий цикл
    def start(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((self.host, self.port))
        self.sock.listen(64)
        self.sock.settimeout(0.5)
        self.port = self.sock.getsockname()[1]
        self.log.write("server.start", host=self.host, port=self.port, min_tls="TLSv1.2",
                       mtls=self.require_client_cert, token_ttl=self.token_ttl)
        threading.Thread(target=self._accept_loop, daemon=True).start()
        return self

    def _accept_loop(self):
        while not self.stop.is_set():
            try:
                conn, addr = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self.handle, args=(conn, addr), daemon=True).start()

    def shutdown(self):
        self.stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.log.write("server.stop")
        self.log.close()

    # -- обробка з'єднання
    def handle(self, raw, addr):
        ip, port = addr[0], addr[1]
        peer = f"{ip}:{port}"
        t0 = time.time()
        self.stats["connections"] += 1
        self.log.write("conn.open", peer=peer)
        raw.settimeout(10)
        try:
            conn = self.ctx.wrap_socket(raw, server_side=True)
        except (ssl.SSLError, OSError) as e:
            reason = getattr(e, "reason", None) or type(e).__name__
            self.stats["tls_fail"] += 1
            self.log.write("tls.fail", "WARNING", peer=peer, reason=str(reason), detail=str(e)[:160])
            self._close(raw, peer, t0)
            return
        conn.settimeout(self.idle_timeout)
        peer_cert = conn.getpeercert()
        client_cn = None
        if peer_cert:
            for rdn in peer_cert.get("subject", ()):
                for k, v in rdn:
                    if k == "commonName":
                        client_cn = v
        c = conn.cipher()
        self.log.write("tls.handshake", peer=peer, tls_version=conn.version(), cipher=c[0], bits=c[2], client_cn=client_cn)
        st = {"user": None, "role": None, "token": None, "key": None, "exp": 0, "ip": ip, "peer": peer}
        try:
            self._serve(conn, st)
        except (ssl.SSLError, OSError, ConnectionError) as e:
            self.log.write("conn.error", "WARNING", peer=peer, reason=getattr(e, "reason", None) or type(e).__name__,
                           detail=str(e)[:160])
        finally:
            if st["token"]:
                with self.sess_mu:
                    self.sessions.pop(st["token"], None)
            self._close(conn, peer, t0, user=st["user"])

    def _close(self, s, peer, t0, **kw):
        try:
            s.close()
        except OSError:
            pass
        self.log.write("conn.closed", peer=peer, duration_ms=int((time.time() - t0) * 1000), **kw)

    @staticmethod
    def _send(conn, obj, key=None):
        if key:
            body = json.dumps(obj, sort_keys=True, separators=(",", ":"))
            obj = dict(obj, hmac=hmac.new(key, body.encode(), "sha256").hexdigest())
        conn.sendall((json.dumps(obj, sort_keys=True) + "\n").encode())

    def _serve(self, conn, st):
        f = conn.makefile("rb")
        peer = st["peer"]
        while not self.stop.is_set():
            line = f.readline(1_048_576)
            if not line:
                return
            try:
                msg = json.loads(line.decode("utf-8"))
                if not isinstance(msg, dict):
                    raise ValueError
            except ValueError:
                self.log.write("req.bad_json", "WARNING", peer=peer)
                self._send(conn, {"code": 400, "err": "bad_json"})
                continue
            op = msg.get("op")
            if op == "auth":
                if st["user"]:
                    self._send(conn, {"code": 400, "err": "already_authenticated"})
                else:
                    self._auth(conn, st, msg)
            elif op in ("data", "admin_stats"):
                self._authed_op(conn, st, msg, op)
            elif op == "quit":
                if st["user"]:
                    self.log.write("auth.logout", peer=peer, user=st["user"])
                return
            else:
                self.log.write("req.unsupported_op", "WARNING", peer=peer, op=str(op)[:32])
                self._send(conn, {"code": 400, "err": "unsupported_op"})

    # -- автентифікація
    def _auth(self, conn, st, msg):
        peer, ip = st["peer"], st["ip"]
        user = str(msg.get("username", ""))[:64]
        pwd = str(msg.get("password", ""))
        keys = [("user", user), ("ip", ip)]
        wait = self.limiter.retry_after(keys)
        if wait:
            self.stats["auth_blocked"] += 1
            self.log.write("auth.blocked", "WARNING", peer=peer, user=user, code=429, retry_after=wait)
            self._send(conn, {"code": 429, "err": "locked", "retry_after": wait})
            return False
        rec = self.users.get(user)
        ok = users_tool.verify_password(pwd, rec["hash"] if rec else users_tool.DUMMY) and rec is not None
        if not ok:
            self.stats["auth_fail"] += 1
            self.log.write("auth.fail", "WARNING", peer=peer, user=user, code=401,
                           reason="bad_password" if rec else "unknown_user")
            for k in self.limiter.fail(keys):
                self.stats["auth_locked"] += 1
                self.log.write("auth.locked", "WARNING", peer=peer, user=user, scope=k[0], lock_seconds=self.limiter.lock)
            self._send(conn, {"code": 401, "err": "invalid_credentials"})   # однакова відповідь для обох випадків
            return False
        self.limiter.reset(keys)
        st.update(user=user, role=rec["role"], token=secrets.token_urlsafe(24), key=secrets.token_bytes(32),
                  exp=time.time() + self.token_ttl)
        with self.sess_mu:
            self.sessions[st["token"]] = user
        self.stats["auth_ok"] += 1
        self.log.write("auth.ok", peer=peer, user=user, role=rec["role"], code=200,
                       token_id=hashlib.sha256(st["token"].encode()).hexdigest()[:8], expires_in=self.token_ttl)
        self._send(conn, {"code": 200, "user": user, "role": rec["role"], "token": st["token"],
                          "hmac_key": st["key"].hex(), "expires_in": self.token_ttl})
        return True

    # -- операції після автентифікації
    def _authed_op(self, conn, st, msg, op):
        peer = st["peer"]
        tok = str(msg.get("token", ""))
        if not st["token"] or not hmac.compare_digest(tok.encode(), st["token"].encode()):
            self.log.write("data.invalid_token", "WARNING", peer=peer, user=st["user"], code=401)
            self._send(conn, {"code": 401, "err": "invalid_token"})
            return
        if time.time() > st["exp"]:
            self.log.write("data.token_expired", "WARNING", peer=peer, user=st["user"], code=401)
            self._send(conn, {"code": 401, "err": "token_expired"})
            return
        key = st["key"]
        if op == "admin_stats":
            if st["role"] != "admin":
                self.log.write("acl.denied", "WARNING", peer=peer, user=st["user"], role=st["role"], op=op, code=403)
                self._send(conn, {"code": 403, "err": "forbidden"}, key)
                return
            with self.sess_mu:
                n = len(self.sessions)
            self.log.write("admin.stats", peer=peer, user=st["user"], code=200)
            self._send(conn, {"code": 200, "active_sessions": n, "users": len(self.users),
                              "connections_total": self.stats["connections"], "auth_fail_total": self.stats["auth_fail"]}, key)
            return
        payload = msg.get("payload")
        tag = str(msg.get("hmac", ""))
        if not isinstance(payload, str):
            self._send(conn, {"code": 400, "err": "bad_payload"}, key)
            return
        calc = hmac.new(key, payload.encode("utf-8"), "sha256").hexdigest()
        if not hmac.compare_digest(calc, tag):
            self.log.write("data.bad_hmac", "WARNING", peer=peer, user=st["user"], code=400)
            self._send(conn, {"code": 400, "err": "bad_hmac"}, key)
            return
        try:
            data = base64.b64decode(payload, validate=True) if msg.get("encoding") == "base64" else payload.encode("utf-8")
        except (binascii.Error, ValueError):
            self._send(conn, {"code": 400, "err": "bad_payload"}, key)
            return
        self.log.write("data.ok", peer=peer, user=st["user"], code=200, bytes=len(data),
                       sha256=hashlib.sha256(data).hexdigest()[:16])
        self._send(conn, {"code": 200, "msg": "ack", "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}, key)


def main():
    ap = argparse.ArgumentParser(description="TLS-сервер ЛР6")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--cert", default="certs/server.crt")
    ap.add_argument("--key", default="certs/server.key")
    ap.add_argument("--ca", default=None, help="CA для перевірки клієнтських сертифікатів (mTLS)")
    ap.add_argument("--require-client-cert", action="store_true")
    ap.add_argument("--users", default=users_tool.USERS_FILE)
    ap.add_argument("--token-ttl", type=int, default=300)
    ap.add_argument("--lock-threshold", type=int, default=5)
    ap.add_argument("--lock-seconds", type=int, default=60)
    ap.add_argument("--log", default="logs/server.jsonl")
    a = ap.parse_args()
    srv = TLSServer(a.host, a.port, a.cert, a.key, a.ca, a.require_client_cert, a.users, a.token_ttl,
                    a.lock_threshold, 60, a.lock_seconds, a.log).start()
    print(f"TLS-сервер слухає {srv.host}:{srv.port} (TLS >= 1.2{', mTLS' if a.require_client_cert else ''}); журнал: {a.log}", flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        srv.shutdown()


if __name__ == "__main__":
    main()
