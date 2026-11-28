"""TLS-клієнт: перевірка сертифіката сервера (CA), автентифікація, надсилання даних з HMAC.

Приклади:
  python client.py --ca certs/ca.crt --user alice --password '...' --msg "hello TLS"
  python client.py --ca certs/ca.crt --user alice --password '...' --file data/test.txt
  python client.py --ca certs/ca.crt --user bob --password '...' --op admin_stats
Опції для перевірки збоїв: --tamper, --bad-token, --plain, --server-name, --attempts, --wait, --tls-max
Використовується лише стандартна бібліотека Python.
"""
import argparse
import base64
import hashlib
import hmac
import json
import socket
import ssl
import sys
import time
import warnings

warnings.simplefilter("ignore", DeprecationWarning)   # TLSv1_1 лише для негативного тесту

VERSIONS = {"1.0": ssl.TLSVersion.TLSv1, "1.1": ssl.TLSVersion.TLSv1_1, "1.2": ssl.TLSVersion.TLSv1_2, "1.3": ssl.TLSVersion.TLSv1_3}


def flat(rdns):
    return ", ".join(f"{k}={v}" for rdn in rdns for k, v in rdn)


class TLSClient:
    def __init__(self, host="127.0.0.1", port=8443, ca=None, server_name=None, cert=None, key=None, tls_max=None,
                 plain=False, source_ip=None, timeout=10):
        self.host, self.port, self.ca, self.server_name = host, port, ca, server_name or host
        self.cert, self.key, self.tls_max, self.plain = cert, key, tls_max, plain
        self.source_ip, self.timeout = source_ip, timeout
        self.sock = self.f = None
        self.token = self.key_hmac = None

    def context(self):
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=self.ca)   # CERT_REQUIRED + check_hostname
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if self.tls_max:
            ctx.maximum_version = VERSIONS[self.tls_max]
        if self.cert and self.key:
            ctx.load_cert_chain(self.cert, self.key)
        return ctx

    def connect(self):
        s = socket.create_connection((self.host, self.port), self.timeout,
                                     source_address=(self.source_ip, 0) if self.source_ip else None)
        if not self.plain:
            s = self.context().wrap_socket(s, server_hostname=self.server_name)
        self.sock = s
        self.f = s.makefile("rb")
        return self

    def info(self):
        """Параметри TLS і сертифіката сервера."""
        if self.plain:
            return {"tls": None}
        c = self.sock.getpeercert()
        cipher = self.sock.cipher()
        return {"tls": self.sock.version(), "cipher": cipher[0], "bits": cipher[2],
                "subject": flat(c["subject"]), "issuer": flat(c["issuer"]),
                "san": ", ".join(f"{k}:{v}" for k, v in c.get("subjectAltName", ())),
                "not_before": c["notBefore"], "not_after": c["notAfter"], "serial": c["serialNumber"],
                "verified": True, "hostname": self.server_name}

    def request(self, obj):
        self.sock.sendall((json.dumps(obj) + "\n").encode())
        line = self.f.readline()
        if not line:
            raise ConnectionError("сервер закрив з'єднання")
        return json.loads(line.decode())

    def auth(self, user, password):
        r = self.request({"op": "auth", "username": user, "password": password})
        if r.get("code") == 200:
            self.token, self.key_hmac = r["token"], bytes.fromhex(r["hmac_key"])
        return r

    def verify_response(self, r):
        """Перевіряє підпис відповіді сервера. None - відповідь без підпису."""
        if "hmac" not in r or not self.key_hmac:
            return None
        body = {k: v for k, v in r.items() if k != "hmac"}
        calc = hmac.new(self.key_hmac, json.dumps(body, sort_keys=True, separators=(",", ":")).encode(), "sha256").hexdigest()
        return hmac.compare_digest(calc, r["hmac"])

    def send_data(self, data, binary=False, tamper=False, bad_token=False):
        payload = base64.b64encode(data).decode() if binary else data
        tag = hmac.new(self.key_hmac or b"", payload.encode(), "sha256").hexdigest()
        if tamper:                                     # імітація пошкодження HMAC
            tag = ("0" if tag[0] != "0" else "1") + tag[1:]
        msg = {"op": "data", "token": ("x" * 10 + self.token[10:]) if bad_token else self.token, "payload": payload,
               "encoding": "base64" if binary else "utf8", "hmac": tag}
        return self.request(msg)

    def admin_stats(self):
        return self.request({"op": "admin_stats", "token": self.token})

    def close(self):
        try:
            if self.sock and not self.plain:
                self.sock.sendall(b'{"op":"quit"}\n')
        except OSError:
            pass
        try:
            self.sock.close()
        except (OSError, AttributeError):
            pass


def show(label, r, cl):
    ok = cl.verify_response(r)
    if label.startswith("AUTH"):
        sig = "ключ сесії HMAC передано всередині TLS" if r.get("code") == 200 else "відповідь без підпису"
    else:
        sig = "підпис HMAC вірний" if ok else ("ПІДПИС НЕВІРНИЙ" if ok is False else "відповідь без підпису")
    shown = {k: v for k, v in r.items() if k not in ("hmac", "token", "hmac_key")}
    print(f"{label}: {json.dumps(shown, ensure_ascii=False)}  [{sig}]")


def run(a):
    cl = TLSClient(a.host, a.port, a.ca, a.server_name, a.cert, a.key, a.tls_max, a.plain, a.source_ip)
    try:
        cl.connect()
    except ssl.SSLCertVerificationError as e:
        print(f"TLS ПОМИЛКА (сертифікат): {e.verify_message} [код {e.verify_code}]")
        return 2
    except ssl.SSLError as e:
        print(f"TLS ПОМИЛКА: {getattr(e, 'reason', None) or e}")
        return 2
    except OSError as e:
        print(f"ПОМИЛКА З'ЄДНАННЯ: {e}")
        return 2
    try:
        i = cl.info()
        if i["tls"]:
            print(f"TLS: {i['tls']}, cipher {i['cipher']} ({i['bits']} біт)")
            print(f"Сертифікат: subject [{i['subject']}]; issuer [{i['issuer']}]")
            print(f"  SAN: {i['san']}; чинний {i['not_before']} - {i['not_after']}; serial {i['serial']}")
            print(f"  Перевірка: ланцюжок до CA успішний, ім'я хоста '{i['hostname']}' збігається зі SAN")
        else:
            print("УВАГА: з'єднання без TLS (--plain)")
        code = 0
        for n in range(1, a.attempts + 1):
            r = cl.auth(a.user, a.password)
            label = "AUTH" if a.attempts == 1 else f"AUTH #{n}"
            show(label, r, cl)
            if r.get("code") != 200:
                code = 1
                if a.attempts == 1:
                    return code
                continue
            code = 0
            break
        if not cl.token:
            return code or 1
        if a.wait:
            print(f"Очікування {a.wait} с (перевірка строку дії токена)...")
            time.sleep(a.wait)
        if a.op == "admin_stats":
            show("ADMIN_STATS", cl.admin_stats(), cl)
        else:
            if a.file:
                with open(a.file, "rb") as f:
                    data = f.read()
                r = cl.send_data(data, binary=True, tamper=a.tamper, bad_token=a.bad_token)
                print(f"Файл {a.file}: {len(data)} Б, локальний SHA-256 {hashlib.sha256(data).hexdigest()}")
            else:
                data = a.msg.encode()
                r = cl.send_data(a.msg, tamper=a.tamper, bad_token=a.bad_token)
            show("DATA", r, cl)
            if r.get("code") == 200:
                same = r.get("sha256") == hashlib.sha256(data).hexdigest()
                print(f"SHA-256 у відповіді {'збігається' if same else 'НЕ збігається'} з локальним")
        return 0 if r.get("code") == 200 else 1
    except (OSError, ValueError) as e:
        print(f"ПОМИЛКА: {type(e).__name__}: {getattr(e, 'reason', None) or e}")
        return 2
    finally:
        cl.close()


def main(argv=None):
    ap = argparse.ArgumentParser(description="TLS-клієнт ЛР6")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--ca", default=None, help="CA-сертифікат; без нього використовується системне сховище")
    ap.add_argument("--server-name", default=None, help="ім'я для перевірки сертифіката (SNI/SAN)")
    ap.add_argument("--cert")
    ap.add_argument("--key")
    ap.add_argument("--user", default="alice")
    ap.add_argument("--password", default="")
    ap.add_argument("--msg", default="hello TLS")
    ap.add_argument("--file")
    ap.add_argument("--op", choices=["data", "admin_stats"], default="data")
    ap.add_argument("--tamper", action="store_true")
    ap.add_argument("--bad-token", action="store_true")
    ap.add_argument("--plain", action="store_true", help="з'єднання без TLS (негативний тест)")
    ap.add_argument("--attempts", type=int, default=1)
    ap.add_argument("--wait", type=int, default=0)
    ap.add_argument("--tls-max", choices=list(VERSIONS))
    ap.add_argument("--source-ip")
    return run(ap.parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
