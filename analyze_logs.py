"""Аналізатор журналу сервера (JSON Lines): статистика, фільтри та виявлення аномалій.

  python analyze_logs.py logs/server.jsonl                   # підсумок і аномалії
  python analyze_logs.py logs/server.jsonl --event auth.fail # фільтр за подією
  python analyze_logs.py logs/server.jsonl --user bob --peer 127.0.0.3 --since 2026-11-28T10:00:00Z
  python analyze_logs.py logs/server.jsonl --json            # вивід у JSON
Можна вказати кілька файлів (напр., ротовані server.jsonl.1).
"""
import argparse
import collections
import json
import sys

CERT_REASONS = ("UNKNOWN_CA", "BAD_CERTIFICATE", "CERTIFICATE_EXPIRED", "CERTIFICATE_UNKNOWN", "CERTIFICATE_VERIFY",
                "CERTIFICATE_REQUIRED", "PEER_DID_NOT_RETURN_A_CERTIFICATE", "HANDSHAKE_FAILURE")
PLAIN_REASONS = ("WRONG_VERSION_NUMBER", "HTTP_REQUEST", "UNSUPPORTED_PROTOCOL", "NO_PROTOCOLS_AVAILABLE",
                 "RECORD_LAYER_FAILURE")  # залежить від версії OpenSSL: відкритий текст у TLS-порт
OLD_TLS = ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2")


def load(paths):
    out, bad = [], 0
    for p in paths:
        with open(p, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except ValueError:
                    bad += 1
    out.sort(key=lambda e: e.get("ts", ""))
    return out, bad


def ip_of(e):
    return str(e.get("peer", "?")).rsplit(":", 1)[0]


def apply_filters(ev, a):
    r = ev
    if a.event:
        r = [e for e in r if e.get("event", "").startswith(a.event)]
    if a.user:
        r = [e for e in r if e.get("user") == a.user]
    if a.peer:
        r = [e for e in r if ip_of(e) == a.peer or e.get("peer") == a.peer]
    if a.level:
        r = [e for e in r if e.get("level") == a.level.upper()]
    if a.since:
        r = [e for e in r if e.get("ts", "") >= a.since]
    if a.until:
        r = [e for e in r if e.get("ts", "") <= a.until]
    return r


def analyze(ev, threshold=3):
    cnt = collections.Counter(e.get("event") for e in ev)
    tls_ver = collections.Counter(e.get("tls_version") for e in ev if e.get("event") == "tls.handshake")
    ciphers = collections.Counter(e.get("cipher") for e in ev if e.get("event") == "tls.handshake")
    tls_fail = collections.Counter(e.get("reason") for e in ev if e.get("event") == "tls.fail")
    fail_ip = collections.Counter(ip_of(e) for e in ev if e.get("event") == "auth.fail")
    fail_user = collections.Counter(e.get("user") for e in ev if e.get("event") == "auth.fail")
    anomalies = []

    def add(sev, text):
        anomalies.append((sev, text))

    n_cert = sum(n for r, n in tls_fail.items() if any(k in str(r).upper() for k in CERT_REASONS))
    n_plain = sum(n for r, n in tls_fail.items() if any(k in str(r).upper() for k in PLAIN_REASONS))
    if n_cert:
        add("ВИСОКИЙ", f"{n_cert} збоїв TLS через сертифікати (невідомий CA / недійсний / прострочений / немає клієнтського): " +
            ", ".join(f"{r}={n}" for r, n in tls_fail.items() if any(k in str(r).upper() for k in CERT_REASONS)))
    if n_plain:
        add("СЕРЕДНІЙ", f"{n_plain} спроб підключення без TLS або зі старою версією протоколу (WRONG_VERSION_NUMBER / RECORD_LAYER_FAILURE тощо)")
    other = sum(tls_fail.values()) - n_cert - n_plain
    if other:
        add("НИЗЬКИЙ", f"{other} інших збоїв TLS: " + ", ".join(f"{r}={n}" for r, n in tls_fail.items()
                                                            if not any(k in str(r).upper() for k in CERT_REASONS + PLAIN_REASONS)))
    old = [v for v in tls_ver if v in OLD_TLS]
    if old:
        add("ВИСОКИЙ", "виявлено застарілі версії TLS: " + ", ".join(old))
    for ip, n in fail_ip.items():
        if n >= threshold:
            add("ВИСОКИЙ", f"{n} невдалих автентифікацій з адреси {ip}: ймовірний підбір паролів")
    for u, n in fail_user.items():
        if n >= threshold:
            add("ВИСОКИЙ", f"{n} невдалих автентифікацій для користувача '{u}': ймовірний підбір пароля")
    if cnt["auth.locked"]:
        add("СЕРЕДНІЙ", f"{cnt['auth.locked']} блокувань входу (auth.locked), {cnt['auth.blocked']} відхилених запитів під час блокування (429)")
    if cnt["data.bad_hmac"]:
        add("СЕРЕДНІЙ", f"{cnt['data.bad_hmac']} повідомлень із невірним HMAC: пошкодження чи підміна даних")
    if cnt["data.invalid_token"]:
        add("СЕРЕДНІЙ", f"{cnt['data.invalid_token']} запитів з недійсним токеном: можлива підміна/повторне використання токена")
    if cnt["acl.denied"]:
        who = collections.Counter(e.get("user") for e in ev if e.get("event") == "acl.denied")
        add("СЕРЕДНІЙ", f"{cnt['acl.denied']} відмов за правами доступу (403): " + ", ".join(f"{u}={n}" for u, n in who.items()))
    if cnt["data.token_expired"]:
        add("НИЗЬКИЙ", f"{cnt['data.token_expired']} запитів із простроченим токеном")
    # успішний вхід після серії невдач для одного користувача
    seq = collections.defaultdict(int)
    for e in ev:
        u = e.get("user")
        if e.get("event") == "auth.fail":
            seq[u] += 1
        elif e.get("event") == "auth.ok":
            if seq[u] >= threshold:
                add("ВИСОКИЙ", f"успішний вхід '{u}' після {seq[u]} невдалих спроб: перевірити, чи пароль не підібрано")
            seq[u] = 0
    order = {"ВИСОКИЙ": 0, "СЕРЕДНІЙ": 1, "НИЗЬКИЙ": 2}
    anomalies.sort(key=lambda x: order[x[0]])
    return {"total": len(ev), "events": dict(cnt), "tls_versions": dict(tls_ver), "ciphers": dict(ciphers),
            "tls_fail_reasons": dict(tls_fail), "auth_fail_by_ip": dict(fail_ip), "auth_fail_by_user": dict(fail_user),
            "anomalies": anomalies}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Аналіз журналу TLS-сервера")
    ap.add_argument("files", nargs="+")
    ap.add_argument("--event", help="префікс події, напр. auth або tls.fail")
    ap.add_argument("--user")
    ap.add_argument("--peer", help="IP або ip:port")
    ap.add_argument("--level")
    ap.add_argument("--since", help="ISO-час UTC, напр. 2026-11-28T10:00:00Z")
    ap.add_argument("--until")
    ap.add_argument("--threshold", type=int, default=3, help="поріг невдалих входів для аномалії")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--show", action="store_true", help="друкувати відфільтровані записи")
    a = ap.parse_args(argv)
    ev, bad = load(a.files)
    ev = apply_filters(ev, a)
    if a.show or a.event:
        for e in ev:
            print(json.dumps(e, ensure_ascii=False))
        print(f"-- записів: {len(ev)}")
        if not a.show and a.event:
            return 0
    r = analyze(ev, a.threshold)
    if a.json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
        return 0
    print(f"Записів у вибірці: {r['total']}" + (f" (пошкоджених рядків: {bad})" if bad else ""))
    print("Події:", ", ".join(f"{k}={v}" for k, v in sorted(r["events"].items())))
    print("Версії TLS:", r["tls_versions"] or "-", "| Cipher suite:", r["ciphers"] or "-")
    print("Причини збоїв TLS:", r["tls_fail_reasons"] or "-")
    print("Невдалі входи за IP:", r["auth_fail_by_ip"] or "-", "| за користувачем:", r["auth_fail_by_user"] or "-")
    print("\nНетипові випадки:" if r["anomalies"] else "\nНетипових випадків не виявлено.")
    for sev, text in r["anomalies"]:
        print(f"  [{sev}] {text}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
