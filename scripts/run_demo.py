"""Повний демонстраційний прогін усіх сценаріїв ЛР6 -> outputs/demo_session.txt, logs/server.jsonl, outputs/*.txt.

  python scripts/run_demo.py
Запускає три сервери (8443 основний, 8444 з простроченим сертифікатом, 8445 з mTLS), виконує клієнтські сценарії
та аналізатор журналу. Паролі демо-користувачів: alice / Alice-Lab6-Pass1, bob / Bob-Lab6-Pass2 (лише для демо).
"""
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
PY = sys.executable
OUT = open("outputs/demo_session.txt", "w", encoding="utf-8")
A, B = "Alice-Lab6-Pass1", "Bob-Lab6-Pass2"
procs = []


def say(s=""):
    print(s)
    OUT.write(s + "\n")
    OUT.flush()


def sh(title, cmd, shown=None):
    say(f"\n# {title}")
    say("$ " + (shown or " ".join(cmd)).replace(PY, "python"))
    r = subprocess.run(cmd, capture_output=True, text=True)
    text = (r.stdout + r.stderr).rstrip()
    if text:
        say(text)
    return text


def server(args):
    p = subprocess.Popen([PY, "server.py", *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    procs.append(p)
    time.sleep(1.2)
    return p


def client(title, *args):
    return sh(title, [PY, "client.py", "--ca", "certs/ca.crt", *args])


try:
    if not os.path.exists("certs/ca.crt"):
        sh("Генерація сертифікатів", [PY, "scripts/gencerts.py"])
    if os.path.exists("logs/server.jsonl"):
        os.remove("logs/server.jsonl")
    sh("Користувачі (лише хеші scrypt)", [PY, "users_tool.py", "list"])
    sh("Перевірка ланцюжка довіри (openssl verify)", ["openssl", "verify", "-CAfile", "certs/ca.crt", "certs/server.crt"])
    sh("Параметри серверного сертифіката (openssl x509)", ["bash", "-c",
       "openssl x509 -in certs/server.crt -noout -subject -issuer -serial -dates -ext subjectAltName,extendedKeyUsage"],
       "openssl x509 -in certs/server.crt -noout -subject -issuer -serial -dates -ext subjectAltName,extendedKeyUsage")
    server(["--token-ttl", "5", "--port", "8443"])
    server(["--port", "8444", "--cert", "certs/server_expired.crt", "--key", "certs/server_expired.key"])
    server(["--port", "8445", "--require-client-cert", "--ca", "certs/ca.crt"])
    sh("Незалежна перевірка TLS-з'єднання (openssl s_client)", ["bash", "-c",
       "openssl s_client -connect 127.0.0.1:8443 -CAfile certs/ca.crt -verify_hostname localhost -brief </dev/null 2>&1 | head -12"],
       "openssl s_client -connect 127.0.0.1:8443 -CAfile certs/ca.crt -verify_hostname localhost -brief")

    say("\n==================== УСПІШНІ СЕСІЇ ====================")
    client("1. Успішна сесія alice: повідомлення", "--source-ip", "127.0.0.2", "--user", "alice", "--password", A, "--msg", "hello TLS")
    client("2. Надсилання файлу", "--source-ip", "127.0.0.2", "--user", "alice", "--password", A, "--file", "data/test.txt")

    say("\n==================== АВТЕНТИФІКАЦІЯ, ЦІЛІСНІСТЬ, ДОСТУП ====================")
    client("3. Неправильний пароль", "--source-ip", "127.0.0.4", "--user", "alice", "--password", "wrong-pass-1")
    client("4. Пошкоджений HMAC", "--source-ip", "127.0.0.4", "--user", "alice", "--password", A, "--tamper")
    client("5. Недійсний токен", "--source-ip", "127.0.0.4", "--user", "alice", "--password", A, "--bad-token")
    client("6. alice (user) викликає admin_stats: очікується 403", "--source-ip", "127.0.0.2", "--user", "alice", "--password", A, "--op", "admin_stats")
    client("7. bob (admin) викликає admin_stats: очікується 200", "--source-ip", "127.0.0.2", "--user", "bob", "--password", B, "--op", "admin_stats")

    say("\n==================== КЕЙСИ ЗБОЮ TLS ====================")
    sh("8. Клієнт без CA сервера (системне сховище довіри)", [PY, "client.py", "--source-ip", "127.0.0.5", "--user", "alice", "--password", A])
    client("9. Хибне ім'я хоста wrong.example.com", "--source-ip", "127.0.0.5", "--server-name", "wrong.example.com", "--user", "alice", "--password", A)
    sh("10. З'єднання без TLS (--plain) з TLS-портом", [PY, "client.py", "--plain", "--source-ip", "127.0.0.5", "--user", "alice", "--password", A])
    client("11. Прострочений сертифікат сервера (порт 8444)", "--source-ip", "127.0.0.5", "--port", "8444", "--user", "alice", "--password", A)
    client("12. Клієнт обмежений TLS 1.1 (сервер вимагає >= 1.2)", "--source-ip", "127.0.0.5", "--tls-max", "1.1", "--user", "alice", "--password", A)
    client("13. mTLS: клієнт без сертифіката (порт 8445)", "--source-ip", "127.0.0.5", "--port", "8445", "--user", "alice", "--password", A)
    client("14. mTLS: клієнт із сертифікатом client.crt", "--source-ip", "127.0.0.2", "--port", "8445", "--cert", "certs/client.crt",
           "--key", "certs/client.key", "--user", "alice", "--password", A)
    client("15. TLS 1.2 (максимум 1.2): інший cipher suite", "--source-ip", "127.0.0.2", "--tls-max", "1.2", "--user", "alice", "--password", A)

    say("\n==================== БЛОКУВАННЯ ТА ТОКЕН ====================")
    client("16. Перебір пароля bob: 7 спроб з однієї адреси", "--source-ip", "127.0.0.3", "--user", "bob", "--password", "guess-pass-1", "--attempts", "7")
    client("17. Правильний пароль під час блокування -> 429", "--source-ip", "127.0.0.3", "--user", "bob", "--password", B)
    client("18. Строк дії токена (TTL 5 с, очікування 8 с)", "--source-ip", "127.0.0.2", "--user", "alice", "--password", A, "--wait", "8")
    time.sleep(0.5)
finally:
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(5)
        except Exception:
            p.kill()

say("\n==================== ЖУРНАЛ ТА АНАЛІЗ ====================")
sh("Останні записи журналу", ["bash", "-c", "tail -n 8 logs/server.jsonl"], "tail -n 8 logs/server.jsonl")
sh("Підсумок і аномалії", [PY, "analyze_logs.py", "logs/server.jsonl"])
sh("Фільтр: події автентифікації (auth)", ["bash", "-c", f"{PY} analyze_logs.py logs/server.jsonl --event auth. | cut -c1-200 | head -30"],
   "python analyze_logs.py logs/server.jsonl --event auth.")
sh("Фільтр: збої TLS", [PY, "analyze_logs.py", "logs/server.jsonl", "--event", "tls.fail"])
sh("Фільтр: адреса 127.0.0.3 (підозрілий клієнт)", [PY, "analyze_logs.py", "logs/server.jsonl", "--peer", "127.0.0.3"])
OUT.close()
