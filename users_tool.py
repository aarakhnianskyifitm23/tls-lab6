"""Керування користувачами: паролі зберігаються лише як хеші scrypt з випадковою сіллю.

  python users_tool.py add alice --role user [--password ...]
  python users_tool.py list
Формат запису: scrypt$N$r$p$salt_b64$hash_b64
"""
import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
import re

USERS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "users.json")
N, R, P = 2 ** 14, 8, 1
ROLES = ("user", "admin")


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    h = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=N, r=R, p=P, dklen=32)
    return "scrypt$%d$%d$%d$%s$%s" % (N, R, P, base64.b64encode(salt).decode(), base64.b64encode(h).decode())


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, h = stored.split("$")
        if scheme != "scrypt":
            return False
        calc = hashlib.scrypt(password.encode("utf-8"), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p), dklen=32)
        return hmac.compare_digest(calc, base64.b64decode(h))
    except (ValueError, TypeError):
        return False


DUMMY = hash_password("dummy-password-for-timing")   # вирівнює час відповіді для невідомих імен


def load(path=USERS_FILE):
    if not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def check_policy(pw):
    if len(pw) < 10 or not re.search(r"[A-Za-z]", pw) or not re.search(r"\d", pw):
        raise ValueError("пароль: щонайменше 10 символів, літери й цифри")


def main():
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    a = sp.add_parser("add")
    a.add_argument("username")
    a.add_argument("--role", choices=ROLES, default="user")
    a.add_argument("--password")
    a.add_argument("--file", default=USERS_FILE)
    l = sp.add_parser("list")
    l.add_argument("--file", default=USERS_FILE)
    args = ap.parse_args()
    users = load(args.file)
    if args.cmd == "list":
        for u, rec in users.items():
            print(f"{u:<12} role={rec['role']:<6} hash={rec['hash'][:28]}...")
        return
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", args.username):
        raise SystemExit("ім'я: 1-32 символи [A-Za-z0-9_.-]")
    pw = args.password or getpass.getpass("Пароль: ")
    check_policy(pw)
    users[args.username] = {"role": args.role, "hash": hash_password(pw)}
    with open(args.file, "w", encoding="utf-8") as f:
        json.dump(users, f, indent=2, ensure_ascii=False)
    print(f"Користувача {args.username} ({args.role}) збережено; пароль у відкритому вигляді не зберігається.")


if __name__ == "__main__":
    main()
