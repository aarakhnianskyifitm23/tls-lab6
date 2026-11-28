# TLS-Lab6: безпечний клієнт-серверний застосунок (ЛР №6)

TLS-сервер і TLS-клієнт мовою Python: перевірка сертифіката сервера за власним CA, автентифікація логін/пароль,
токен сесії, HMAC даних, ролі (user/admin), захист від перебору паролів, JSON-журнал і аналізатор аномалій.
Дисципліна: «Прикладні аспекти програмування в системах інформаційної та кібербезпеки», Київський столичний університет імені Бориса Грінченка.

> Навчальний проєкт. Сертифікати й паролі демо-користувачів призначені лише для демонстрації.

## Вимоги
Python 3.10+ (OpenSSL для модуля `ssl`). Сервер і клієнт - лише стандартна бібліотека.
`pip install -r requirements.txt` потрібен лише для генерації сертифікатів (`cryptography`).

## Швидкий старт
```bash
python scripts/gencerts.py                                   # CA, серверний, клієнтський (mTLS), прострочений сертифікати -> certs/
python users_tool.py add alice --role user --password 'Alice-Lab6-Pass1'
python users_tool.py add bob   --role admin --password 'Bob-Lab6-Pass2'
python server.py --port 8443                                 # TLS >= 1.2, журнал logs/server.jsonl
python client.py --ca certs/ca.crt --user alice --password 'Alice-Lab6-Pass1' --msg "hello TLS"
python client.py --ca certs/ca.crt --user alice --password 'Alice-Lab6-Pass1' --file data/test.txt
python client.py --ca certs/ca.crt --user bob --password 'Bob-Lab6-Pass2' --op admin_stats
python analyze_logs.py logs/server.jsonl                     # підсумок та аномалії
python scripts/run_demo.py                                   # усі сценарії автоматично -> outputs/demo_session.txt
python -m unittest discover -s tests -v                      # 21 автотест
```

## Протокол (JSON-рядки всередині TLS)
```
1) TLS handshake         клієнт перевіряє ланцюжок довіри до CA та ім'я хоста (SAN)
2) AUTH {username,password} -> сервер перевіряє хеш scrypt -> {token, hmac_key, role, expires_in}
3) DATA {token,payload,hmac} -> сервер перевіряє токен, строк дії, HMAC-SHA256(hmac_key, payload) -> {code, sha256, hmac}
   ADMIN_STATS {token}       -> 200 лише для ролі admin, інакше 403
```
Ключ HMAC генерується окремо для кожної сесії і передається клієнту тільки всередині TLS; відповіді сервера підписуються цим ключем.
Токен прив'язаний до з'єднання та має строк дії (`--token-ttl`, за замовчуванням 300 с).

## Файли
| Файл | Призначення |
|---|---|
| `server.py` | TLS-сервер (потік на з'єднання), автентифікація, ролі, блокування, JSON-журнал з ротацією |
| `client.py` | TLS-клієнт, вивід параметрів TLS і сертифіката, опції для негативних тестів |
| `scripts/gencerts.py` | генерація CA, серверного, клієнтського та простроченого сертифікатів (SAN: localhost, 127.0.0.1, ::1) |
| `users_tool.py` | керування користувачами (scrypt + сіль, політика пароля) |
| `analyze_logs.py` | аналізатор журналу: фільтри, статистика, аномалії |
| `scripts/run_demo.py` | автоматичний демонстраційний прогін |
| `tests/test_tls.py` | автотести з реальним TLS-сервером |
| `outputs/`, `logs/` | результати прогону: сесія, аналіз, тести, журнал |

## Журнал
`logs/server.jsonl`: час UTC (мс), рівень, подія, адреса клієнта, користувач, код відповіді, байти, версія TLS, cipher suite.
Паролі, токени й ключі HMAC не записуються (маскуються; у журнал потрапляє лише `token_id`). Ротація: 1 МБ, 5 архівних файлів.
Події: `conn.open/closed`, `tls.handshake/fail`, `auth.ok/fail/locked/blocked/logout`, `data.ok/bad_hmac/invalid_token/token_expired`,
`acl.denied`, `admin.stats`, `req.bad_json`, `server.start/stop`.

## Обмеження
Блокування та сесії зберігаються в пам'яті одного процесу; власний CA потрібно довіряти явно; приватні ключі (`certs/*.key`) не публікуються.
