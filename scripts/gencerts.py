"""Генерація сертифікатів для демо: власний CA, серверний, клієнтський (mTLS) і прострочений серверний.

  python scripts/gencerts.py [--out certs] [--ip 127.0.0.1 --ip 26.1.2.3] [--dns localhost]
Приватні ключі (*.key) не додаються до репозиторію (.gitignore).
"""
import argparse
import datetime as dt
import ipaddress
import os

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def new_key(bits):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def name(cn, org="Lab6 Demo"):
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, org), x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def save_key(path, key):
    with open(path, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    os.chmod(path, 0o600)


def save_cert(path, cert):
    with open(path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))


def build(subject, issuer, pub, signer, days, start, ca=False, san=None, eku=None, issuer_pub=None):
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(pub)
         .serial_number(x509.random_serial_number())
         .not_valid_before(start).not_valid_after(start + dt.timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_pub or pub), critical=False))
    if ca:
        b = b.add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), critical=True)
    else:
        b = b.add_extension(x509.KeyUsage(True, False, True, False, False, False, False, False, False), critical=True)
    if san:
        b = b.add_extension(x509.SubjectAlternativeName(san), critical=False)
    if eku:
        b = b.add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
    return b.sign(signer, hashes.SHA256())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="certs")
    ap.add_argument("--dns", action="append", default=None)
    ap.add_argument("--ip", action="append", default=None)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    dns = a.dns or ["localhost"]
    ips = a.ip or ["127.0.0.1", "::1"]
    san = [x509.DNSName(d) for d in dns] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    start = now - dt.timedelta(minutes=5)

    ca_key = new_key(3072)
    ca_name = name("Lab6 Demo CA")
    ca_cert = build(ca_name, ca_name, ca_key.public_key(), ca_key, 3650, start, ca=True)
    save_key(f"{a.out}/ca.key", ca_key); save_cert(f"{a.out}/ca.crt", ca_cert)

    def issue(cn, fname, days, begin, eku, with_san):
        k = new_key(2048)
        c = build(name(cn), ca_name, k.public_key(), ca_key, days, begin, san=san if with_san else None,
                  eku=eku, issuer_pub=ca_key.public_key())
        save_key(f"{a.out}/{fname}.key", k); save_cert(f"{a.out}/{fname}.crt", c)

    issue("localhost", "server", 365, start, ExtendedKeyUsageOID.SERVER_AUTH, True)
    issue("lab6-client", "client", 365, start, ExtendedKeyUsageOID.CLIENT_AUTH, False)
    issue("localhost", "server_expired", 60, now - dt.timedelta(days=120), ExtendedKeyUsageOID.SERVER_AUTH, True)
    print(f"Створено у {a.out}/: ca.crt ca.key server.crt server.key client.crt client.key server_expired.crt server_expired.key")
    print("SAN сервера:", ", ".join(dns + ips))


if __name__ == "__main__":
    main()
