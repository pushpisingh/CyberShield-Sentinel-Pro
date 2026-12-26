"""Offline self-signed CA and mTLS endpoint certificate generation/revocation."""

from __future__ import annotations

import datetime
import ipaddress
import os
from pathlib import Path
from typing import Iterable

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


class CertificateManager:
    """Issues local ECDSA P-256 certificates for offline LAN mTLS management."""

    def __init__(self, certs_dir: Path) -> None:
        self.certs_dir = certs_dir
        self.certs_dir.mkdir(parents=True, exist_ok=True)
        self.ca_key_path = self.certs_dir / "ca.key.pem"
        self.ca_cert_path = self.certs_dir / "ca.cert.pem"

    def ensure_ca(self, common_name: str = "CyberShield Sentinel Pro Internal CA") -> tuple[Path, Path]:
        if self.ca_key_path.exists() and self.ca_cert_path.exists():
            return self.ca_cert_path, self.ca_key_path
        key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.datetime.now(datetime.timezone.utc)
        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Centorion Consultancies"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(key, hashes.SHA256())
        )
        self._write_pem(self.ca_key_path, key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ), private=True)
        self._write_pem(self.ca_cert_path, cert.public_bytes(serialization.Encoding.PEM))
        return self.ca_cert_path, self.ca_key_path

    def issue_cert(
        self,
        common_name: str,
        is_server: bool = False,
        dns_names: Iterable[str] = (),
        ip_addrs: Iterable[str] = (),
        days_valid: int = 365,
    ) -> tuple[Path, Path, str]:
        """Issue a leaf cert signed by the internal CA. Returns (cert_path, key_path, serial_hex)."""
        self.ensure_ca()
        ca_key = serialization.load_pem_private_key(self.ca_key_path.read_bytes(), password=None)
        ca_cert = x509.load_pem_x509_certificate(self.ca_cert_path.read_bytes())
        key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.datetime.now(datetime.timezone.utc)
        subject = x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Centorion Consultancies"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ])
        san_items: list[x509.GeneralName] = [x509.DNSName(d) for d in dns_names]
        for addr in ip_addrs:
            try:
                san_items.append(x509.IPAddress(ipaddress.ip_address(addr)))
            except ValueError:
                pass
        if is_server and not san_items:
            san_items = [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]

        serial = x509.random_serial_number()
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(serial)
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=days_valid))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.ExtendedKeyUsage([
                    ExtendedKeyUsageOID.SERVER_AUTH if is_server else ExtendedKeyUsageOID.CLIENT_AUTH
                ]),
                critical=False,
            )
        )
        if san_items:
            builder = builder.add_extension(x509.SubjectAlternativeName(san_items), critical=False)
        cert = builder.sign(ca_key, hashes.SHA256())

        slug = common_name.replace(" ", "_").replace("/", "_")
        cert_path = self.certs_dir / f"{slug}.cert.pem"
        key_path = self.certs_dir / f"{slug}.key.pem"
        self._write_pem(key_path, key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ), private=True)
        self._write_pem(cert_path, cert.public_bytes(serialization.Encoding.PEM))
        return cert_path, key_path, format(serial, "x")

    @staticmethod
    def _write_pem(path: Path, data: bytes, private: bool = False) -> None:
        path.write_bytes(data)
        if private:
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
