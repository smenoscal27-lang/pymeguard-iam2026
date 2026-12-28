"""Generador de certificado TLS local autofirmado para desarrollo en Windows.

Utiliza exclusivamente la librería `cryptography` (incluida en backend/.venv)
sin depender de binarios externos de OpenSSL.
Genera:
- certs/localhost.pem
- certs/localhost-key.pem
Con Subject Alternative Name (SAN) para `localhost` y `127.0.0.1`.
"""

import ipaddress
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def generate_local_tls_cert() -> tuple[Path, Path]:
    """Crea la pareja clave privada RSA 2048 + certificado X.509 autofirmado."""
    project_root = Path(__file__).resolve().parent.parent
    certs_dir = project_root / "certs"
    certs_dir.mkdir(parents=True, exist_ok=True)

    key_path = certs_dir / "localhost-key.pem"
    cert_path = certs_dir / "localhost.pem"

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "CO"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PymeGuard IAM Local Dev"),
            x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
        ]
    )

    now = datetime.now(timezone.utc)
    san = x509.SubjectAlternativeName(
        [
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
        ]
    )

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(san, critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(private_key, hashes.SHA256())
    )

    key_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    print(f"Certificado TLS generado: {cert_path}")
    print(f"Clave privada generada:   {key_path}")
    return cert_path, key_path


if __name__ == "__main__":
    generate_local_tls_cert()
