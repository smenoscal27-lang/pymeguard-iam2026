"""Pruebas de endurecimiento (Hardening) y protección contra fuerza bruta para PymeGuard IAM.

Comprueba:
1. Rate limiter en /auth/login: tras 5 intentos fallidos consecutivos, el 6to intento
   devuelve HTTP 429 Too Many Requests con cabecera Retry-After y registra `auth.rate_limited`.
2. Un login exitoso limpia el contador de intentos fallidos previos.
3. Rate limiter en /auth/login/2fa: bloquea con HTTP 429 tras 5 códigos 2FA inválidos.
4. Cabeceras defensivas HTTP (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`
   y `Strict-Transport-Security` bajo HTTPS).
"""

import os
import sys
from pathlib import Path

import pyotp
import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

TEST_DB_PATH = BACKEND_DIR / "test_pymeguard.db"
os.environ.setdefault("DATABASE_URL", f"sqlite:///{TEST_DB_PATH.as_posix()}")
os.environ.setdefault(
    "JWT_SECRET_KEY", "ClaveDePruebaSuperSeguraParaPymeGuardIAM_Fase1_2026_64chars!"
)
os.environ.setdefault("ENVIRONMENT", "testing")

from app.database import Base, SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.models import AuditLog, Role, User  # noqa: E402
from app.rate_limiter import login_rate_limiter  # noqa: E402
from app.security import encrypt_totp_secret, hash_password  # noqa: E402


@pytest.fixture(autouse=True)
def reset_hardening_env():
    """Prepara BD limpia y activa el rate limiter exclusivamente para estas pruebas."""
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)

    login_rate_limiter.reset_all()
    login_rate_limiter.set_test_override(True)

    db = SessionLocal()
    try:
        role_emp = Role(name="empleado", level=20, description="Empleado")
        role_admin = Role(name="admin", level=100, description="Admin")
        db.add_all([role_emp, role_admin])
        db.flush()

        totp_secret = pyotp.random_base32()
        db.add_all(
            [
                User(
                    email="admin@pymeguard.com",
                    full_name="Admin Hardening",
                    password_hash=hash_password("Admin#Pyme2026!"),
                    role_id=role_admin.id,
                    is_active=True,
                    token_version=1,
                ),
                User(
                    email="empleado@pymeguard.com",
                    full_name="Empleado Hardening",
                    password_hash=hash_password("Empleado*Pyme2026!"),
                    role_id=role_emp.id,
                    is_active=True,
                    token_version=1,
                    totp_enabled=True,
                    totp_secret=encrypt_totp_secret(totp_secret),
                ),
            ]
        )
        db.commit()
    finally:
        db.close()

    yield

    login_rate_limiter.reset_all()
    login_rate_limiter.set_test_override(None)
    engine.dispose()
    if TEST_DB_PATH.exists():
        TEST_DB_PATH.unlink()


client = TestClient(app)


def test_login_rate_limiter_blocks_after_5_failures_and_logs_event():
    for _ in range(5):
        resp = client.post(
            "/auth/login",
            json={"email": "admin@pymeguard.com", "password": "Incorrecta!123"},
        )
        assert resp.status_code == 401

    # 6to intento debe devolver 429 con Retry-After
    blocked = client.post(
        "/auth/login",
        json={"email": "admin@pymeguard.com", "password": "Admin#Pyme2026!"},
    )
    assert blocked.status_code == 429
    assert int(blocked.headers["retry-after"]) >= 1

    # El bloqueo debe quedar registrado en audit_logs
    db = SessionLocal()
    try:
        rate_log = (
            db.query(AuditLog)
            .filter(AuditLog.action == "auth.rate_limited")
            .first()
        )
        assert rate_log is not None
        assert rate_log.target == "admin@pymeguard.com"
    finally:
        db.close()


def test_login_success_resets_previous_failures():
    for _ in range(3):
        resp = client.post(
            "/auth/login",
            json={"email": "admin@pymeguard.com", "password": "MalaPassword!1"},
        )
        assert resp.status_code == 401

    ok = client.post(
        "/auth/login",
        json={"email": "admin@pymeguard.com", "password": "Admin#Pyme2026!"},
    )
    assert ok.status_code == 200

    # Tras éxito, vuelven a permitirse hasta 5 intentos antes del bloqueo
    for _ in range(3):
        resp = client.post(
            "/auth/login",
            json={"email": "admin@pymeguard.com", "password": "MalaPassword!1"},
        )
        assert resp.status_code == 401


def test_2fa_login_rate_limiter_returns_429():
    login_resp = client.post(
        "/auth/login",
        json={"email": "empleado@pymeguard.com", "password": "Empleado*Pyme2026!"},
    )
    assert login_resp.status_code == 200
    challenge_token = login_resp.json()["challenge_token"]

    for _ in range(5):
        bad_2fa = client.post(
            "/auth/login/2fa",
            json={"challenge_token": challenge_token, "code": "000000"},
        )
        assert bad_2fa.status_code == 401

    blocked = client.post(
        "/auth/login/2fa",
        json={"challenge_token": challenge_token, "code": "000000"},
    )
    assert blocked.status_code == 429
    assert int(blocked.headers["retry-after"]) >= 1


def test_security_headers_and_conditional_hsts():
    plain_resp = client.get("/health")
    assert plain_resp.headers["x-content-type-options"] == "nosniff"
    assert plain_resp.headers["x-frame-options"] == "DENY"
    assert plain_resp.headers["referrer-policy"] == "no-referrer"
    assert "strict-transport-security" not in plain_resp.headers

    https_resp = client.get("/health", headers={"X-Forwarded-Proto": "https"})
    assert (
        https_resp.headers["strict-transport-security"]
        == "max-age=31536000; includeSubDomains"
    )
