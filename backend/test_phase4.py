"""Pruebas automatizadas de Fase 4 (Offboarding Express y Auditoría SHA-256) para PymeGuard IAM.

Comprueba:
1. Offboarding Express revoca al instante access_token (401), refresh_token (401) y sso_ticket (401).
2. Empleado y gerente reciben 403 si intentan ejecutar /users/{id}/offboard.
3. Admin no puede darse offboarding a sí mismo (400).
4. Eventos de login, intento fallido, cambio de rol, SSO y offboarding quedan en audit_logs
   con cadena SHA-256 válida (`GET /audit/verify` -> `valid: true`).
5. Alterar manualmente una fila en SQLite rompe la verificación indicando el `broken_at_id` exacto.
6. Empleado recibe 403 al intentar acceder a `/audit/logs`, `/audit/verify` y `/audit/export`.
7. Auditor puede consultar `/audit/logs`, verificar integridad y exportar en `csv` y `json`.
8. Ningún registro de `audit_logs` contiene contraseñas en texto plano, `password_hash` ni `totp_secret`.
"""

import os
import sys
from pathlib import Path

import pyotp
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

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
from app.models import App, AuditLog, Role, User  # noqa: E402
from app.security import hash_password  # noqa: E402


@pytest.fixture(autouse=True)
def reset_test_db():
    """Recrea esquema limpio con roles, apps y usuarios base para Fase 4."""
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)

    db = SessionLocal()
    try:
        roles = {
            "admin": Role(name="admin", level=100, description="Admin"),
            "gerente": Role(name="gerente", level=80, description="Gerente"),
            "contador": Role(name="contador", level=60, description="Contador"),
            "auditor": Role(name="auditor", level=50, description="Auditor"),
            "empleado": Role(name="empleado", level=20, description="Empleado"),
        }
        db.add_all(roles.values())
        db.flush()

        db.add_all(
            [
                App(
                    name="Software Contable",
                    slug="software-contable",
                    description="Sistema contable",
                    url="https://contabilidad.pymeguard.local",
                    icon="calculator",
                    is_active=True,
                    roles=[roles["admin"], roles["gerente"], roles["contador"]],
                ),
                App(
                    name="Nube Corporativa",
                    slug="nube-corporativa",
                    description="Almacenamiento interno",
                    url="https://nube.pymeguard.local",
                    icon="cloud",
                    is_active=True,
                    roles=[
                        roles["admin"],
                        roles["gerente"],
                        roles["contador"],
                        roles["auditor"],
                        roles["empleado"],
                    ],
                ),
            ]
        )

        db.add_all(
            [
                User(
                    email="admin@pymeguard.com",
                    full_name="Admin Audit",
                    password_hash=hash_password("Admin#Pyme2026!"),
                    role_id=roles["admin"].id,
                    is_active=True,
                    token_version=1,
                ),
                User(
                    email="gerente@pymeguard.com",
                    full_name="Gerente Audit",
                    password_hash=hash_password("Gerente$Pyme2026!"),
                    role_id=roles["gerente"].id,
                    is_active=True,
                    token_version=1,
                ),
                User(
                    email="auditor@pymeguard.com",
                    full_name="Auditor Audit",
                    password_hash=hash_password("Auditor&Pyme2026!"),
                    role_id=roles["auditor"].id,
                    is_active=True,
                    token_version=1,
                ),
                User(
                    email="empleado@pymeguard.com",
                    full_name="Empleado Audit",
                    password_hash=hash_password("Empleado*Pyme2026!"),
                    role_id=roles["empleado"].id,
                    is_active=True,
                    token_version=1,
                ),
            ]
        )
        db.commit()
    finally:
        db.close()

    yield

    engine.dispose()
    if TEST_DB_PATH.exists():
        TEST_DB_PATH.unlink()


client = TestClient(app)


def _login(email: str, password: str) -> dict:
    resp = client.post("/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_offboarding_express_revokes_access_refresh_and_sso_immediately():
    admin_tokens = _login("admin@pymeguard.com", "Admin#Pyme2026!")
    admin_headers = {"Authorization": f"Bearer {admin_tokens['access_token']}"}

    emp_tokens = _login("empleado@pymeguard.com", "Empleado*Pyme2026!")
    emp_headers = {"Authorization": f"Bearer {emp_tokens['access_token']}"}
    emp_id = client.get("/auth/me", headers=emp_headers).json()["id"]

    # Empleado lanza un ticket SSO pendiente antes de ser dado de baja
    sso_launch = client.post("/sso/launch/nube-corporativa", headers=emp_headers)
    assert sso_launch.status_code == 200
    pending_sso_token = sso_launch.json()["sso_token"]

    # Admin ejecuta Offboarding Express en un clic
    offboard_resp = client.post(f"/users/{emp_id}/offboard", headers=admin_headers)
    assert offboard_resp.status_code == 200, offboard_resp.text
    summary = offboard_resp.json()
    assert summary["user_id"] == emp_id
    assert summary["is_active"] is False
    assert summary["refresh_tokens_revoked"] >= 1
    assert summary["sso_tickets_revoked"] >= 1

    # 1. Access token anterior queda invalidado al instante (401)
    assert client.get("/auth/me", headers=emp_headers).status_code == 401

    # 2. Refresh token anterior queda revocado (401)
    assert (
        client.post(
            "/auth/refresh", json={"refresh_token": emp_tokens["refresh_token"]}
        ).status_code
        == 401
    )

    # 3. Ticket SSO pendiente antes del offboarding queda invalidado (401)
    assert (
        client.post(
            "/sso/exchange",
            json={"sso_token": pending_sso_token, "app_slug": "nube-corporativa"},
        ).status_code
        == 401
    )

    # Reactivación opcional funciona y registra evento
    reactivate_resp = client.post(
        f"/users/{emp_id}/reactivate", headers=admin_headers
    )
    assert reactivate_resp.status_code == 200
    assert reactivate_resp.json()["is_active"] is True


def test_offboard_rbac_and_self_protection():
    admin_tokens = _login("admin@pymeguard.com", "Admin#Pyme2026!")
    admin_headers = {"Authorization": f"Bearer {admin_tokens['access_token']}"}
    admin_id = client.get("/auth/me", headers=admin_headers).json()["id"]

    gerente_tokens = _login("gerente@pymeguard.com", "Gerente$Pyme2026!")
    gerente_headers = {"Authorization": f"Bearer {gerente_tokens['access_token']}"}

    emp_tokens = _login("empleado@pymeguard.com", "Empleado*Pyme2026!")
    emp_headers = {"Authorization": f"Bearer {emp_tokens['access_token']}"}
    emp_id = client.get("/auth/me", headers=emp_headers).json()["id"]

    # Empleado y gerente reciben 403 al intentar offboard
    assert (
        client.post(f"/users/{emp_id}/offboard", headers=emp_headers).status_code == 403
    )
    assert (
        client.post(f"/users/{emp_id}/offboard", headers=gerente_headers).status_code
        == 403
    )

    # Admin no puede darse offboarding a sí mismo (400)
    assert (
        client.post(f"/users/{admin_id}/offboard", headers=admin_headers).status_code
        == 400
    )


def test_audit_chain_integrity_tamper_detection_and_no_secrets_leaked():
    admin_tokens = _login("admin@pymeguard.com", "Admin#Pyme2026!")
    admin_headers = {"Authorization": f"Bearer {admin_tokens['access_token']}"}

    # Login fallido
    bad_login = client.post(
        "/auth/login",
        json={"email": "empleado@pymeguard.com", "password": "ClaveMala!999"},
    )
    assert bad_login.status_code == 401

    # Login empleado, setup 2FA y cambio de rol + SSO + offboard
    emp_tokens = _login("empleado@pymeguard.com", "Empleado*Pyme2026!")
    emp_headers = {"Authorization": f"Bearer {emp_tokens['access_token']}"}
    emp_id = client.get("/auth/me", headers=emp_headers).json()["id"]

    setup_2fa = client.post("/auth/2fa/setup", headers=emp_headers).json()
    totp_secret = setup_2fa["secret"]
    totp_code = pyotp.TOTP(totp_secret).now()
    assert (
        client.post(
            "/auth/2fa/verify", headers=emp_headers, json={"code": totp_code}
        ).status_code
        == 200
    )

    sso_resp = client.post("/sso/launch/nube-corporativa", headers=emp_headers)
    assert sso_resp.status_code == 200
    assert (
        client.post(
            "/sso/exchange",
            json={
                "sso_token": sso_resp.json()["sso_token"],
                "app_slug": "nube-corporativa",
            },
        ).status_code
        == 200
    )

    assert (
        client.patch(
            f"/users/{emp_id}/role", headers=admin_headers, json={"role": "contador"}
        ).status_code
        == 200
    )
    assert (
        client.post(f"/users/{emp_id}/offboard", headers=admin_headers).status_code
        == 200
    )

    # Auditor verifica integridad y consulta bitácora + exportaciones
    auditor_tokens = _login("auditor@pymeguard.com", "Auditor&Pyme2026!")
    auditor_headers = {"Authorization": f"Bearer {auditor_tokens['access_token']}"}

    verify_ok = client.get("/audit/verify", headers=auditor_headers)
    assert verify_ok.status_code == 200
    verify_data = verify_ok.json()
    assert verify_data["valid"] is True
    assert verify_data["broken_at_id"] is None
    assert verify_data["total_records"] >= 7

    logs_resp = client.get("/audit/logs?limit=100", headers=auditor_headers)
    assert logs_resp.status_code == 200
    logs = logs_resp.json()
    actions = {entry["action"] for entry in logs}
    assert {
        "auth.login.success",
        "auth.login.failed",
        "auth.2fa.enabled",
        "sso.launched",
        "sso.exchanged",
        "user.role_changed",
        "user.offboarded",
    }.issubset(actions)

    # Ningún registro debe filtrar contraseñas en texto plano, password_hash ni totp_secret
    db = SessionLocal()
    try:
        emp_user = db.query(User).filter(User.id == emp_id).first()
        emp_pwd_hash = emp_user.password_hash
        emp_enc_totp = emp_user.totp_secret
    finally:
        db.close()

    serialized_logs = str(logs)
    for forbidden in [
        "Admin#Pyme2026!",
        "Empleado*Pyme2026!",
        "ClaveMala!999",
        emp_pwd_hash,
        totp_secret,
        emp_enc_totp or "",
    ]:
        if forbidden:
            assert forbidden not in serialized_logs

    # Exportación CSV y JSON por auditor
    csv_resp = client.get("/audit/export?format=csv", headers=auditor_headers)
    assert csv_resp.status_code == 200
    assert "attachment" in csv_resp.headers.get("content-disposition", "")
    assert "user.offboarded" in csv_resp.text

    json_resp = client.get("/audit/export?format=json", headers=auditor_headers)
    assert json_resp.status_code == 200
    assert "attachment" in json_resp.headers.get("content-disposition", "")
    assert "user.offboarded" in json_resp.text

    # Manipulación directa en SQLite debe ser detectada con exactitud en broken_at_id
    target_row = next(entry for entry in logs if entry["action"] == "auth.login.failed")
    tampered_id = target_row["id"]

    db = SessionLocal()
    try:
        db.execute(
            text("UPDATE audit_logs SET action = 'TAMPERED' WHERE id = :row_id"),
            {"row_id": tampered_id},
        )
        db.commit()
    finally:
        db.close()

    verify_broken = client.get("/audit/verify", headers=auditor_headers)
    assert verify_broken.status_code == 200
    broken_data = verify_broken.json()
    assert broken_data["valid"] is False
    assert broken_data["broken_at_id"] == tampered_id


def test_empleado_forbidden_on_audit_endpoints():
    emp_tokens = _login("empleado@pymeguard.com", "Empleado*Pyme2026!")
    emp_headers = {"Authorization": f"Bearer {emp_tokens['access_token']}"}

    assert client.get("/audit/logs", headers=emp_headers).status_code == 403
    assert client.get("/audit/verify", headers=emp_headers).status_code == 403
    assert client.get("/audit/export?format=json", headers=emp_headers).status_code == 403
    assert client.get("/audit/export?format=csv", headers=emp_headers).status_code == 403
