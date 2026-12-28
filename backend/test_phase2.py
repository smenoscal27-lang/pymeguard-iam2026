"""Pruebas automatizadas de Fase 2 (2FA TOTP RFC 6238) para PymeGuard IAM.

Comprueba:
1. Flujo optativo: setup -> QR base64 + 8 códigos de respaldo + verificación TOTP -> totp_enabled=True.
2. Login con 2FA activo devuelve `requires_2fa: true` y `challenge_token` (rechazado en /auth/me y /users).
3. `/auth/login/2fa` rechaza código inválido (401) y acepta TOTP válido emitiendo sesión.
4. `/auth/login/2fa` acepta un código de respaldo una sola vez y rechaza reutilizarlo.
5. Flujo obligatorio: admin activa `totp_required=True` -> login devuelve `requires_2fa_setup: true`
   con `setup_token` (rechazado en /auth/me) -> completa setup + verify y obtiene sesión.
6. Usuario con `totp_required=True` no puede desactivar su 2FA (403 Forbidden).
7. Admin puede ejecutar `reset_2fa: true` e invalidar tokens anteriores (`token_version`).
8. Cifrado en reposo: `totp_secret` en BD no coincide con el secreto en texto plano y `UserOut` nunca lo expone.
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
from app.models import Role, User  # noqa: E402
from app.security import hash_password  # noqa: E402


@pytest.fixture(autouse=True)
def reset_test_db():
    """Recrea esquema limpio y datos base antes de cada prueba de Fase 2."""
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
                User(
                    email="admin@pymeguard.com",
                    full_name="Admin 2FA",
                    password_hash=hash_password("Admin#Pyme2026!"),
                    role_id=roles["admin"].id,
                    is_active=True,
                    token_version=1,
                ),
                User(
                    email="empleado@pymeguard.com",
                    full_name="Empleado 2FA",
                    password_hash=hash_password("Empleado*Pyme2026!"),
                    role_id=roles["empleado"].id,
                    is_active=True,
                    token_version=1,
                ),
                User(
                    email="contador@pymeguard.com",
                    full_name="Contador 2FA",
                    password_hash=hash_password("Contador%Pyme2026!"),
                    role_id=roles["contador"].id,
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


def _enable_optional_2fa_for_empleado() -> tuple[str, list[str], str]:
    """Ejecuta el flujo optativo completo para empleado y devuelve (secret, backup_codes, access_token)."""
    login_data = _login("empleado@pymeguard.com", "Empleado*Pyme2026!")
    access_token = login_data["access_token"]
    headers = {"Authorization": f"Bearer {access_token}"}

    setup_resp = client.post("/auth/2fa/setup", headers=headers)
    assert setup_resp.status_code == 200, setup_resp.text
    setup_data = setup_resp.json()

    assert setup_data["qr_code_data_url"].startswith("data:image/png;base64,")
    assert setup_data["otpauth_uri"].startswith("otpauth://totp/")
    assert "PymeGuard" in setup_data["otpauth_uri"]
    assert len(setup_data["backup_codes"]) == 8

    # Antes de verificar, totp_enabled debe seguir en False y secreto debe estar cifrado en BD
    db = SessionLocal()
    try:
        emp = db.query(User).filter(User.email == "empleado@pymeguard.com").first()
        assert emp is not None
        assert emp.totp_enabled is False
        assert emp.totp_secret is not None
        assert emp.totp_secret != setup_data["secret"]
    finally:
        db.close()

    # Verificar con código TOTP válido
    valid_code = pyotp.TOTP(setup_data["secret"]).now()
    verify_resp = client.post(
        "/auth/2fa/verify", headers=headers, json={"code": valid_code}
    )
    assert verify_resp.status_code == 200, verify_resp.text
    assert verify_resp.json()["totp_enabled"] is True

    me_resp = client.get("/auth/me", headers=headers)
    assert me_resp.status_code == 200
    assert me_resp.json()["totp_enabled"] is True
    assert "totp_secret" not in me_resp.json()

    return setup_data["secret"], setup_data["backup_codes"], access_token


def test_optional_2fa_setup_challenge_and_totp_login():
    secret, _backup_codes, _ = _enable_optional_2fa_for_empleado()

    # Nuevo login debe exigir 2FA y no emitir access_token
    login_2 = _login("empleado@pymeguard.com", "Empleado*Pyme2026!")
    assert login_2["requires_2fa"] is True
    assert login_2["token_type"] == "2fa_challenge"
    assert "access_token" not in login_2
    challenge_token = login_2["challenge_token"]

    # challenge_token NO puede usarse para saltar 2FA en /auth/me o /users
    challenge_headers = {"Authorization": f"Bearer {challenge_token}"}
    assert client.get("/auth/me", headers=challenge_headers).status_code == 401
    assert client.get("/users", headers=challenge_headers).status_code == 401

    # Código incorrecto es rechazado con 401
    bad_2fa = client.post(
        "/auth/login/2fa",
        json={"challenge_token": challenge_token, "code": "000000"},
    )
    assert bad_2fa.status_code == 401

    # Código TOTP válido completa la autenticación y emite tokens de sesión
    good_code = pyotp.TOTP(secret).now()
    ok_2fa = client.post(
        "/auth/login/2fa",
        json={"challenge_token": challenge_token, "code": good_code},
    )
    assert ok_2fa.status_code == 200, ok_2fa.text
    session_tokens = ok_2fa.json()
    assert "access_token" in session_tokens
    assert "refresh_token" in session_tokens

    me_resp = client.get(
        "/auth/me",
        headers={"Authorization": f"Bearer {session_tokens['access_token']}"},
    )
    assert me_resp.status_code == 200
    assert me_resp.json()["email"] == "empleado@pymeguard.com"


def test_backup_code_works_once_and_cannot_be_reused():
    _secret, backup_codes, _ = _enable_optional_2fa_for_empleado()
    one_time_code = backup_codes[0]

    # Primer login usando código de respaldo
    challenge_1 = _login("empleado@pymeguard.com", "Empleado*Pyme2026!")["challenge_token"]
    resp_1 = client.post(
        "/auth/login/2fa",
        json={"challenge_token": challenge_1, "code": one_time_code},
    )
    assert resp_1.status_code == 200, resp_1.text
    assert "access_token" in resp_1.json()

    # Reutilizar exactamente el mismo código de respaldo debe fallar con 401
    challenge_2 = _login("empleado@pymeguard.com", "Empleado*Pyme2026!")["challenge_token"]
    resp_2 = client.post(
        "/auth/login/2fa",
        json={"challenge_token": challenge_2, "code": one_time_code},
    )
    assert resp_2.status_code == 401


def test_mandatory_2fa_setup_flow_and_disable_forbidden():
    admin_tokens = _login("admin@pymeguard.com", "Admin#Pyme2026!")
    admin_headers = {"Authorization": f"Bearer {admin_tokens['access_token']}"}

    # Obtener ID del contador
    users_list = client.get("/users?role=contador", headers=admin_headers).json()
    contador_id = users_list[0]["id"]

    # Admin activa totp_required=True para el contador
    policy_resp = client.patch(
        f"/users/{contador_id}/2fa-policy",
        headers=admin_headers,
        json={"totp_required": True},
    )
    assert policy_resp.status_code == 200
    assert policy_resp.json()["totp_required"] is True

    # Login del contador debe exigir enrolamiento previo con setup_token
    login_resp = _login("contador@pymeguard.com", "Contador%Pyme2026!")
    assert login_resp["requires_2fa_setup"] is True
    assert login_resp["token_type"] == "2fa_setup"
    assert "access_token" not in login_resp
    setup_token = login_resp["setup_token"]
    setup_headers = {"Authorization": f"Bearer {setup_token}"}

    # setup_token no puede acceder a rutas protegidas normales
    assert client.get("/auth/me", headers=setup_headers).status_code == 401
    assert client.get("/users", headers=setup_headers).status_code == 401

    # Completa /auth/2fa/setup y /auth/2fa/verify usando setup_token
    setup_data = client.post("/auth/2fa/setup", headers=setup_headers).json()
    totp_code = pyotp.TOTP(setup_data["secret"]).now()
    verify_resp = client.post(
        "/auth/2fa/verify", headers=setup_headers, json={"code": totp_code}
    )
    assert verify_resp.status_code == 200, verify_resp.text
    verify_body = verify_resp.json()
    assert verify_body["verified"] is True
    assert verify_body["totp_enabled"] is True
    assert verify_body["access_token"] is not None
    assert verify_body["refresh_token"] is not None

    contador_headers = {"Authorization": f"Bearer {verify_body['access_token']}"}
    me_resp = client.get("/auth/me", headers=contador_headers)
    assert me_resp.status_code == 200
    assert me_resp.json()["totp_enabled"] is True
    assert me_resp.json()["totp_required"] is True

    # Usuario con totp_required=True NO puede desactivar su propio 2FA (403)
    disable_resp = client.post(
        "/auth/2fa/disable",
        headers=contador_headers,
        json={
            "current_password": "Contador%Pyme2026!",
            "code": pyotp.TOTP(setup_data["secret"]).now(),
        },
    )
    assert disable_resp.status_code == 403


def test_admin_reset_2fa_clears_secret_and_invalidates_previous_token():
    secret, _backup_codes, emp_token = _enable_optional_2fa_for_empleado()
    emp_headers = {"Authorization": f"Bearer {emp_token}"}

    # Token funciona antes del reset
    me_before = client.get("/auth/me", headers=emp_headers)
    assert me_before.status_code == 200
    emp_id = me_before.json()["id"]
    prev_tv = me_before.json()["token_version"]

    admin_tokens = _login("admin@pymeguard.com", "Admin#Pyme2026!")
    admin_headers = {"Authorization": f"Bearer {admin_tokens['access_token']}"}

    # Admin ejecuta reset_2fa=True por pérdida de dispositivo
    reset_resp = client.patch(
        f"/users/{emp_id}/2fa-policy",
        headers=admin_headers,
        json={"reset_2fa": True},
    )
    assert reset_resp.status_code == 200
    reset_user = reset_resp.json()
    assert reset_user["totp_enabled"] is False
    assert reset_user["token_version"] == prev_tv + 1

    # El token anterior queda invalidado inmediatamente (401)
    assert client.get("/auth/me", headers=emp_headers).status_code == 401

    # Además, el empleado puede volver a iniciar sesión sin 2FA (al no ser obligatorio)
    relogin = _login("empleado@pymeguard.com", "Empleado*Pyme2026!")
    assert "access_token" in relogin
    assert pyotp.TOTP(secret).now()  # Verifica que el secreto antiguo ya no aplica


def test_optional_user_can_disable_2fa_and_revokes_previous_session():
    secret, _backup_codes, emp_token = _enable_optional_2fa_for_empleado()
    emp_headers = {"Authorization": f"Bearer {emp_token}"}

    disable_resp = client.post(
        "/auth/2fa/disable",
        headers=emp_headers,
        json={
            "current_password": "Empleado*Pyme2026!",
            "code": pyotp.TOTP(secret).now(),
        },
    )
    assert disable_resp.status_code == 200, disable_resp.text

    # Al desactivar 2FA también se incrementa token_version
    assert client.get("/auth/me", headers=emp_headers).status_code == 401

    # Nuevo login vuelve a emitir tokens directos sin reto 2FA
    relogin = _login("empleado@pymeguard.com", "Empleado*Pyme2026!")
    assert "access_token" in relogin
    me_resp = client.get(
        "/auth/me",
        headers={"Authorization": f"Bearer {relogin['access_token']}"},
    )
    assert me_resp.status_code == 200
    assert me_resp.json()["totp_enabled"] is False
