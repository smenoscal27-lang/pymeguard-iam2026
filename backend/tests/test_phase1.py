"""Pruebas automatizadas de Fase 1 para PymeGuard IAM.

Verifica:
- Salud del servicio (/health).
- Login exitoso de admin y empleado (< 1s) y ausencia de campos sensibles en respuestas.
- Rechazo HTTP 401 ante contraseña incorrecta o usuario inexistente.
- Control RBAC HTTP 403 cuando empleado intenta acceder a GET /users o POST /users.
- Rotación obligatoria de refresh token y bloqueo por reutilización de token viejo.
- Cambio de rol (PATCH /users/{id}/role) incrementando `token_version` e invalidando el access token previo.
- Cambio de contraseña propio (/auth/change-password) con política robusta e invalidación de sesión.
"""

import os
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

# Configura variables de entorno seguras ANTES de importar la aplicación
BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

TEST_DB_PATH = BACKEND_DIR / "test_pymeguard.db"
os.environ["DATABASE_URL"] = f"sqlite:///{TEST_DB_PATH.as_posix()}"
os.environ["JWT_SECRET_KEY"] = "ClaveDePruebaSuperSeguraParaPymeGuardIAM_Fase1_2026_64chars!"
os.environ["ENVIRONMENT"] = "testing"

from app.database import Base, SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.models import Role, User  # noqa: E402
from app.security import hash_password  # noqa: E402


@pytest.fixture(autouse=True)
def reset_test_db():
    """Recrea un esquema limpio con roles y usuarios base antes de cada prueba."""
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

        users = [
            User(
                email="admin@pymeguard.com",
                full_name="Admin Test",
                password_hash=hash_password("Admin#Pyme2026!"),
                role_id=roles["admin"].id,
                is_active=True,
                token_version=1,
            ),
            User(
                email="gerente@pymeguard.com",
                full_name="Gerente Test",
                password_hash=hash_password("Gerente$Pyme2026!"),
                role_id=roles["gerente"].id,
                is_active=True,
                token_version=1,
            ),
            User(
                email="auditor@pymeguard.com",
                full_name="Auditor Test",
                password_hash=hash_password("Auditor&Pyme2026!"),
                role_id=roles["auditor"].id,
                is_active=True,
                token_version=1,
            ),
            User(
                email="empleado@pymeguard.com",
                full_name="Empleado Test",
                password_hash=hash_password("Empleado*Pyme2026!"),
                role_id=roles["empleado"].id,
                is_active=True,
                token_version=1,
            ),
        ]
        db.add_all(users)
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


def test_healthcheck():
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["database"] == "connected"


def test_login_admin_and_empleado_under_1s_and_no_sensitive_fields():
    for email, pwd, expected_role in [
        ("admin@pymeguard.com", "Admin#Pyme2026!", "admin"),
        ("empleado@pymeguard.com", "Empleado*Pyme2026!", "empleado"),
    ]:
        start = time.perf_counter()
        resp = client.post("/auth/login", json={"email": email, "password": pwd})
        elapsed = time.perf_counter() - start

        assert resp.status_code == 200
        assert elapsed < 1.0, f"Login demasiado lento para {email}: {elapsed:.3f}s"

        tokens = resp.json()
        assert tokens["token_type"] == "bearer"
        assert "access_token" in tokens
        assert "refresh_token" in tokens

        me_resp = client.get(
            "/auth/me",
            headers={"Authorization": f"Bearer {tokens['access_token']}"},
        )
        assert me_resp.status_code == 200
        me = me_resp.json()
        assert me["email"] == email
        assert me["role"]["name"] == expected_role
        assert "password_hash" not in me
        assert "totp_secret" not in me


def test_login_wrong_password_returns_401():
    resp = client.post(
        "/auth/login",
        json={"email": "admin@pymeguard.com", "password": "Incorrecta!123"},
    )
    assert resp.status_code == 401


def test_rbac_empleado_forbidden_on_users_endpoints():
    tokens = _login("empleado@pymeguard.com", "Empleado*Pyme2026!")
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}

    list_resp = client.get("/users", headers=headers)
    assert list_resp.status_code == 403

    create_resp = client.post(
        "/users",
        headers=headers,
        json={
            "email": "nuevo@pymeguard.com",
            "full_name": "Nuevo Usuario",
            "password": "Nuevo#User2026!",
            "role": "empleado",
        },
    )
    assert create_resp.status_code == 403


def test_rbac_gerente_can_read_users_but_cannot_create():
    tokens = _login("gerente@pymeguard.com", "Gerente$Pyme2026!")
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}

    list_resp = client.get("/users", headers=headers)
    assert list_resp.status_code == 200
    assert len(list_resp.json()) == 4

    create_resp = client.post(
        "/users",
        headers=headers,
        json={
            "email": "otro@pymeguard.com",
            "full_name": "Otro Usuario",
            "password": "Otro#User2026!",
            "role": "empleado",
        },
    )
    assert create_resp.status_code == 403


def test_refresh_token_rotation_and_reuse_rejection():
    tokens_1 = _login("admin@pymeguard.com", "Admin#Pyme2026!")
    old_refresh = tokens_1["refresh_token"]

    # Primera rotación exitosa
    refresh_resp = client.post("/auth/refresh", json={"refresh_token": old_refresh})
    assert refresh_resp.status_code == 200
    tokens_2 = refresh_resp.json()
    assert tokens_2["refresh_token"] != old_refresh

    # Reutilizar el refresh token anterior debe fallar con 401 e invalidar sesiones
    reuse_resp = client.post("/auth/refresh", json={"refresh_token": old_refresh})
    assert reuse_resp.status_code == 401

    # Por detección de reutilización, el token nuevo también queda revocado
    post_reuse_resp = client.post(
        "/auth/refresh", json={"refresh_token": tokens_2["refresh_token"]}
    )
    assert post_reuse_resp.status_code == 401


def test_logout_revokes_refresh_token():
    tokens = _login("empleado@pymeguard.com", "Empleado*Pyme2026!")
    logout_resp = client.post(
        "/auth/logout", json={"refresh_token": tokens["refresh_token"]}
    )
    assert logout_resp.status_code == 200

    refresh_after_logout = client.post(
        "/auth/refresh", json={"refresh_token": tokens["refresh_token"]}
    )
    assert refresh_after_logout.status_code == 401


def test_role_change_increments_token_version_and_invalidates_old_access_token():
    admin_tokens = _login("admin@pymeguard.com", "Admin#Pyme2026!")
    emp_tokens = _login("empleado@pymeguard.com", "Empleado*Pyme2026!")

    admin_headers = {"Authorization": f"Bearer {admin_tokens['access_token']}"}
    emp_headers = {"Authorization": f"Bearer {emp_tokens['access_token']}"}

    # El access token de empleado funciona antes del cambio de rol
    me_before = client.get("/auth/me", headers=emp_headers)
    assert me_before.status_code == 200
    emp_id = me_before.json()["id"]
    prev_tv = me_before.json()["token_version"]

    # Admin promueve al empleado a contador
    patch_resp = client.patch(
        f"/users/{emp_id}/role",
        headers=admin_headers,
        json={"role": "contador"},
    )
    assert patch_resp.status_code == 200
    updated_emp = patch_resp.json()
    assert updated_emp["role"]["name"] == "contador"
    assert updated_emp["token_version"] == prev_tv + 1

    # El access token anterior del empleado debe quedar invalidado inmediatamente (401)
    me_after = client.get("/auth/me", headers=emp_headers)
    assert me_after.status_code == 401


def test_change_password_policy_and_session_invalidation():
    emp_tokens = _login("empleado@pymeguard.com", "Empleado*Pyme2026!")
    emp_headers = {"Authorization": f"Bearer {emp_tokens['access_token']}"}

    # Contraseña débil rechazada con 422
    weak_resp = client.post(
        "/auth/change-password",
        headers=emp_headers,
        json={"current_password": "Empleado*Pyme2026!", "new_password": "debil"},
    )
    assert weak_resp.status_code == 422

    # Cambio válido
    ok_resp = client.post(
        "/auth/change-password",
        headers=emp_headers,
        json={
            "current_password": "Empleado*Pyme2026!",
            "new_password": "Nueva#Clave2026!",
        },
    )
    assert ok_resp.status_code == 200

    # El access token previo ya no es válido
    assert client.get("/auth/me", headers=emp_headers).status_code == 401
    # El refresh token previo también fue revocado
    assert (
        client.post(
            "/auth/refresh", json={"refresh_token": emp_tokens["refresh_token"]}
        ).status_code
        == 401
    )
    # Login con nueva contraseña funciona
    new_tokens = _login("empleado@pymeguard.com", "Nueva#Clave2026!")
    assert "access_token" in new_tokens


def test_rbac_auditor_read_only():
    tokens = _login("auditor@pymeguard.com", "Auditor&Pyme2026!")
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}

    list_resp = client.get("/users?role=empleado", headers=headers)
    assert list_resp.status_code == 200
    assert len(list_resp.json()) == 1
    assert list_resp.json()[0]["role"]["name"] == "empleado"

    detail_resp = client.get(f"/users/{list_resp.json()[0]['id']}", headers=headers)
    assert detail_resp.status_code == 200

    assert (
        client.patch(
            f"/users/{list_resp.json()[0]['id']}/role",
            headers=headers,
            json={"role": "admin"},
        ).status_code
        == 403
    )


def test_admin_user_crud_filters_and_deactivation_revokes_access():
    admin_tokens = _login("admin@pymeguard.com", "Admin#Pyme2026!")
    admin_headers = {"Authorization": f"Bearer {admin_tokens['access_token']}"}

    # Crear usuario contador
    create_resp = client.post(
        "/users",
        headers=admin_headers,
        json={
            "email": "nuevo.contador@pymeguard.com",
            "full_name": "Nuevo Contador",
            "password": "Contador#New2026!",
            "role": "contador",
        },
    )
    assert create_resp.status_code == 201
    created = create_resp.json()
    assert created["role"]["name"] == "contador"
    assert "password_hash" not in created

    # Inicia sesión con el nuevo usuario
    new_user_tokens = _login("nuevo.contador@pymeguard.com", "Contador#New2026!")
    new_user_headers = {"Authorization": f"Bearer {new_user_tokens['access_token']}"}
    assert client.get("/auth/me", headers=new_user_headers).status_code == 200

    # Desactivar usuario vía PUT /users/{id} revoca su sesión inmediatamente
    update_resp = client.put(
        f"/users/{created['id']}",
        headers=admin_headers,
        json={"full_name": "Contador Desactivado", "is_active": False},
    )
    assert update_resp.status_code == 200
    assert update_resp.json()["is_active"] is False

    assert client.get("/auth/me", headers=new_user_headers).status_code == 401

    # Filtro por estado inactivo devuelve exactamente este usuario
    inactive_list = client.get("/users?is_active=false", headers=admin_headers)
    assert inactive_list.status_code == 200
    assert [u["email"] for u in inactive_list.json()] == ["nuevo.contador@pymeguard.com"]
