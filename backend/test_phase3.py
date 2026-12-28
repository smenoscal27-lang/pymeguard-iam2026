"""Pruebas automatizadas de Fase 3 (Portal de Servicios y SSO) para PymeGuard IAM.

Comprueba:
1. `GET /portal/apps` devuelve solo apps autorizadas para `empleado` y `contador` (sin `panel-administrativo`).
2. `POST /sso/launch/panel-administrativo` por `contador` devuelve `403 Forbidden`.
3. `POST /sso/launch/software-contable` por `contador` devuelve `sso_token` con `expires_in: 60`.
4. `POST /sso/exchange` con `app_slug="software-contable"` responde `200` con la identidad del usuario.
5. Reutilizar el mismo `sso_token` en `/sso/exchange` devuelve `401` (protección contra replay).
6. Usar el `sso_token` para un `app_slug` distinto devuelve `401` (validación de audiencia `aud`).
7. Cambiar el rol o desactivar al usuario antes de canjear el ticket hace que `/sso/exchange` devuelva `401`.
8. `get_current_user` rechaza un `sso_token` en `/auth/me` con `401`.
9. Admin actualiza permisos con `PUT /apps/{app_id}/roles` y el cambio se refleja de inmediato en `GET /portal/apps`.
"""

import os
import sys
from pathlib import Path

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
from app.models import App, Role, User  # noqa: E402
from app.security import hash_password  # noqa: E402


@pytest.fixture(autouse=True)
def reset_test_db():
    """Recrea esquema limpio, roles, apps con mínimo privilegio y usuarios base."""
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

        apps = [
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
            App(
                name="Panel Administrativo",
                slug="panel-administrativo",
                description="Consola IAM",
                url="https://admin.pymeguard.local",
                icon="shield",
                is_active=True,
                roles=[roles["admin"]],
            ),
            App(
                name="Reportes de Auditoría",
                slug="reportes-auditoria",
                description="Tableros de cumplimiento",
                url="https://auditoria.pymeguard.local",
                icon="file-search",
                is_active=True,
                roles=[roles["admin"], roles["gerente"], roles["auditor"]],
            ),
        ]
        db.add_all(apps)

        db.add_all(
            [
                User(
                    email="admin@pymeguard.com",
                    full_name="Admin SSO",
                    password_hash=hash_password("Admin#Pyme2026!"),
                    role_id=roles["admin"].id,
                    is_active=True,
                    token_version=1,
                ),
                User(
                    email="contador@pymeguard.com",
                    full_name="Contador SSO",
                    password_hash=hash_password("Contador%Pyme2026!"),
                    role_id=roles["contador"].id,
                    is_active=True,
                    token_version=1,
                ),
                User(
                    email="empleado@pymeguard.com",
                    full_name="Empleado SSO",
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


def _auth_headers(email: str, password: str) -> dict[str, str]:
    resp = client.post("/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_portal_apps_least_privilege_for_empleado_and_contador():
    emp_headers = _auth_headers("empleado@pymeguard.com", "Empleado*Pyme2026!")
    emp_apps = client.get("/portal/apps", headers=emp_headers)
    assert emp_apps.status_code == 200
    emp_slugs = [a["slug"] for a in emp_apps.json()]
    assert emp_slugs == ["nube-corporativa"]
    assert "panel-administrativo" not in emp_slugs

    cont_headers = _auth_headers("contador@pymeguard.com", "Contador%Pyme2026!")
    cont_apps = client.get("/portal/apps", headers=cont_headers)
    assert cont_apps.status_code == 200
    cont_slugs = {a["slug"] for a in cont_apps.json()}
    assert cont_slugs == {"software-contable", "nube-corporativa"}
    assert "panel-administrativo" not in cont_slugs


def test_sso_launch_forbidden_for_unauthorized_app():
    cont_headers = _auth_headers("contador@pymeguard.com", "Contador%Pyme2026!")
    resp = client.post("/sso/launch/panel-administrativo", headers=cont_headers)
    assert resp.status_code == 403


def test_sso_launch_exchange_replay_and_token_type_rejection():
    cont_headers = _auth_headers("contador@pymeguard.com", "Contador%Pyme2026!")
    launch_resp = client.post("/sso/launch/software-contable", headers=cont_headers)
    assert launch_resp.status_code == 200, launch_resp.text
    launch_data = launch_resp.json()

    assert launch_data["expires_in"] == 60
    assert launch_data["app"]["slug"] == "software-contable"
    sso_token = launch_data["sso_token"]
    assert launch_data["redirect_url"].endswith(f"?sso_token={sso_token}")

    # El sso_token NO debe ser aceptado por get_current_user (/auth/me)
    me_with_sso = client.get(
        "/auth/me", headers={"Authorization": f"Bearer {sso_token}"}
    )
    assert me_with_sso.status_code == 401

    # Canje exitoso en la app autorizada
    exchange_resp = client.post(
        "/sso/exchange",
        json={"sso_token": sso_token, "app_slug": "software-contable"},
    )
    assert exchange_resp.status_code == 200, exchange_resp.text
    body = exchange_resp.json()
    assert body["valid"] is True
    assert body["user"]["email"] == "contador@pymeguard.com"
    assert body["user"]["role"] == "contador"
    assert body["app"]["slug"] == "software-contable"

    # Protección contra replay: reutilizar el mismo ticket devuelve 401
    replay_resp = client.post(
        "/sso/exchange",
        json={"sso_token": sso_token, "app_slug": "software-contable"},
    )
    assert replay_resp.status_code == 401


def test_sso_exchange_rejects_wrong_audience_app_slug():
    cont_headers = _auth_headers("contador@pymeguard.com", "Contador%Pyme2026!")
    sso_token = client.post(
        "/sso/launch/software-contable", headers=cont_headers
    ).json()["sso_token"]

    wrong_aud_resp = client.post(
        "/sso/exchange",
        json={"sso_token": sso_token, "app_slug": "nube-corporativa"},
    )
    assert wrong_aud_resp.status_code == 401


def test_sso_exchange_rejects_if_role_changed_or_user_deactivated_before_exchange():
    admin_headers = _auth_headers("admin@pymeguard.com", "Admin#Pyme2026!")
    cont_headers = _auth_headers("contador@pymeguard.com", "Contador%Pyme2026!")
    cont_id = client.get("/auth/me", headers=cont_headers).json()["id"]

    # Caso A: cambio de rol antes de canjear el ticket -> 401
    ticket_role = client.post(
        "/sso/launch/software-contable", headers=cont_headers
    ).json()["sso_token"]

    patch_role = client.patch(
        f"/users/{cont_id}/role", headers=admin_headers, json={"role": "empleado"}
    )
    assert patch_role.status_code == 200

    exchange_after_role = client.post(
        "/sso/exchange",
        json={"sso_token": ticket_role, "app_slug": "software-contable"},
    )
    assert exchange_after_role.status_code == 401

    # Caso B: usuario desactivado antes de canjear su ticket -> 401
    emp_headers = _auth_headers("empleado@pymeguard.com", "Empleado*Pyme2026!")
    emp_id = client.get("/auth/me", headers=emp_headers).json()["id"]
    ticket_emp = client.post(
        "/sso/launch/nube-corporativa", headers=emp_headers
    ).json()["sso_token"]

    deactivate = client.put(
        f"/users/{emp_id}", headers=admin_headers, json={"is_active": False}
    )
    assert deactivate.status_code == 200

    exchange_after_disable = client.post(
        "/sso/exchange",
        json={"sso_token": ticket_emp, "app_slug": "nube-corporativa"},
    )
    assert exchange_after_disable.status_code == 401


def test_admin_updates_app_roles_reflected_immediately_in_portal():
    admin_headers = _auth_headers("admin@pymeguard.com", "Admin#Pyme2026!")
    emp_headers = _auth_headers("empleado@pymeguard.com", "Empleado*Pyme2026!")

    # Listar apps y localizar "reportes-auditoria"
    apps_resp = client.get("/apps", headers=admin_headers)
    assert apps_resp.status_code == 200
    reportes_app = next(
        a for a in apps_resp.json() if a["slug"] == "reportes-auditoria"
    )
    assert "empleado" not in reportes_app["roles"]

    # Antes del cambio, empleado no ve reportes-auditoria
    before_slugs = [
        a["slug"] for a in client.get("/portal/apps", headers=emp_headers).json()
    ]
    assert "reportes-auditoria" not in before_slugs

    # Admin concede acceso temporal a empleado
    put_resp = client.put(
        f"/apps/{reportes_app['id']}/roles",
        headers=admin_headers,
        json={"roles": ["admin", "gerente", "auditor", "empleado"]},
    )
    assert put_resp.status_code == 200
    assert "empleado" in put_resp.json()["roles"]

    # Se refleja inmediatamente en GET /portal/apps
    after_slugs = [
        a["slug"] for a in client.get("/portal/apps", headers=emp_headers).json()
    ]
    assert "reportes-auditoria" in after_slugs
