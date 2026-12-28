"""Script idempotente de inicialización de datos base para PymeGuard IAM (Fase 1).

Inserta:
1. Los 5 roles jerárquicos RBAC (admin, gerente, contador, auditor, empleado).
2. 4 aplicaciones corporativas demo vinculadas mediante principio de mínimo privilegio.
3. 5 usuarios de prueba (uno por rol) con contraseñas fuertes distintas.

ADVERTENCIA DE SEGURIDAD:
Las credenciales impresas al finalizar están pensadas exclusivamente para desarrollo,
pruebas académicas y demostración local. Deben rotarse o eliminarse antes de producción.
"""

import sys
from pathlib import Path

# Permite ejecutar `python seed.py` o `python backend/seed.py` sin errores de importación
BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.database import SessionLocal, init_db
from app.models import App, Role, User
from app.security import hash_password

ROLES_DATA = [
    {
        "name": "admin",
        "level": 100,
        "description": "Administrador total del sistema IAM, gestión de identidades y roles.",
    },
    {
        "name": "gerente",
        "level": 80,
        "description": "Gerente operativo con supervisión de usuarios y reportes ejecutivos.",
    },
    {
        "name": "contador",
        "level": 60,
        "description": "Contador con acceso exclusivo a herramientas contables y nube.",
    },
    {
        "name": "auditor",
        "level": 50,
        "description": "Auditor con acceso de solo lectura para supervisión y cumplimiento.",
    },
    {
        "name": "empleado",
        "level": 20,
        "description": "Colaborador estándar con acceso mínimo a recursos corporativos.",
    },
]

APPS_DATA = [
    {
        "name": "Software Contable",
        "slug": "software-contable",
        "description": "Sistema de facturación, impuestos y libros contables.",
        "url": "https://contabilidad.pymeguard.local",
        "icon": "calculator",
        "allowed_roles": ["admin", "gerente", "contador"],
    },
    {
        "name": "Nube Corporativa",
        "slug": "nube-corporativa",
        "description": "Almacenamiento corporativo seguro y documentos internos.",
        "url": "https://nube.pymeguard.local",
        "icon": "cloud",
        "allowed_roles": ["admin", "gerente", "contador", "auditor", "empleado"],
    },
    {
        "name": "Panel Administrativo",
        "slug": "panel-administrativo",
        "description": "Consola de gobierno de identidades, roles y políticas IAM.",
        "url": "https://admin.pymeguard.local",
        "icon": "shield",
        "allowed_roles": ["admin"],
    },
    {
        "name": "Reportes de Auditoría",
        "slug": "reportes-auditoria",
        "description": "Tableros de cumplimiento, bitácoras y revisión de accesos.",
        "url": "https://auditoria.pymeguard.local",
        "icon": "file-search",
        "allowed_roles": ["admin", "gerente", "auditor"],
    },
]

SEED_USERS = [
    {
        "email": "admin@pymeguard.com",
        "full_name": "Carlos Mendoza (Admin)",
        "password": "Admin#Pyme2026!",
        "role_name": "admin",
    },
    {
        "email": "gerente@pymeguard.com",
        "full_name": "Laura Gómez (Gerente)",
        "password": "Gerente$Pyme2026!",
        "role_name": "gerente",
    },
    {
        "email": "contador@pymeguard.com",
        "full_name": "Javier Ruiz (Contador)",
        "password": "Contador%Pyme2026!",
        "role_name": "contador",
    },
    {
        "email": "auditor@pymeguard.com",
        "full_name": "Sofía Herrera (Auditora)",
        "password": "Auditor&Pyme2026!",
        "role_name": "auditor",
    },
    {
        "email": "empleado@pymeguard.com",
        "full_name": "Diego Torres (Empleado)",
        "password": "Empleado*Pyme2026!",
        "role_name": "empleado",
    },
]


def seed_database() -> None:
    """Ejecuta el sembrado idempotente de roles, aplicaciones y usuarios de prueba."""
    init_db()
    db = SessionLocal()
    try:
        # 1. Roles RBAC
        roles_by_name: dict[str, Role] = {}
        for role_cfg in ROLES_DATA:
            role = db.query(Role).filter(Role.name == role_cfg["name"]).first()
            if role is None:
                role = Role(
                    name=role_cfg["name"],
                    level=role_cfg["level"],
                    description=role_cfg["description"],
                )
                db.add(role)
                db.flush()
            else:
                role.level = role_cfg["level"]
                role.description = role_cfg["description"]
            roles_by_name[role.name] = role

        # 2. Aplicaciones demo y vínculos `role_apps` bajo mínimo privilegio
        for app_cfg in APPS_DATA:
            app_obj = db.query(App).filter(App.slug == app_cfg["slug"]).first()
            if app_obj is None:
                app_obj = App(
                    name=app_cfg["name"],
                    slug=app_cfg["slug"],
                    description=app_cfg["description"],
                    url=app_cfg["url"],
                    icon=app_cfg["icon"],
                    is_active=True,
                )
                db.add(app_obj)
                db.flush()
            else:
                app_obj.name = app_cfg["name"]
                app_obj.description = app_cfg["description"]
                app_obj.url = app_cfg["url"]
                app_obj.icon = app_cfg["icon"]

            # Sincroniza los roles autorizados para esta aplicación sin duplicar
            target_roles = [roles_by_name[r] for r in app_cfg["allowed_roles"]]
            app_obj.roles = target_roles

        # 3. Usuarios operativos de prueba (uno por rol)
        created_count = 0
        for user_cfg in SEED_USERS:
            existing_user = (
                db.query(User).filter(User.email == user_cfg["email"]).first()
            )
            if existing_user is None:
                new_user = User(
                    email=user_cfg["email"],
                    full_name=user_cfg["full_name"],
                    password_hash=hash_password(user_cfg["password"]),
                    role_id=roles_by_name[user_cfg["role_name"]].id,
                    is_active=True,
                    token_version=1,
                )
                db.add(new_user)
                created_count += 1

        db.commit()

        print("=" * 72)
        print("PymeGuard IAM - Sembrado idempotente completado")
        print(f"Roles asegurados: {len(ROLES_DATA)} | Apps aseguradas: {len(APPS_DATA)} | Usuarios nuevos: {created_count}")
        print("=" * 72)
        print("CREDENCIALES DE PRUEBA (SOLO DESARROLLO LOCAL):")
        print(f"{'Rol':<12} {'Correo':<28} {'Contraseña'}")
        print("-" * 72)
        for user_cfg in SEED_USERS:
            print(
                f"{user_cfg['role_name']:<12} "
                f"{user_cfg['email']:<28} "
                f"{user_cfg['password']}"
            )
        print("=" * 72)
    finally:
        db.close()


if __name__ == "__main__":
    seed_database()
