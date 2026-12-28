"""Configuración de conexión SQLite con SQLAlchemy 2.0 y gestión de sesiones.

Decisiones de seguridad y consistencia:
- Se activa `PRAGMA foreign_keys=ON` en cada conexión SQLite para hacer cumplir la
  integridad referencial de las claves foráneas (por defecto SQLite las ignora).
- Se habilita `PRAGMA journal_mode=WAL` para mejorar la concurrencia de lectura/escritura.
- Cada petición recibe una sesión aislada que siempre se cierra en bloque `finally`.
"""

from collections.abc import Generator

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import settings

connect_args = (
    {"check_same_thread": False} if settings.DATABASE_URL.startswith("sqlite") else {}
)

engine = create_engine(
    settings.DATABASE_URL,
    connect_args=connect_args,
    echo=settings.DEBUG,
    future=True,
)


@event.listens_for(Engine, "connect")
def _set_sqlite_pragmas(dbapi_connection, _connection_record) -> None:
    """Activa integridad referencial, modo WAL y timeout de espera en SQLite."""
    if settings.DATABASE_URL.startswith("sqlite"):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON;")
        cursor.execute("PRAGMA journal_mode=WAL;")
        cursor.execute("PRAGMA synchronous=NORMAL;")
        cursor.execute("PRAGMA busy_timeout=5000;")
        cursor.close()


SessionLocal = sessionmaker(
    bind=engine,
    autocommit=False,
    autoflush=False,
    expire_on_commit=False,
    class_=Session,
)


class Base(DeclarativeBase):
    """Clase base declarativa de SQLAlchemy 2.0 para todos los modelos ORM."""


def get_db() -> Generator[Session, None, None]:
    """Dependencia FastAPI que provee una sesión de base de datos por petición."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    """Crea todas las tablas e índices definidos en `app.models` si aún no existen."""
    # Importación local para garantizar el registro de todos los modelos en Base.metadata
    from app import models  # noqa: F401

    Base.metadata.create_all(bind=engine)

    # Garantiza índices clave incluso en bases SQLite creadas en fases previas
    if settings.DATABASE_URL.startswith("sqlite"):
        index_statements = [
            "CREATE INDEX IF NOT EXISTS ix_users_role_id ON users (role_id)",
            "CREATE INDEX IF NOT EXISTS ix_users_is_active ON users (is_active)",
            "CREATE INDEX IF NOT EXISTS ix_refresh_tokens_revoked ON refresh_tokens (revoked)",
            "CREATE INDEX IF NOT EXISTS ix_sso_tickets_used ON sso_tickets (used)",
            "CREATE INDEX IF NOT EXISTS ix_audit_logs_target ON audit_logs (target)",
        ]
        with engine.begin() as conn:
            for stmt in index_statements:
                conn.execute(text(stmt))
