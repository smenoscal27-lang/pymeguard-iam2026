"""Modelos ORM de SQLAlchemy 2.0 para PymeGuard IAM.

Incluye las entidades de Fase 1 (roles, usuarios, refresh_tokens) y deja
preparadas las columnas/tablas para fases posteriores:
- `users.totp_*`: soporte de autenticación 2FA TOTP (Fase 2).
- `apps` y `role_apps`: portal SSO basado en mínimo privilegio (Fase 3).
- `users.token_version`: revocación inmediata de sesiones en offboarding (Fase 4).
- `audit_logs`: bitácora encadenada con hash SHA-256 (Fase 5).
"""

from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Table,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def utc_now() -> datetime:
    """Retorna la marca de tiempo actual en UTC."""
    return datetime.now(timezone.utc)


# Tabla pivote entre roles y aplicaciones autorizadas (Portal SSO - Fase 3)
role_apps = Table(
    "role_apps",
    Base.metadata,
    Column(
        "role_id",
        Integer,
        ForeignKey("roles.id", ondelete="CASCADE"),
        primary_key=True,
    ),
    Column(
        "app_id",
        Integer,
        ForeignKey("apps.id", ondelete="CASCADE"),
        primary_key=True,
    ),
)


class Role(Base):
    """Catálogo de roles RBAC con nivel jerárquico explícito."""

    __tablename__ = "roles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(50), unique=True, nullable=False, index=True)
    description: Mapped[str] = mapped_column(String(255), nullable=False)
    level: Mapped[int] = mapped_column(Integer, nullable=False)

    users: Mapped[list["User"]] = relationship("User", back_populates="role")
    apps: Mapped[list["App"]] = relationship(
        "App",
        secondary=role_apps,
        back_populates="roles",
    )


class User(Base):
    """Entidad principal de identidad de usuario."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(150), nullable=False)
    # Almacena únicamente el hash Argon2id (nunca contraseña en texto plano)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("roles.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False, index=True)
    # Incrementar token_version invalida inmediatamente cualquier access token previo
    token_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)

    # Campos reservados para Fase 2 (2FA TOTP)
    totp_secret: Mapped[str | None] = mapped_column(String(255), nullable=True)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    totp_required: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False
    )

    role: Mapped["Role"] = relationship("Role", back_populates="users", lazy="joined")
    refresh_tokens: Mapped[list["RefreshToken"]] = relationship(
        "RefreshToken",
        back_populates="user",
        cascade="all, delete-orphan",
    )
    totp_backup_codes: Mapped[list["TotpBackupCode"]] = relationship(
        "TotpBackupCode",
        back_populates="user",
        cascade="all, delete-orphan",
    )


class TotpBackupCode(Base):
    """Códigos de respaldo de un solo uso para recuperación de 2FA (Fase 2)."""

    __tablename__ = "totp_backup_codes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    # Almacena el digest HMAC-SHA256 del código normalizado, nunca en texto plano
    code_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    used: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    user: Mapped["User"] = relationship("User", back_populates="totp_backup_codes")


class RefreshToken(Base):
    """Registro persistente de refresh tokens para rotación y revocación."""

    __tablename__ = "refresh_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    token_jti: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    # Se guarda el hash HMAC-SHA256 del token, nunca el token JWT en bruto
    token_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    user: Mapped["User"] = relationship("User", back_populates="refresh_tokens")


class App(Base):
    """Aplicaciones corporativas integrables en el portal SSO (Fase 3)."""

    __tablename__ = "apps"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    slug: Mapped[str] = mapped_column(String(100), unique=True, nullable=False, index=True)
    description: Mapped[str] = mapped_column(String(255), nullable=False)
    url: Mapped[str] = mapped_column(String(255), nullable=False)
    icon: Mapped[str] = mapped_column(String(100), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    roles: Mapped[list["Role"]] = relationship(
        "Role",
        secondary=role_apps,
        back_populates="apps",
    )
    sso_tickets: Mapped[list["SSOTicket"]] = relationship(
        "SSOTicket",
        back_populates="app",
        cascade="all, delete-orphan",
    )


class SSOTicket(Base):
    """Tickets SSO firmados de un solo uso para evitar ataques replay (Fase 3)."""

    __tablename__ = "sso_tickets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    jti: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    user_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    app_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("apps.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    user: Mapped["User"] = relationship("User")
    app: Mapped["App"] = relationship("App", back_populates="sso_tickets")


class AuditLog(Base):
    """Bitácora de auditoría con soporte para cadena de integridad SHA-256 (Fase 5)."""

    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False, index=True
    )
    actor_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    action: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    target: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    ip_address: Mapped[str | None] = mapped_column(String(45), nullable=True)
    details: Mapped[str | None] = mapped_column(Text, nullable=True)
    prev_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    current_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
