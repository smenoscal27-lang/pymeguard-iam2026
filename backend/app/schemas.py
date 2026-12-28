"""Esquemas Pydantic v2 de entrada y salida para PymeGuard IAM.

Decisiones de seguridad:
- Los esquemas de salida (`UserOut`) excluyen explícitamente campos sensibles
  como `password_hash` y `totp_secret` para evitar fugas de información.
- La política de contraseñas robustas se aplica en la capa de validación de entrada
  antes de invocar el hashing o la base de datos.
- Se normalizan los correos electrónicos (minúsculas y sin espacios) para evitar
  duplicados ambiguos.
"""

import re
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator, model_validator


def validate_password_strength(password: str) -> str:
    """Valida complejidad mínima de contraseña según política corporativa."""
    if len(password) < 8:
        raise ValueError("La contraseña debe tener al menos 8 caracteres.")
    if len(password) > 128:
        raise ValueError("La contraseña no puede superar los 128 caracteres.")
    if re.search(r"\s", password):
        raise ValueError("La contraseña no puede contener espacios en blanco.")
    if not re.search(r"[A-Z]", password):
        raise ValueError("La contraseña debe incluir al menos una letra mayúscula.")
    if not re.search(r"[a-z]", password):
        raise ValueError("La contraseña debe incluir al menos una letra minúscula.")
    if not re.search(r"\d", password):
        raise ValueError("La contraseña debe incluir al menos un dígito numérico.")
    if not re.search(r"[^A-Za-z0-9\s]", password):
        raise ValueError(
            "La contraseña debe incluir al menos un carácter especial (por ejemplo !@#$%^&*)."
        )
    return password


class HealthResponse(BaseModel):
    """Respuesta del endpoint de salud del servicio."""

    status: str
    service: str
    version: str
    database: str


class MessageResponse(BaseModel):
    """Respuesta genérica para operaciones administrativas o de sesión."""

    message: str


class RoleOut(BaseModel):
    """Representación pública de un rol RBAC."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    description: str
    level: int


class UserOut(BaseModel):
    """Representación segura de un usuario (sin password_hash ni totp_secret)."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    email: EmailStr
    full_name: str
    is_active: bool
    token_version: int
    totp_enabled: bool
    totp_required: bool
    created_at: datetime
    updated_at: datetime
    role: RoleOut


class LoginRequest(BaseModel):
    """Credenciales de inicio de sesión."""

    email: EmailStr
    password: str = Field(..., min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return str(value).strip().lower()


class TokenPairResponse(BaseModel):
    """Par de tokens JWT emitido tras autenticación o rotación exitosa."""

    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int


class RefreshTokenRequest(BaseModel):
    """Petición de rotación o revocación de refresh token."""

    refresh_token: str = Field(..., min_length=10, max_length=2048)


class ChangePasswordRequest(BaseModel):
    """Cambio de contraseña del usuario autenticado."""

    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=8, max_length=128)

    @field_validator("new_password")
    @classmethod
    def check_new_password(cls, value: str) -> str:
        return validate_password_strength(value)

    @model_validator(mode="after")
    def check_different_passwords(self) -> "ChangePasswordRequest":
        if self.current_password == self.new_password:
            raise ValueError("La nueva contraseña debe ser distinta a la contraseña actual.")
        return self


class UserCreate(BaseModel):
    """Datos para creación de usuario por parte de un administrador."""

    email: EmailStr
    full_name: str = Field(..., min_length=2, max_length=150)
    password: str = Field(..., min_length=8, max_length=128)
    role_id: int | None = Field(default=None, ge=1)
    role: str | None = Field(default=None, min_length=2, max_length=50)
    is_active: bool = True

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return str(value).strip().lower()

    @field_validator("full_name")
    @classmethod
    def clean_full_name(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 2:
            raise ValueError("El nombre completo debe tener al menos 2 caracteres válidos.")
        return cleaned

    @field_validator("password")
    @classmethod
    def check_password_policy(cls, value: str) -> str:
        return validate_password_strength(value)

    @field_validator("role")
    @classmethod
    def normalize_role(cls, value: str | None) -> str | None:
        return value.strip().lower() if value is not None else None

    @model_validator(mode="after")
    def ensure_role_specified(self) -> "UserCreate":
        if self.role_id is None and self.role is None:
            raise ValueError("Debe especificar `role_id` o `role` para asignar al usuario.")
        return self


class UserUpdate(BaseModel):
    """Actualización de atributos básicos de un usuario existente."""

    email: EmailStr | None = None
    full_name: str | None = Field(default=None, min_length=2, max_length=150)
    is_active: bool | None = None

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr | None) -> str | None:
        return str(value).strip().lower() if value is not None else None

    @field_validator("full_name")
    @classmethod
    def clean_full_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if len(cleaned) < 2:
            raise ValueError("El nombre completo debe tener al menos 2 caracteres válidos.")
        return cleaned


class UserRoleUpdate(BaseModel):
    """Cambio explícito de rol RBAC para un usuario."""

    role_id: int | None = Field(default=None, ge=1)
    role: str | None = Field(default=None, min_length=2, max_length=50)

    @field_validator("role")
    @classmethod
    def normalize_role(cls, value: str | None) -> str | None:
        return value.strip().lower() if value is not None else None

    @model_validator(mode="after")
    def ensure_role_specified(self) -> "UserRoleUpdate":
        if self.role_id is None and self.role is None:
            raise ValueError("Debe indicar `role_id` o `role` para actualizar el rol.")
        return self


class TwoFAChallengeResponse(BaseModel):
    """Respuesta de login cuando el usuario ya tiene 2FA activo."""

    requires_2fa: bool = True
    challenge_token: str
    token_type: str = "2fa_challenge"


class TwoFASetupRequiredResponse(BaseModel):
    """Respuesta de login cuando la política exige configurar 2FA antes de ingresar."""

    requires_2fa_setup: bool = True
    setup_token: str
    token_type: str = "2fa_setup"


class TwoFASetupResponse(BaseModel):
    """Material de enrolamiento TOTP: URI, QR base64 y 8 códigos de respaldo de un solo uso."""

    secret: str
    otpauth_uri: str
    qr_code_data_url: str
    backup_codes: list[str]


class TwoFAVerifyRequest(BaseModel):
    """Código TOTP de 6 dígitos para confirmar el enrolamiento 2FA."""

    code: str = Field(..., min_length=6, max_length=12)

    @field_validator("code")
    @classmethod
    def validate_totp_code(cls, value: str) -> str:
        cleaned = value.strip().replace(" ", "")
        if not re.fullmatch(r"\d{6}", cleaned):
            raise ValueError("El código TOTP debe tener exactamente 6 dígitos numéricos.")
        return cleaned


class TwoFAVerifyResponse(BaseModel):
    """Confirmación de activación 2FA (incluye tokens si se completó vía setup_token)."""

    verified: bool = True
    totp_enabled: bool = True
    message: str
    access_token: str | None = None
    refresh_token: str | None = None
    token_type: str | None = None
    expires_in: int | None = None


class TwoFALoginRequest(BaseModel):
    """Validación del segundo factor durante el login (TOTP o código de respaldo)."""

    challenge_token: str = Field(..., min_length=10, max_length=2048)
    code: str = Field(..., min_length=6, max_length=32)

    @field_validator("code")
    @classmethod
    def clean_code(cls, value: str) -> str:
        return value.strip()


class TwoFADisableRequest(BaseModel):
    """Solicitud para desactivar 2FA propio (solo permitido si totp_required=False)."""

    current_password: str = Field(..., min_length=1, max_length=128)
    code: str = Field(..., min_length=6, max_length=12)

    @field_validator("code")
    @classmethod
    def validate_totp_code(cls, value: str) -> str:
        cleaned = value.strip().replace(" ", "")
        if not re.fullmatch(r"\d{6}", cleaned):
            raise ValueError("El código TOTP debe tener exactamente 6 dígitos numéricos.")
        return cleaned


class User2FAPolicyUpdate(BaseModel):
    """Actualización administrativa de obligatoriedad o restablecimiento de 2FA."""

    totp_required: bool | None = None
    reset_2fa: bool = False

    @model_validator(mode="after")
    def ensure_action_specified(self) -> "User2FAPolicyUpdate":
        if self.totp_required is None and not self.reset_2fa:
            raise ValueError(
                "Debe indicar `totp_required` o establecer `reset_2fa=true`."
            )
        return self


class AppOut(BaseModel):
    """Representación pública de una aplicación corporativa del portal SSO."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    slug: str
    description: str
    url: str
    icon: str
    is_active: bool


class AppWithRolesOut(AppOut):
    """Aplicación corporativa junto con los roles autorizados en `role_apps`."""

    roles: list[str]


class AppRolesUpdate(BaseModel):
    """Lista de nombres de roles autorizados para acceder a una aplicación."""

    roles: list[str]

    @field_validator("roles")
    @classmethod
    def normalize_roles(cls, value: list[str]) -> list[str]:
        seen: set[str] = set()
        normalized: list[str] = []
        for item in value:
            clean = item.strip().lower()
            if clean and clean not in seen:
                seen.add(clean)
                normalized.append(clean)
        return normalized


class SSOLaunchResponse(BaseModel):
    """Respuesta de lanzamiento SSO con ticket JWT de un solo uso (TTL 60s)."""

    app: AppOut
    sso_token: str
    expires_in: int = 60
    redirect_url: str


class SSOExchangeRequest(BaseModel):
    """Petición de canje/validación de ticket SSO por parte de una aplicación destino."""

    sso_token: str = Field(..., min_length=10, max_length=4096)
    app_slug: str = Field(..., min_length=2, max_length=100)

    @field_validator("app_slug")
    @classmethod
    def normalize_slug(cls, value: str) -> str:
        return value.strip().lower()


class SSOIdentityOut(BaseModel):
    """Identidad del usuario validada tras canjear un ticket SSO."""

    user_id: int
    email: EmailStr
    full_name: str
    role: str


class SSOExchangeResponse(BaseModel):
    """Respuesta de validación SSO exitosa."""

    valid: bool = True
    user: SSOIdentityOut
    app: AppOut


class OffboardResponse(BaseModel):
    """Resumen atómico de la revocación de emergencia (Offboarding Express)."""

    user_id: int
    email: EmailStr
    is_active: bool
    token_version: int
    refresh_tokens_revoked: int
    sso_tickets_revoked: int
    offboarded_at: datetime


class AuditLogOut(BaseModel):
    """Registro inmutable de la bitácora de auditoría."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    timestamp: datetime
    actor_id: int | None
    action: str
    target: str | None
    ip_address: str | None
    details: str | None
    prev_hash: str | None
    current_hash: str | None


class AuditVerifyResponse(BaseModel):
    """Resultado de verificación criptográfica de la cadena SHA-256."""

    valid: bool
    total_records: int
    broken_at_id: int | None
    reason: str | None
    checked_at: str
