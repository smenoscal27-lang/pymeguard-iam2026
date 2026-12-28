"""Utilidades criptográficas de PymeGuard IAM: Argon2id, HMAC-SHA256 y JWT HS256.

Decisiones de seguridad:
- Argon2id (`argon2-cffi`) con parámetros OWASP equilibrados (t=3, m=64MiB, p=4):
  resistente a ataques por GPU/ASIC y con latencia típica < 100 ms por login.
- Verificación en tiempo constante contra un hash ficticio (`DUMMY_PASSWORD_HASH`)
  cuando el correo no existe, mitigando enumeración de usuarios por tiempos de respuesta.
- Los refresh tokens se almacenan usando HMAC-SHA256 con el secreto del servidor y
  se comparan con `hmac.compare_digest` para evitar ataques de temporización.
- Los JWT fuerzan lista blanca de algoritmo (`[settings.JWT_ALGORITHM]`) y reclamos
  obligatorios (`sub`, `type`, `jti`, `iat`, `exp`) para prevenir confusión de algoritmos
  y sustitución entre access y refresh tokens.
"""

import base64
import hashlib
import hmac
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from jwt import InvalidTokenError

from app.config import settings

# Alfabeto sin caracteres ambiguos (sin 0/O, 1/I/L) para códigos de respaldo legibles
_BACKUP_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

# Parámetros Argon2id recomendados para aplicaciones interactivas (< 1s por validación)
_password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
)

# Hash ficticio precalculado al cargar el módulo para igualar tiempos de respuesta en login fallido
DUMMY_PASSWORD_HASH: str = _password_hasher.hash("Dummy#Password!PymeGuard2026")


class TokenValidationError(Exception):
    """Error controlado cuando un JWT es inválido, expirado o de tipo incorrecto."""


def hash_password(password: str) -> str:
    """Genera un hash Argon2id con salt aleatorio criptográfico."""
    return _password_hasher.hash(password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verifica una contraseña en texto plano frente a su hash Argon2id almacenado."""
    try:
        return _password_hasher.verify(password_hash, plain_password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    """Indica si un hash existente debe actualizarse a los parámetros Argon2id vigentes."""
    return _password_hasher.check_needs_rehash(password_hash)


def hash_token(raw_token: str) -> str:
    """Calcula el digest HMAC-SHA256 hexadecimal de un refresh token para persistencia segura."""
    return hmac.new(
        key=settings.JWT_SECRET_KEY.encode("utf-8"),
        msg=raw_token.encode("utf-8"),
        digestmod=hashlib.sha256,
    ).hexdigest()


def verify_token_hash(raw_token: str, stored_hash: str) -> bool:
    """Compara el hash del token recibido contra el almacenado en tiempo constante."""
    computed = hash_token(raw_token)
    return hmac.compare_digest(computed, stored_hash)


def create_access_token(
    user_id: int,
    role: str,
    token_version: int,
) -> tuple[str, str, datetime]:
    """Emite un JWT de acceso de corta duración (15 min por defecto).

    Incluye:
    - `sub`: ID del usuario como cadena (estándar RFC 7519).
    - `role`: nombre del rol RBAC vigente.
    - `tv`: versión de token del usuario para revocación inmediata.
    - `type`: "access" para impedir usar refresh tokens como access tokens.
    - `jti`, `iat`, `exp`: identificador único y marcas temporales UTC.
    """
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    jti = str(uuid.uuid4())

    payload: dict[str, Any] = {
        "sub": str(user_id),
        "role": role,
        "tv": token_version,
        "type": "access",
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    encoded = jwt.encode(
        payload,
        settings.JWT_SECRET_KEY,
        algorithm=settings.JWT_ALGORITHM,
    )
    return encoded, jti, expires_at


def create_refresh_token(user_id: int) -> tuple[str, str, datetime]:
    """Emite un JWT de refresco (7 días por defecto) vinculado a un `jti` único."""
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    jti = str(uuid.uuid4())

    payload: dict[str, Any] = {
        "sub": str(user_id),
        "type": "refresh",
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    encoded = jwt.encode(
        payload,
        settings.JWT_SECRET_KEY,
        algorithm=settings.JWT_ALGORITHM,
    )
    return encoded, jti, expires_at


def decode_token(
    token: str,
    expected_type: str | tuple[str, ...],
    audience: str | None = None,
) -> dict[str, Any]:
    """Decodifica y valida firma, expiración, algoritmo, audiencia y tipo de un token JWT."""
    allowed_types = (
        (expected_type,) if isinstance(expected_type, str) else expected_type
    )
    required_claims = ["sub", "type", "jti", "iat", "exp"]
    decode_kwargs: dict[str, Any] = {
        "algorithms": [settings.JWT_ALGORITHM],
    }
    if audience is not None:
        required_claims.append("aud")
        decode_kwargs["audience"] = audience

    decode_kwargs["options"] = {"require": required_claims}

    try:
        payload = jwt.decode(
            token,
            settings.JWT_SECRET_KEY,
            **decode_kwargs,
        )
    except InvalidTokenError as exc:
        raise TokenValidationError("Token inválido o expirado.") from exc

    token_type = payload.get("type")
    if token_type not in allowed_types:
        raise TokenValidationError("Tipo de token no válido para esta operación.")

    if token_type == "access":
        if not isinstance(payload.get("role"), str) or not isinstance(
            payload.get("tv"), int
        ):
            raise TokenValidationError("Claims de acceso incompletos o malformados.")
    elif token_type in ("2fa_challenge", "2fa_setup"):
        if not isinstance(payload.get("tv"), int):
            raise TokenValidationError("Claims de sesión 2FA malformados.")
    elif token_type == "sso_ticket":
        if not isinstance(payload.get("role"), str) or not isinstance(
            payload.get("tv"), int
        ):
            raise TokenValidationError("Claims de ticket SSO malformados.")

    return payload


def create_sso_ticket_token(
    user_id: int,
    email: str,
    full_name: str,
    role_name: str,
    token_version: int,
    app_slug: str,
) -> tuple[str, str, datetime]:
    """Emite un ticket SSO efímero (TTL 60s) vinculado a una aplicación (`aud`)."""
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(seconds=60)
    jti = str(uuid.uuid4())

    payload: dict[str, Any] = {
        "sub": str(user_id),
        "email": email,
        "name": full_name,
        "role": role_name,
        "tv": token_version,
        "aud": app_slug,
        "type": "sso_ticket",
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    encoded = jwt.encode(
        payload,
        settings.JWT_SECRET_KEY,
        algorithm=settings.JWT_ALGORITHM,
    )
    return encoded, jti, expires_at


def create_2fa_challenge_token(user_id: int, token_version: int) -> str:
    """Emite un JWT efímero (5 min) que exige completar el reto 2FA antes de dar sesión."""
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=5)
    payload: dict[str, Any] = {
        "sub": str(user_id),
        "tv": token_version,
        "type": "2fa_challenge",
        "jti": str(uuid.uuid4()),
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    return jwt.encode(
        payload,
        settings.JWT_SECRET_KEY,
        algorithm=settings.JWT_ALGORITHM,
    )


def create_2fa_setup_token(user_id: int, token_version: int) -> str:
    """Emite un JWT efímero (10 min) exclusivo para enrolar TOTP obligatorio."""
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=10)
    payload: dict[str, Any] = {
        "sub": str(user_id),
        "tv": token_version,
        "type": "2fa_setup",
        "jti": str(uuid.uuid4()),
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    return jwt.encode(
        payload,
        settings.JWT_SECRET_KEY,
        algorithm=settings.JWT_ALGORITHM,
    )


def _get_totp_fernet() -> Fernet:
    """Deriva una clave Fernet (AES-128-CBC + HMAC-SHA256) mediante HKDF-SHA256 desde .env."""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"pymeguard-iam-totp-secret-encryption-v1",
    )
    derived_key = hkdf.derive(settings.JWT_SECRET_KEY.encode("utf-8"))
    return Fernet(base64.urlsafe_b64encode(derived_key))


def encrypt_totp_secret(plain_secret: str) -> str:
    """Cifra el secreto TOTP en reposo antes de almacenarlo en SQLite."""
    return _get_totp_fernet().encrypt(plain_secret.encode("utf-8")).decode("utf-8")


def decrypt_totp_secret(encrypted_secret: str) -> str:
    """Descifra el secreto TOTP almacenado en SQLite."""
    try:
        return _get_totp_fernet().decrypt(encrypted_secret.encode("utf-8")).decode("utf-8")
    except InvalidToken as exc:
        raise TokenValidationError("No fue posible descifrar el secreto TOTP.") from exc


def generate_backup_codes(count: int = 8) -> list[str]:
    """Genera códigos de respaldo de un solo uso en formato XXXX-XXXX."""
    codes: list[str] = []
    for _ in range(count):
        part1 = "".join(secrets.choice(_BACKUP_ALPHABET) for _ in range(4))
        part2 = "".join(secrets.choice(_BACKUP_ALPHABET) for _ in range(4))
        codes.append(f"{part1}-{part2}")
    return codes


def normalize_backup_code(code: str) -> str:
    """Normaliza códigos de respaldo eliminando guiones y espacios."""
    return code.strip().replace("-", "").replace(" ", "").upper()


def ensure_utc(dt: datetime) -> datetime:
    """Normaliza objetos datetime leídos desde SQLite asegurando zona horaria UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)
