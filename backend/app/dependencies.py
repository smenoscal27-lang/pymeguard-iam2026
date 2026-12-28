"""Dependencias FastAPI de autenticación JWT y control de acceso RBAC.

Decisiones de seguridad:
- `get_current_user` nunca confía únicamente en la firma del JWT: siempre consulta la
  base de datos para verificar existencia, estado `is_active` y coincidencia exacta de
  `token_version` (`tv`), permitiendo revocación inmediata en offboarding o cambios de rol.
- `require_roles(*allowed_roles)` implementa autorización explícita por lista blanca
  devolviendo HTTP 403 Forbidden cuando el rol no está autorizado.
"""

from collections.abc import Callable

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User
from app.security import TokenValidationError, decode_token

bearer_scheme = HTTPBearer(auto_error=False)


def _unauthorized(detail: str = "No autenticado o token inválido.") -> HTTPException:
    """Construye una excepción HTTP 401 estandarizada con cabecera WWW-Authenticate."""
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """Valida el Bearer access token y verifica la vigencia real del usuario en SQLite.

    Nota de seguridad (Fase 2): `decode_token(..., expected_type="access")` rechaza
    explícitamente tokens `2fa_challenge` y `2fa_setup` devolviendo HTTP 401.
    """
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise _unauthorized("Se requiere un token Bearer de acceso.")

    try:
        payload = decode_token(credentials.credentials, expected_type="access")
        user_id = int(payload["sub"])
    except (TokenValidationError, ValueError, TypeError) as exc:
        raise _unauthorized("Token de acceso inválido o expirado.") from exc

    user = db.query(User).filter(User.id == user_id).first()
    if user is None:
        raise _unauthorized("Usuario asociado al token no existe.")

    if not user.is_active:
        raise _unauthorized("La cuenta de usuario se encuentra desactivada.")

    # Validación crítica de revocación inmediata: `tv` debe coincidir con `users.token_version`
    if payload.get("tv") != user.token_version:
        raise _unauthorized("La sesión fue revocada. Inicia sesión nuevamente.")

    return user


def get_user_for_2fa_setup(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> tuple[User, str]:
    """Valida un `access_token` o un `setup_token` (`2fa_setup`) para enrolar 2FA."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise _unauthorized("Se requiere un token de acceso o de configuración 2FA.")

    try:
        payload = decode_token(
            credentials.credentials, expected_type=("access", "2fa_setup")
        )
        user_id = int(payload["sub"])
        token_type = str(payload["type"])
    except (TokenValidationError, ValueError, TypeError) as exc:
        raise _unauthorized("Token de configuración 2FA inválido o expirado.") from exc

    user = db.query(User).filter(User.id == user_id).first()
    if user is None:
        raise _unauthorized("Usuario asociado al token no existe.")

    if not user.is_active:
        raise _unauthorized("La cuenta de usuario se encuentra desactivada.")

    if payload.get("tv") != user.token_version:
        raise _unauthorized("El token fue invalidado. Inicia sesión nuevamente.")

    return user, token_type


def require_roles(*allowed_roles: str) -> Callable[[User], User]:
    """Fábrica de dependencias RBAC que restringe el acceso a los roles indicados."""
    normalized_roles = {role.strip().lower() for role in allowed_roles}

    def _role_guard(current_user: User = Depends(get_current_user)) -> User:
        user_role = current_user.role.name.lower() if current_user.role else ""
        if user_role not in normalized_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="No tienes permisos suficientes para realizar esta acción.",
            )
        return current_user

    return _role_guard
