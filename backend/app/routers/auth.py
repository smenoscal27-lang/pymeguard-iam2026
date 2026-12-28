"""Endpoints de autenticación, gestión de sesiones JWT y perfil propio.

Rutas implementadas en Fase 1:
- POST /auth/login
- POST /auth/refresh
- POST /auth/logout
- GET  /auth/me
- POST /auth/change-password
"""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.audit import get_client_ip, log_event
from app.config import settings
from app.database import get_db
from app.dependencies import get_current_user
from app.models import RefreshToken, User
from app.rate_limiter import login_rate_limiter
from app.schemas import (
    ChangePasswordRequest,
    LoginRequest,
    MessageResponse,
    RefreshTokenRequest,
    TokenPairResponse,
    TwoFAChallengeResponse,
    TwoFASetupRequiredResponse,
    UserOut,
)
from app.security import (
    DUMMY_PASSWORD_HASH,
    TokenValidationError,
    create_2fa_challenge_token,
    create_2fa_setup_token,
    create_access_token,
    create_refresh_token,
    decode_token,
    ensure_utc,
    hash_password,
    hash_token,
    needs_rehash,
    verify_password,
    verify_token_hash,
)

router = APIRouter(prefix="/auth", tags=["Autenticación"])


def issue_token_pair(db: Session, user: User) -> TokenPairResponse:
    """Genera un nuevo par access/refresh token y persiste el hash del refresh token."""
    access_token, _, _ = create_access_token(
        user_id=user.id,
        role=user.role.name,
        token_version=user.token_version,
    )
    refresh_token, refresh_jti, refresh_exp = create_refresh_token(user_id=user.id)

    db_refresh = RefreshToken(
        user_id=user.id,
        token_jti=refresh_jti,
        token_hash=hash_token(refresh_token),
        expires_at=refresh_exp,
        revoked=False,
    )
    db.add(db_refresh)
    db.commit()

    return TokenPairResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        token_type="bearer",
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )


@router.post(
    "/login",
    response_model=TokenPairResponse | TwoFAChallengeResponse | TwoFASetupRequiredResponse,
    status_code=status.HTTP_200_OK,
    summary="Iniciar sesión (directo o con flujo 2FA TOTP)",
)
def login(
    payload: LoginRequest, request: Request, db: Session = Depends(get_db)
) -> TokenPairResponse | TwoFAChallengeResponse | TwoFASetupRequiredResponse:
    """Valida credenciales Argon2id y aplica la política 2FA del usuario."""
    ip = get_client_ip(request)
    rl_key = f"login:{ip or 'unknown'}:{payload.email}"
    allowed, retry_after = login_rate_limiter.check_allowed(rl_key)
    if not allowed:
        log_event(
            db,
            action="auth.rate_limited",
            target=payload.email,
            ip_address=ip,
            details={"endpoint": "/auth/login", "retry_after": retry_after},
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Demasiados intentos fallidos. Intenta nuevamente en {retry_after} segundos.",
            headers={"Retry-After": str(retry_after)},
        )

    user = db.query(User).filter(User.email == payload.email).first()

    # Mitigación de enumeración de usuarios por tiempo: siempre ejecutamos Argon2id
    if user is None:
        verify_password(payload.password, DUMMY_PASSWORD_HASH)
        login_rate_limiter.record_failure(rl_key)
        log_event(
            db,
            action="auth.login.failed",
            target=payload.email,
            ip_address=ip,
            details={"reason": "user_not_found"},
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Credenciales inválidas.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not verify_password(payload.password, user.password_hash):
        login_rate_limiter.record_failure(rl_key)
        log_event(
            db,
            action="auth.login.failed",
            actor_id=user.id,
            target=user.email,
            ip_address=ip,
            details={"reason": "invalid_password"},
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Credenciales inválidas.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user.is_active:
        login_rate_limiter.record_failure(rl_key)
        log_event(
            db,
            action="auth.login.failed",
            actor_id=user.id,
            target=user.email,
            ip_address=ip,
            details={"reason": "account_inactive"},
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="La cuenta de usuario se encuentra desactivada.",
        )

    # Credenciales válidas: limpiar contador de fallos
    login_rate_limiter.reset_key(rl_key)

    # Actualización transparente de hash si cambian los parámetros Argon2id en el futuro
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(payload.password)
        db.add(user)
        db.flush()

    # Flujo 2FA (Fase 2): si está habilitado o es obligatorio, NO se emiten tokens de sesión
    if user.totp_enabled:
        log_event(
            db,
            action="auth.login.2fa_challenge",
            actor_id=user.id,
            target=user.email,
            ip_address=ip,
            commit=True,
        )
        return TwoFAChallengeResponse(
            challenge_token=create_2fa_challenge_token(
                user_id=user.id, token_version=user.token_version
            )
        )

    if user.totp_required:
        log_event(
            db,
            action="auth.login.2fa_setup_required",
            actor_id=user.id,
            target=user.email,
            ip_address=ip,
            commit=True,
        )
        return TwoFASetupRequiredResponse(
            setup_token=create_2fa_setup_token(
                user_id=user.id, token_version=user.token_version
            )
        )

    log_event(
        db,
        action="auth.login.success",
        actor_id=user.id,
        target=user.email,
        ip_address=ip,
        details={"method": "password"},
        commit=False,
    )
    return issue_token_pair(db, user)


@router.post(
    "/refresh",
    response_model=TokenPairResponse,
    status_code=status.HTTP_200_OK,
    summary="Rotar refresh token y emitir nuevo par JWT",
)
def refresh_tokens(
    payload: RefreshTokenRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> TokenPairResponse:
    """Implementa rotación obligatoria de refresh token con detección de reutilización."""
    ip = get_client_ip(request)
    try:
        claims = decode_token(payload.refresh_token, expected_type="refresh")
        user_id = int(claims["sub"])
        token_jti = str(claims["jti"])
    except (TokenValidationError, ValueError, TypeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token inválido o expirado.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    stored_token = (
        db.query(RefreshToken).filter(RefreshToken.token_jti == token_jti).first()
    )
    if stored_token is None or not verify_token_hash(
        payload.refresh_token, stored_token.token_hash
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token no reconocido.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Detección de reutilización: si un token ya rotado/revocado vuelve a usarse,
    # revocamos todos los refresh tokens activos del usuario ante posible robo.
    if stored_token.revoked:
        db.query(RefreshToken).filter(
            RefreshToken.user_id == stored_token.user_id,
            RefreshToken.revoked.is_(False),
        ).update({"revoked": True})
        log_event(
            db,
            action="auth.refresh.reuse_detected",
            actor_id=stored_token.user_id,
            target=f"jti:{token_jti}",
            ip_address=ip,
            commit=False,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token ya fue utilizado o revocado. Sesión invalidada por seguridad.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if ensure_utc(stored_token.expires_at) <= datetime.now(timezone.utc):
        stored_token.revoked = True
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token expirado.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user = db.query(User).filter(User.id == user_id).first()
    if user is None or not user.is_active:
        stored_token.revoked = True
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Usuario inexistente o desactivado.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Rotación obligatoria: el token anterior queda revocado y se emite uno nuevo
    stored_token.revoked = True
    log_event(
        db,
        action="auth.refresh",
        actor_id=user.id,
        target=user.email,
        ip_address=ip,
        commit=False,
    )
    return issue_token_pair(db, user)


@router.post(
    "/logout",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
    summary="Cerrar sesión revocando el refresh token",
)
def logout(
    payload: RefreshTokenRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> MessageResponse:
    """Revoca el refresh token actual para impedir renovaciones posteriores."""
    ip = get_client_ip(request)
    try:
        claims = decode_token(payload.refresh_token, expected_type="refresh")
        token_jti = str(claims["jti"])
    except TokenValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token inválido.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    stored_token = (
        db.query(RefreshToken).filter(RefreshToken.token_jti == token_jti).first()
    )
    if stored_token is None or not verify_token_hash(
        payload.refresh_token, stored_token.token_hash
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token no reconocido.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not stored_token.revoked:
        stored_token.revoked = True

    log_event(
        db,
        action="auth.logout",
        actor_id=stored_token.user_id,
        target=f"jti:{token_jti}",
        ip_address=ip,
        commit=False,
    )
    db.commit()

    return MessageResponse(message="Sesión cerrada correctamente.")


@router.get(
    "/me",
    response_model=UserOut,
    status_code=status.HTTP_200_OK,
    summary="Obtener perfil del usuario autenticado",
)
def read_me(current_user: User = Depends(get_current_user)) -> User:
    """Retorna la identidad del usuario autenticado junto con su rol asignado."""
    return current_user


@router.post(
    "/change-password",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
    summary="Cambiar contraseña propia e invalidar sesiones previas",
)
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> MessageResponse:
    """Actualiza la contraseña del usuario, incrementa token_version y revoca refresh tokens."""
    ip = get_client_ip(request)
    if not verify_password(payload.current_password, current_user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="La contraseña actual es incorrecta.",
        )

    current_user.password_hash = hash_password(payload.new_password)
    # Fuerza invalidación inmediata de access tokens anteriores
    current_user.token_version += 1

    # Revoca todos los refresh tokens activos del usuario por higiene criptográfica
    db.query(RefreshToken).filter(
        RefreshToken.user_id == current_user.id,
        RefreshToken.revoked.is_(False),
    ).update({"revoked": True})

    log_event(
        db,
        action="auth.password_changed",
        actor_id=current_user.id,
        target=current_user.email,
        ip_address=ip,
        details={"new_token_version": current_user.token_version},
        commit=False,
    )
    db.commit()
    return MessageResponse(
        message="Contraseña actualizada correctamente. Inicia sesión nuevamente."
    )
