"""Endpoints de autenticación de dos factores (2FA) TOTP (RFC 6238).

Rutas implementadas en Fase 2:
- POST /auth/2fa/setup   -> genera secreto cifrado, QR base64 y 8 códigos de respaldo
- POST /auth/2fa/verify  -> verifica el primer código TOTP y activa 2FA
- POST /auth/login/2fa   -> completa el login tras un challenge_token (TOTP o backup code)
- POST /auth/2fa/disable -> desactiva 2FA propio si no es obligatorio por política
"""

import base64
import io

import pyotp
import qrcode
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.audit import get_client_ip, log_event
from app.database import get_db
from app.dependencies import get_current_user, get_user_for_2fa_setup
from app.models import RefreshToken, TotpBackupCode, User, utc_now
from app.rate_limiter import login_rate_limiter
from app.routers.auth import issue_token_pair
from app.schemas import (
    MessageResponse,
    TokenPairResponse,
    TwoFADisableRequest,
    TwoFALoginRequest,
    TwoFASetupResponse,
    TwoFAVerifyRequest,
    TwoFAVerifyResponse,
)
from app.security import (
    TokenValidationError,
    decode_token,
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_backup_codes,
    hash_token,
    normalize_backup_code,
    verify_password,
    verify_token_hash,
)

router = APIRouter(prefix="/auth", tags=["Autenticación 2FA (TOTP)"])


def _build_qr_data_url(otpauth_uri: str) -> str:
    """Genera un código QR en PNG codificado como data URL base64."""
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=2,
    )
    qr.add_data(otpauth_uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    encoded = base64.b64encode(buffer.getvalue()).decode("ascii")
    return f"data:image/png;base64,{encoded}"


@router.post(
    "/2fa/setup",
    response_model=TwoFASetupResponse,
    status_code=status.HTTP_200_OK,
    summary="Generar secreto TOTP, QR y códigos de respaldo de un solo uso",
)
def setup_2fa(
    user_and_type: tuple[User, str] = Depends(get_user_for_2fa_setup),
    db: Session = Depends(get_db),
) -> TwoFASetupResponse:
    """Prepara el enrolamiento 2FA sin activar `totp_enabled` hasta verificar el código."""
    user, _token_type = user_and_type

    if user.totp_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="El 2FA ya está activado en esta cuenta.",
        )

    raw_secret = pyotp.random_base32()
    user.totp_secret = encrypt_totp_secret(raw_secret)
    # No se activa hasta verificar el primer código válido
    user.totp_enabled = False

    # Reemplaza cualquier lote previo de códigos de respaldo pendientes
    db.query(TotpBackupCode).filter(TotpBackupCode.user_id == user.id).delete()

    plain_backup_codes = generate_backup_codes(count=8)
    for code in plain_backup_codes:
        db.add(
            TotpBackupCode(
                user_id=user.id,
                code_hash=hash_token(normalize_backup_code(code)),
                used=False,
            )
        )

    db.commit()

    otpauth_uri = pyotp.TOTP(raw_secret).provisioning_uri(
        name=user.email,
        issuer_name="PymeGuard IAM",
    )
    qr_code_data_url = _build_qr_data_url(otpauth_uri)

    return TwoFASetupResponse(
        secret=raw_secret,
        otpauth_uri=otpauth_uri,
        qr_code_data_url=qr_code_data_url,
        backup_codes=plain_backup_codes,
    )


@router.post(
    "/2fa/verify",
    response_model=TwoFAVerifyResponse,
    status_code=status.HTTP_200_OK,
    summary="Verificar código TOTP inicial y activar 2FA",
)
def verify_2fa_setup(
    payload: TwoFAVerifyRequest,
    request: Request,
    user_and_type: tuple[User, str] = Depends(get_user_for_2fa_setup),
    db: Session = Depends(get_db),
) -> TwoFAVerifyResponse:
    """Confirma la vinculación con la app autenticadora y activa `totp_enabled=True`."""
    ip = get_client_ip(request)
    user, token_type = user_and_type

    if user.totp_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="El 2FA ya se encuentra activado.",
        )

    if not user.totp_secret:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Primero debes generar la configuración en /auth/2fa/setup.",
        )

    try:
        raw_secret = decrypt_totp_secret(user.totp_secret)
    except TokenValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Error al procesar la clave TOTP almacenada.",
        ) from exc

    if not pyotp.TOTP(raw_secret).verify(payload.code, valid_window=1):
        log_event(
            db,
            action="auth.2fa.failed",
            actor_id=user.id,
            target=user.email,
            ip_address=ip,
            details={"stage": "verify_setup"},
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Código TOTP inválido o expirado.",
        )

    user.totp_enabled = True
    log_event(
        db,
        action="auth.2fa.enabled",
        actor_id=user.id,
        target=user.email,
        ip_address=ip,
        details={"via": token_type},
        commit=False,
    )

    # Si el usuario completó el enrolamiento obligatorio usando `setup_token`,
    # emitimos inmediatamente el par de sesión para completar el inicio de sesión.
    if token_type == "2fa_setup":
        log_event(
            db,
            action="auth.login.success",
            actor_id=user.id,
            target=user.email,
            ip_address=ip,
            details={"method": "2fa_setup"},
            commit=False,
        )
        tokens = issue_token_pair(db, user)
        return TwoFAVerifyResponse(
            verified=True,
            totp_enabled=True,
            message="2FA activado y sesión iniciada correctamente.",
            access_token=tokens.access_token,
            refresh_token=tokens.refresh_token,
            token_type=tokens.token_type,
            expires_in=tokens.expires_in,
        )

    db.commit()
    return TwoFAVerifyResponse(
        verified=True,
        totp_enabled=True,
        message="Autenticación de dos factores activada correctamente.",
    )


@router.post(
    "/login/2fa",
    response_model=TokenPairResponse,
    status_code=status.HTTP_200_OK,
    summary="Completar inicio de sesión validando código TOTP o de respaldo",
)
def login_2fa(
    payload: TwoFALoginRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> TokenPairResponse:
    """Valida el `challenge_token` y un código TOTP o de respaldo de un solo uso."""
    ip = get_client_ip(request)
    try:
        claims = decode_token(payload.challenge_token, expected_type="2fa_challenge")
        user_id = int(claims["sub"])
        token_tv = int(claims["tv"])
    except (TokenValidationError, ValueError, TypeError) as exc:
        rl_invalid_key = f"2fa:{ip or 'unknown'}:invalid"
        allowed, retry_after = login_rate_limiter.check_allowed(rl_invalid_key)
        if not allowed:
            log_event(
                db,
                action="auth.rate_limited",
                target="2fa:invalid",
                ip_address=ip,
                details={"endpoint": "/auth/login/2fa", "retry_after": retry_after},
                commit=True,
            )
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Demasiados intentos fallidos. Intenta nuevamente en {retry_after} segundos.",
                headers={"Retry-After": str(retry_after)},
            ) from exc
        login_rate_limiter.record_failure(rl_invalid_key)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Challenge token 2FA inválido o expirado.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    rl_key = f"2fa:{ip or 'unknown'}:{user_id}"
    allowed, retry_after = login_rate_limiter.check_allowed(rl_key)
    if not allowed:
        log_event(
            db,
            action="auth.rate_limited",
            actor_id=user_id,
            target=f"user:{user_id}",
            ip_address=ip,
            details={"endpoint": "/auth/login/2fa", "retry_after": retry_after},
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Demasiados intentos fallidos. Intenta nuevamente en {retry_after} segundos.",
            headers={"Retry-After": str(retry_after)},
        )

    user = db.query(User).filter(User.id == user_id).first()
    if (
        user is None
        or not user.is_active
        or user.token_version != token_tv
        or not user.totp_enabled
        or not user.totp_secret
    ):
        login_rate_limiter.record_failure(rl_key)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sesión 2FA no válida o revocada.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        raw_secret = decrypt_totp_secret(user.totp_secret)
    except TokenValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="No se pudo verificar el secreto 2FA.",
        ) from exc

    candidate_totp = payload.code.replace(" ", "")
    is_valid = False
    used_backup = False

    # 1. Verifica si corresponde a un código TOTP de 6 dígitos
    if candidate_totp.isdigit() and len(candidate_totp) == 6:
        is_valid = pyotp.TOTP(raw_secret).verify(candidate_totp, valid_window=1)

    # 2. Si no fue TOTP válido, verifica códigos de respaldo no usados
    if not is_valid:
        normalized_backup = normalize_backup_code(payload.code)
        unused_codes = (
            db.query(TotpBackupCode)
            .filter(
                TotpBackupCode.user_id == user.id,
                TotpBackupCode.used.is_(False),
            )
            .all()
        )
        matched_row: TotpBackupCode | None = None
        for row in unused_codes:
            if verify_token_hash(normalized_backup, row.code_hash):
                matched_row = row
        if matched_row is not None:
            matched_row.used = True
            matched_row.used_at = utc_now()
            is_valid = True
            used_backup = True

    if not is_valid:
        login_rate_limiter.record_failure(rl_key)
        log_event(
            db,
            action="auth.2fa.failed",
            actor_id=user.id,
            target=user.email,
            ip_address=ip,
            details={"stage": "login_2fa"},
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Código TOTP o código de respaldo inválido.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    login_rate_limiter.reset_key(rl_key)

    if used_backup:
        log_event(
            db,
            action="auth.2fa.backup_used",
            actor_id=user.id,
            target=user.email,
            ip_address=ip,
            commit=False,
        )

    log_event(
        db,
        action="auth.login.success",
        actor_id=user.id,
        target=user.email,
        ip_address=ip,
        details={"method": "backup_code" if used_backup else "totp"},
        commit=False,
    )
    return issue_token_pair(db, user)


@router.post(
    "/2fa/disable",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
    summary="Desactivar 2FA propio (prohibido si es obligatorio por política)",
)
def disable_2fa(
    payload: TwoFADisableRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> MessageResponse:
    """Desactiva el 2FA del usuario tras validar contraseña actual y código TOTP."""
    ip = get_client_ip(request)
    if current_user.totp_required:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="No puedes desactivar 2FA porque es obligatorio por política corporativa.",
        )

    if not current_user.totp_enabled or not current_user.totp_secret:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="El 2FA no está activado en esta cuenta.",
        )

    if not verify_password(payload.current_password, current_user.password_hash):
        log_event(
            db,
            action="auth.2fa.failed",
            actor_id=current_user.id,
            target=current_user.email,
            ip_address=ip,
            details={"stage": "disable_2fa", "reason": "invalid_password"},
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="La contraseña actual es incorrecta.",
        )

    try:
        raw_secret = decrypt_totp_secret(current_user.totp_secret)
    except TokenValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Error al descifrar el secreto TOTP.",
        ) from exc

    if not pyotp.TOTP(raw_secret).verify(payload.code, valid_window=1):
        log_event(
            db,
            action="auth.2fa.failed",
            actor_id=current_user.id,
            target=current_user.email,
            ip_address=ip,
            details={"stage": "disable_2fa", "reason": "invalid_totp"},
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Código TOTP inválido.",
        )

    current_user.totp_secret = None
    current_user.totp_enabled = False
    current_user.token_version += 1

    db.query(TotpBackupCode).filter(TotpBackupCode.user_id == current_user.id).delete()
    db.query(RefreshToken).filter(
        RefreshToken.user_id == current_user.id,
        RefreshToken.revoked.is_(False),
    ).update({"revoked": True})

    log_event(
        db,
        action="auth.2fa.disabled",
        actor_id=current_user.id,
        target=current_user.email,
        ip_address=ip,
        commit=False,
    )
    db.commit()
    return MessageResponse(
        message="Autenticación de dos factores desactivada e historial de sesiones revocado."
    )
