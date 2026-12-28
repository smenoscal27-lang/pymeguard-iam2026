"""Endpoints del Portal de Aplicaciones y Single Sign-On (SSO) con tickets de un solo uso.

Rutas implementadas en Fase 3:
- GET  /portal/apps            -> aplicaciones activas autorizadas para el rol actual
- POST /sso/launch/{app_slug}  -> emite ticket SSO firmado (TTL 60s) para una app autorizada
- POST /sso/exchange           -> valida y consume (one-time) el ticket SSO en la app destino
- GET  /apps                   -> lista todas las apps y sus roles autorizados (admin, gerente, auditor)
- PUT  /apps/{app_id}/roles    -> asigna dinámicamente roles a una app en `role_apps` (solo admin)
"""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import and_, select
from sqlalchemy.orm import Session, selectinload

from app.audit import get_client_ip, log_event
from app.database import get_db
from app.dependencies import get_current_user, require_roles
from app.models import App, Role, SSOTicket, User, role_apps, utc_now
from app.schemas import (
    AppOut,
    AppRolesUpdate,
    AppWithRolesOut,
    SSOExchangeRequest,
    SSOExchangeResponse,
    SSOIdentityOut,
    SSOLaunchResponse,
)
from app.security import (
    TokenValidationError,
    create_sso_ticket_token,
    decode_token,
    ensure_utc,
)

router = APIRouter(tags=["Portal y SSO"])


def _is_role_authorized_for_app(db: Session, role_id: int, app_id: int) -> bool:
    """Verifica explícitamente en la tabla pivote `role_apps` si el rol tiene acceso a la app."""
    stmt = select(role_apps.c.app_id).where(
        and_(role_apps.c.role_id == role_id, role_apps.c.app_id == app_id)
    )
    return db.execute(stmt).first() is not None


def _to_app_with_roles(app_obj: App) -> AppWithRolesOut:
    """Serializa una aplicación junto con la lista ordenada de roles autorizados."""
    ordered_roles = [
        role.name for role in sorted(app_obj.roles, key=lambda r: r.level, reverse=True)
    ]
    return AppWithRolesOut(
        id=app_obj.id,
        name=app_obj.name,
        slug=app_obj.slug,
        description=app_obj.description,
        url=app_obj.url,
        icon=app_obj.icon,
        is_active=app_obj.is_active,
        roles=ordered_roles,
    )


@router.get(
    "/portal/apps",
    response_model=list[AppOut],
    status_code=status.HTTP_200_OK,
    summary="Listar aplicaciones del portal autorizadas para el usuario actual",
)
def get_portal_apps(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[App]:
    """Devuelve únicamente aplicaciones activas vinculadas al rol del usuario en `role_apps`."""
    return (
        db.query(App)
        .join(role_apps, role_apps.c.app_id == App.id)
        .filter(
            role_apps.c.role_id == current_user.role_id,
            App.is_active.is_(True),
        )
        .order_by(App.id.asc())
        .all()
    )


@router.post(
    "/sso/launch/{app_slug}",
    response_model=SSOLaunchResponse,
    status_code=status.HTTP_200_OK,
    summary="Emitir ticket SSO de un solo uso para abrir una aplicación corporativa",
)
def launch_sso_app(
    app_slug: str,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> SSOLaunchResponse:
    """Verifica acceso RBAC a la app, persiste el JTI del ticket y retorna `redirect_url`."""
    ip = get_client_ip(request)
    normalized_slug = app_slug.strip().lower()
    app_obj = (
        db.query(App)
        .filter(App.slug == normalized_slug, App.is_active.is_(True))
        .first()
    )
    if app_obj is None:
        log_event(
            db,
            action="sso.launch_denied",
            actor_id=current_user.id,
            target=normalized_slug,
            ip_address=ip,
            details={"reason": "app_not_found_or_inactive"},
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"La aplicación '{normalized_slug}' no existe o está inactiva.",
        )

    if not _is_role_authorized_for_app(db, current_user.role_id, app_obj.id):
        log_event(
            db,
            action="sso.launch_denied",
            actor_id=current_user.id,
            target=app_obj.slug,
            ip_address=ip,
            details={"reason": "role_not_authorized", "role": current_user.role.name},
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Tu rol no tiene permiso para acceder a esta aplicación.",
        )

    sso_token, jti, expires_at = create_sso_ticket_token(
        user_id=current_user.id,
        email=current_user.email,
        full_name=current_user.full_name,
        role_name=current_user.role.name,
        token_version=current_user.token_version,
        app_slug=app_obj.slug,
    )

    db.add(
        SSOTicket(
            jti=jti,
            user_id=current_user.id,
            app_id=app_obj.id,
            expires_at=expires_at,
            used=False,
        )
    )
    log_event(
        db,
        action="sso.launched",
        actor_id=current_user.id,
        target=app_obj.slug,
        ip_address=ip,
        details={"jti": jti},
        commit=False,
    )
    db.commit()

    return SSOLaunchResponse(
        app=AppOut.model_validate(app_obj),
        sso_token=sso_token,
        expires_in=60,
        redirect_url=f"{app_obj.url}?sso_token={sso_token}",
    )


@router.post(
    "/sso/exchange",
    response_model=SSOExchangeResponse,
    status_code=status.HTTP_200_OK,
    summary="Validar y consumir un ticket SSO desde la aplicación destino",
)
def exchange_sso_ticket(
    payload: SSOExchangeRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> SSOExchangeResponse:
    """Valida firma, audiencia, estado vigente del usuario/rol y consumo único del ticket."""
    ip = get_client_ip(request)
    try:
        claims = decode_token(
            payload.sso_token,
            expected_type="sso_ticket",
            audience=payload.app_slug,
        )
        user_id = int(claims["sub"])
        token_jti = str(claims["jti"])
        token_tv = int(claims["tv"])
    except (TokenValidationError, ValueError, TypeError) as exc:
        log_event(
            db,
            action="sso.exchange_failed",
            target=payload.app_slug,
            ip_address=ip,
            details={"reason": "invalid_or_mismatched_token"},
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Ticket SSO inválido, expirado o no corresponde a la aplicación.",
        ) from exc

    ticket = db.query(SSOTicket).filter(SSOTicket.jti == token_jti).first()
    if ticket is None:
        log_event(
            db,
            action="sso.exchange_failed",
            actor_id=user_id,
            target=payload.app_slug,
            ip_address=ip,
            details={"reason": "ticket_not_found", "jti": token_jti},
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Ticket SSO no reconocido.",
        )

    # Protección estricta contra ataques de repetición (replay)
    if ticket.used:
        log_event(
            db,
            action="sso.exchange_failed",
            actor_id=user_id,
            target=payload.app_slug,
            ip_address=ip,
            details={"reason": "replay_detected", "jti": token_jti},
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Ticket SSO ya utilizado.",
        )

    if ensure_utc(ticket.expires_at) <= datetime.now(timezone.utc):
        log_event(
            db,
            action="sso.exchange_failed",
            actor_id=user_id,
            target=payload.app_slug,
            ip_address=ip,
            details={"reason": "ticket_expired", "jti": token_jti},
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Ticket SSO expirado.",
        )

    user = db.query(User).filter(User.id == user_id).first()
    if (
        user is None
        or not user.is_active
        or user.token_version != token_tv
        or ticket.user_id != user.id
    ):
        log_event(
            db,
            action="sso.exchange_failed",
            actor_id=user_id,
            target=payload.app_slug,
            ip_address=ip,
            details={"reason": "session_or_user_revoked", "jti": token_jti},
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="La sesión o cuenta del usuario fue revocada.",
        )

    app_obj = (
        db.query(App)
        .filter(
            App.id == ticket.app_id,
            App.slug == payload.app_slug,
            App.is_active.is_(True),
        )
        .first()
    )
    if app_obj is None or not _is_role_authorized_for_app(
        db, user.role_id, app_obj.id
    ):
        log_event(
            db,
            action="sso.exchange_failed",
            actor_id=user.id,
            target=payload.app_slug,
            ip_address=ip,
            details={"reason": "role_no_longer_authorized", "jti": token_jti},
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="El usuario o rol ya no cuenta con acceso a esta aplicación.",
        )

    # Consume el ticket de forma irreversible
    ticket.used = True
    ticket.used_at = utc_now()
    log_event(
        db,
        action="sso.exchanged",
        actor_id=user.id,
        target=app_obj.slug,
        ip_address=ip,
        details={"jti": token_jti},
        commit=False,
    )
    db.commit()

    return SSOExchangeResponse(
        valid=True,
        user=SSOIdentityOut(
            user_id=user.id,
            email=user.email,
            full_name=user.full_name,
            role=user.role.name,
        ),
        app=AppOut.model_validate(app_obj),
    )


@router.get(
    "/apps",
    response_model=list[AppWithRolesOut],
    status_code=status.HTTP_200_OK,
    summary="Listar aplicaciones corporativas y sus roles autorizados",
)
def list_apps(
    _current_user: User = Depends(require_roles("admin", "gerente", "auditor")),
    db: Session = Depends(get_db),
) -> list[AppWithRolesOut]:
    """Lista todas las aplicaciones registradas junto con los nombres de roles asignados."""
    apps = db.query(App).options(selectinload(App.roles)).order_by(App.id.asc()).all()
    return [_to_app_with_roles(app_obj) for app_obj in apps]


@router.put(
    "/apps/{app_id}/roles",
    response_model=AppWithRolesOut,
    status_code=status.HTTP_200_OK,
    summary="Actualizar los roles autorizados de una aplicación",
)
def update_app_roles(
    app_id: int,
    payload: AppRolesUpdate,
    request: Request,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> AppWithRolesOut:
    """Reemplaza las asignaciones en `role_apps` para la aplicación indicada."""
    ip = get_client_ip(request)
    app_obj = (
        db.query(App).options(selectinload(App.roles)).filter(App.id == app_id).first()
    )
    if app_obj is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Aplicación no encontrada.",
        )

    resolved_roles: list[Role] = []
    if payload.roles:
        roles_in_db = db.query(Role).filter(Role.name.in_(payload.roles)).all()
        by_name = {role.name.lower(): role for role in roles_in_db}
        missing = [name for name in payload.roles if name not in by_name]
        if missing:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Roles no encontrados: {', '.join(missing)}.",
            )
        resolved_roles = [by_name[name] for name in payload.roles]

    app_obj.roles = resolved_roles
    log_event(
        db,
        action="app.roles_updated",
        actor_id=current_user.id,
        target=app_obj.slug,
        ip_address=ip,
        details={"roles": payload.roles},
        commit=False,
    )
    db.commit()
    db.refresh(app_obj)
    return _to_app_with_roles(app_obj)
