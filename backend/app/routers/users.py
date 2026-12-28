"""Endpoints administrativos de gestión de usuarios y RBAC.

Matriz de autorización (Principio de Mínimo Privilegio):
- GET /users                 -> admin, gerente, auditor (solo lectura/supervisión)
- GET /users/{user_id}       -> admin, gerente, auditor (solo lectura/supervisión)
- POST /users                -> admin únicamente
- PUT /users/{user_id}       -> admin únicamente
- PATCH /users/{user_id}/role -> admin únicamente (incrementa token_version)
"""

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session, contains_eager

from app.audit import get_client_ip, log_event
from app.database import get_db
from app.dependencies import require_roles
from app.models import RefreshToken, Role, SSOTicket, TotpBackupCode, User, utc_now
from app.schemas import (
    OffboardResponse,
    User2FAPolicyUpdate,
    UserCreate,
    UserOut,
    UserRoleUpdate,
    UserUpdate,
)
from app.security import hash_password

router = APIRouter(prefix="/users", tags=["Usuarios y RBAC"])


def _resolve_role(
    db: Session,
    role_id: int | None,
    role_name: str | None,
) -> Role:
    """Resuelve un rol por ID o nombre verificando consistencia si se envían ambos."""
    role_by_id = db.query(Role).filter(Role.id == role_id).first() if role_id is not None else None
    role_by_name = (
        db.query(Role).filter(Role.name == role_name).first() if role_name is not None else None
    )

    if role_id is not None and role_by_id is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"El rol con id={role_id} no existe.",
        )
    if role_name is not None and role_by_name is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"El rol '{role_name}' no existe.",
        )
    if role_by_id is not None and role_by_name is not None and role_by_id.id != role_by_name.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Los parámetros `role_id` y `role` no corresponden al mismo rol.",
        )

    resolved = role_by_id or role_by_name
    if resolved is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No se pudo resolver el rol solicitado.",
        )
    return resolved


@router.get(
    "",
    response_model=list[UserOut],
    status_code=status.HTTP_200_OK,
    summary="Listar usuarios con filtros opcionales por rol y estado",
)
def list_users(
    role: str | None = Query(default=None, description="Filtrar por nombre de rol"),
    is_active: bool | None = Query(default=None, description="Filtrar por estado activo/inactivo"),
    skip: int = Query(default=0, ge=0, description="Desplazamiento de paginación"),
    limit: int = Query(default=50, ge=1, le=200, description="Límite máximo de registros"),
    _current_user: User = Depends(require_roles("admin", "gerente", "auditor")),
    db: Session = Depends(get_db),
) -> list[User]:
    """Lista usuarios registrados aplicando filtros opcionales y paginación segura."""
    query = db.query(User).join(User.role).options(contains_eager(User.role))

    if role is not None:
        query = query.filter(Role.name == role.strip().lower())
    if is_active is not None:
        query = query.filter(User.is_active == is_active)

    return query.order_by(User.id.asc()).offset(skip).limit(limit).all()


@router.post(
    "",
    response_model=UserOut,
    status_code=status.HTTP_201_CREATED,
    summary="Crear un nuevo usuario",
)
def create_user(
    payload: UserCreate,
    request: Request,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> User:
    """Crea una identidad nueva con contraseña Argon2id y rol RBAC asignado."""
    existing = db.query(User).filter(User.email == payload.email).first()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Ya existe un usuario registrado con ese correo electrónico.",
        )

    target_role = _resolve_role(db, payload.role_id, payload.role)

    new_user = User(
        email=payload.email,
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
        role_id=target_role.id,
        is_active=payload.is_active,
        token_version=1,
    )
    db.add(new_user)
    db.flush()

    log_event(
        db,
        action="user.created",
        actor_id=current_user.id,
        target=f"user:{new_user.id}",
        ip_address=get_client_ip(request),
        details={"email": new_user.email, "role": target_role.name},
        commit=False,
    )
    db.commit()
    db.refresh(new_user)
    return new_user


@router.get(
    "/{user_id}",
    response_model=UserOut,
    status_code=status.HTTP_200_OK,
    summary="Obtener detalle de un usuario por ID",
)
def get_user(
    user_id: int,
    _current_user: User = Depends(require_roles("admin", "gerente", "auditor")),
    db: Session = Depends(get_db),
) -> User:
    """Retorna la información pública de un usuario específico."""
    user = db.query(User).filter(User.id == user_id).first()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Usuario no encontrado.",
        )
    return user


@router.put(
    "/{user_id}",
    response_model=UserOut,
    status_code=status.HTTP_200_OK,
    summary="Editar nombre, correo o estado de un usuario",
)
def update_user(
    user_id: int,
    payload: UserUpdate,
    request: Request,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> User:
    """Actualiza datos básicos del usuario. Desactivarlo revoca sesiones inmediatamente."""
    user = db.query(User).filter(User.id == user_id).first()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Usuario no encontrado.",
        )

    changed_fields: dict[str, object] = {}

    if payload.email is not None and payload.email != user.email:
        email_taken = (
            db.query(User)
            .filter(User.email == payload.email, User.id != user.id)
            .first()
        )
        if email_taken is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="El correo electrónico ya está en uso por otro usuario.",
            )
        user.email = payload.email
        changed_fields["email"] = payload.email

    if payload.full_name is not None and payload.full_name != user.full_name:
        user.full_name = payload.full_name
        changed_fields["full_name"] = payload.full_name

    if payload.is_active is not None:
        if user.id == current_user.id and payload.is_active is False:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="No puedes desactivar tu propia cuenta administrativa activa.",
            )
        was_active = user.is_active
        user.is_active = payload.is_active
        if was_active != payload.is_active:
            changed_fields["is_active"] = payload.is_active
        # Defensa en profundidad: si se desactiva la cuenta, invalidar tokens al instante
        if was_active and not payload.is_active:
            user.token_version += 1
            db.query(RefreshToken).filter(
                RefreshToken.user_id == user.id,
                RefreshToken.revoked.is_(False),
            ).update({"revoked": True})

    log_event(
        db,
        action="user.updated",
        actor_id=current_user.id,
        target=f"user:{user.id}",
        ip_address=get_client_ip(request),
        details=changed_fields or {"note": "no_changes"},
        commit=False,
    )
    db.commit()
    db.refresh(user)
    return user


@router.patch(
    "/{user_id}/role",
    response_model=UserOut,
    status_code=status.HTTP_200_OK,
    summary="Cambiar rol del usuario e invalidar access tokens previos",
)
def update_user_role(
    user_id: int,
    payload: UserRoleUpdate,
    request: Request,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> User:
    """Actualiza el rol RBAC e incrementa `token_version` para forzar nuevos permisos."""
    user = db.query(User).filter(User.id == user_id).first()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Usuario no encontrado.",
        )

    target_role = _resolve_role(db, payload.role_id, payload.role)

    if user.id == current_user.id and target_role.name != "admin":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No puedes degradar tu propio rol de administrador.",
        )

    previous_role = user.role.name if user.role else None
    user.role_id = target_role.id
    user.role = target_role
    # Incremento obligatorio para invalidar el access token anterior de forma inmediata
    user.token_version += 1

    log_event(
        db,
        action="user.role_changed",
        actor_id=current_user.id,
        target=f"user:{user.id}",
        ip_address=get_client_ip(request),
        details={
            "previous_role": previous_role,
            "new_role": target_role.name,
            "new_token_version": user.token_version,
        },
        commit=False,
    )
    db.commit()
    db.refresh(user)
    return user


@router.patch(
    "/{user_id}/2fa-policy",
    response_model=UserOut,
    status_code=status.HTTP_200_OK,
    summary="Configurar obligatoriedad de 2FA o restablecer 2FA de un usuario",
)
def update_user_2fa_policy(
    user_id: int,
    payload: User2FAPolicyUpdate,
    request: Request,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> User:
    """Permite al administrador exigir 2FA o resetear un dispositivo TOTP perdido."""
    ip = get_client_ip(request)
    user = db.query(User).filter(User.id == user_id).first()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Usuario no encontrado.",
        )

    if payload.totp_required is not None:
        user.totp_required = payload.totp_required
        log_event(
            db,
            action="user.2fa_policy_changed",
            actor_id=current_user.id,
            target=f"user:{user.id}",
            ip_address=ip,
            details={"totp_required": payload.totp_required},
            commit=False,
        )

    if payload.reset_2fa:
        user.totp_secret = None
        user.totp_enabled = False
        user.token_version += 1

        db.query(TotpBackupCode).filter(TotpBackupCode.user_id == user.id).delete()
        db.query(RefreshToken).filter(
            RefreshToken.user_id == user.id,
            RefreshToken.revoked.is_(False),
        ).update({"revoked": True})

        log_event(
            db,
            action="user.2fa_reset",
            actor_id=current_user.id,
            target=f"user:{user.id}",
            ip_address=ip,
            details={"new_token_version": user.token_version},
            commit=False,
        )

    db.commit()
    db.refresh(user)
    return user


@router.post(
    "/{user_id}/offboard",
    response_model=OffboardResponse,
    status_code=status.HTTP_200_OK,
    summary="Offboarding Express: revocar cuenta, JWT, refresh tokens y tickets SSO en un clic",
)
def offboard_user(
    user_id: int,
    request: Request,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> OffboardResponse:
    """Ejecuta revocación atómica inmediata de todos los accesos de un colaborador."""
    if user_id == current_user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No puedes ejecutar offboarding sobre tu propia cuenta administrativa.",
        )

    user = db.query(User).filter(User.id == user_id).first()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Usuario no encontrado.",
        )

    now = utc_now()
    user.is_active = False
    user.token_version += 1

    refresh_tokens_revoked = (
        db.query(RefreshToken)
        .filter(RefreshToken.user_id == user.id, RefreshToken.revoked.is_(False))
        .update({"revoked": True})
    )
    sso_tickets_revoked = (
        db.query(SSOTicket)
        .filter(SSOTicket.user_id == user.id, SSOTicket.used.is_(False))
        .update({"used": True, "used_at": now})
    )

    log_event(
        db,
        action="user.offboarded",
        actor_id=current_user.id,
        target=f"user:{user.id}",
        ip_address=get_client_ip(request),
        details={
            "email": user.email,
            "new_token_version": user.token_version,
            "refresh_tokens_revoked": refresh_tokens_revoked,
            "sso_tickets_revoked": sso_tickets_revoked,
        },
        commit=False,
    )
    db.commit()

    return OffboardResponse(
        user_id=user.id,
        email=user.email,
        is_active=False,
        token_version=user.token_version,
        refresh_tokens_revoked=refresh_tokens_revoked,
        sso_tickets_revoked=sso_tickets_revoked,
        offboarded_at=now,
    )


@router.post(
    "/{user_id}/reactivate",
    response_model=UserOut,
    status_code=status.HTTP_200_OK,
    summary="Reactivar una cuenta de usuario previamente dada de baja",
)
def reactivate_user(
    user_id: int,
    request: Request,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> User:
    """Restaura `is_active=True` y registra el evento `user.reactivated`."""
    user = db.query(User).filter(User.id == user_id).first()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Usuario no encontrado.",
        )

    user.is_active = True
    log_event(
        db,
        action="user.reactivated",
        actor_id=current_user.id,
        target=f"user:{user.id}",
        ip_address=get_client_ip(request),
        details={"email": user.email},
        commit=False,
    )
    db.commit()
    db.refresh(user)
    return user
