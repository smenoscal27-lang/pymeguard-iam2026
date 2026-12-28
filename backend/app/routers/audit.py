"""Router de Auditoría de solo lectura (Fase 4).

Decisiones de diseño e inmutabilidad:
- No existen endpoints PUT, PATCH ni DELETE sobre `audit_logs` para reforzar el
  principio de inmutabilidad en la capa API.
- Todas las rutas están restringidas a los roles `admin` y `auditor`.
"""

import csv
import io
import json
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy.orm import Session

from app.audit import verify_audit_chain
from app.database import get_db
from app.dependencies import require_roles
from app.models import AuditLog, User
from app.schemas import AuditLogOut, AuditVerifyResponse
from app.security import ensure_utc

router = APIRouter(prefix="/audit", tags=["Auditoría Inmutable"])


@router.get(
    "/logs",
    response_model=list[AuditLogOut],
    status_code=200,
    summary="Listar eventos de auditoría con filtros y paginación",
)
def list_audit_logs(
    action: str | None = Query(default=None, description="Filtrar por acción exacta o prefijo"),
    actor_id: int | None = Query(default=None, ge=1, description="Filtrar por ID del actor"),
    target: str | None = Query(default=None, description="Filtrar por objetivo"),
    date_from: datetime | None = Query(default=None, description="Fecha/hora inicial UTC (ISO 8601)"),
    date_to: datetime | None = Query(default=None, description="Fecha/hora final UTC (ISO 8601)"),
    skip: int = Query(default=0, ge=0, description="Desplazamiento de paginación"),
    limit: int = Query(default=50, ge=1, le=200, description="Límite de registros por página"),
    _current_user: User = Depends(require_roles("admin", "auditor")),
    db: Session = Depends(get_db),
) -> list[AuditLog]:
    """Devuelve registros de auditoría ordenados del más reciente al más antiguo."""
    query = db.query(AuditLog)

    if action is not None:
        query = query.filter(AuditLog.action == action.strip())
    if actor_id is not None:
        query = query.filter(AuditLog.actor_id == actor_id)
    if target is not None:
        query = query.filter(AuditLog.target == target.strip())
    if date_from is not None:
        query = query.filter(AuditLog.timestamp >= ensure_utc(date_from))
    if date_to is not None:
        query = query.filter(AuditLog.timestamp <= ensure_utc(date_to))

    return query.order_by(AuditLog.id.desc()).offset(skip).limit(limit).all()


@router.get(
    "/verify",
    response_model=AuditVerifyResponse,
    status_code=200,
    summary="Verificar la integridad criptográfica SHA-256 de toda la bitácora",
)
def verify_audit_logs_integrity(
    _current_user: User = Depends(require_roles("admin", "auditor")),
    db: Session = Depends(get_db),
) -> dict:
    """Recalcula la cadena SHA-256 registro por registro y detecta manipulaciones."""
    return verify_audit_chain(db)


@router.get(
    "/export",
    status_code=200,
    summary="Descargar evidencias de auditoría en formato CSV o JSON",
)
def export_audit_logs(
    format: Literal["csv", "json"] = Query(
        default="json", description="Formato de exportación: csv o json"
    ),
    _current_user: User = Depends(require_roles("admin", "auditor")),
    db: Session = Depends(get_db),
) -> Response:
    """Exporta todos los registros cronológicamente como archivo adjunto descargable."""
    records = db.query(AuditLog).order_by(AuditLog.id.asc()).all()

    if format == "csv":
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(
            [
                "id",
                "timestamp",
                "actor_id",
                "action",
                "target",
                "ip_address",
                "details",
                "prev_hash",
                "current_hash",
            ]
        )
        for row in records:
            writer.writerow(
                [
                    row.id,
                    ensure_utc(row.timestamp).isoformat(),
                    row.actor_id if row.actor_id is not None else "",
                    row.action,
                    row.target or "",
                    row.ip_address or "",
                    row.details or "",
                    row.prev_hash or "",
                    row.current_hash or "",
                ]
            )
        return Response(
            content=buffer.getvalue(),
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": 'attachment; filename="pymeguard_audit_logs.csv"'
            },
        )

    payload = [
        {
            "id": row.id,
            "timestamp": ensure_utc(row.timestamp).isoformat(),
            "actor_id": row.actor_id,
            "action": row.action,
            "target": row.target,
            "ip_address": row.ip_address,
            "details": row.details,
            "prev_hash": row.prev_hash,
            "current_hash": row.current_hash,
        }
        for row in records
    ]
    return Response(
        content=json.dumps(payload, indent=2, ensure_ascii=False),
        media_type="application/json; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="pymeguard_audit_logs.json"'
        },
    )
