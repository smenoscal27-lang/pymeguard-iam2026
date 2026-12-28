"""Servicio de Bitácora de Auditoría Inmutable con cadena SHA-256 (Fase 4).

Decisiones de seguridad:
- Cada evento encadena su `prev_hash` con el `current_hash` del registro previo
  (iniciando en `GENESIS_HASH = '0'*64`), formando una cadena verificable contra
  alteraciones o borrados silenciosos en SQLite.
- El cálculo de hash usa JSON canónico ordenado (`sort_keys=True`, `separators=(',', ':')`)
  y marcas temporales normalizadas en UTC ISO 8601 para garantizar determinismo.
- Se sanitizan claves sensibles antes de persistir `details` para evitar fugas de
  contraseñas, hashes, secretos TOTP o tokens completos.
"""

import hashlib
import hmac
import json
from datetime import datetime, timezone
from typing import Any

from fastapi import Request
from sqlalchemy.orm import Session

from app.models import AuditLog, utc_now
from app.security import ensure_utc

GENESIS_HASH: str = "0" * 64

# Claves que jamás deben registrarse en texto claro dentro de audit_logs.details
_SENSITIVE_KEYS = {
    "password",
    "current_password",
    "new_password",
    "password_hash",
    "totp_secret",
    "secret",
    "backup_codes",
    "access_token",
    "refresh_token",
    "sso_token",
    "challenge_token",
    "setup_token",
}


def get_client_ip(request: Request | None) -> str | None:
    """Obtiene la IP del cliente desde la conexión TCP (sin confiar en cabeceras falsificables)."""
    if request is None or request.client is None:
        return None
    return request.client.host


def _sanitize_details(value: Any) -> Any:
    """Redacta recursivamente campos sensibles antes de serializar detalles de auditoría."""
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            if str(k).strip().lower() in _SENSITIVE_KEYS:
                sanitized[str(k)] = "[REDACTED]"
            else:
                sanitized[str(k)] = _sanitize_details(v)
        return sanitized
    if isinstance(value, list):
        return [_sanitize_details(item) for item in value]
    return value


def _canonicalize_details(details: dict[str, Any] | str | None) -> str | None:
    """Convierte detalles a JSON determinístico ordenado o texto limpio."""
    if details is None:
        return None
    if isinstance(details, str):
        return details
    sanitized = _sanitize_details(details)
    return json.dumps(
        sanitized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )


def compute_log_hash(
    prev_hash: str,
    timestamp_iso: str,
    actor_id: int | None,
    action: str,
    target: str | None,
    ip_address: str | None,
    details_canonical: str,
) -> str:
    """Calcula el digest SHA-256 determinístico de un registro de auditoría."""
    payload = {
        "prev_hash": prev_hash,
        "timestamp": timestamp_iso,
        "actor_id": actor_id,
        "action": action,
        "target": target,
        "ip_address": ip_address,
        "details": details_canonical,
    }
    serialized = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def log_event(
    db: Session,
    action: str,
    actor_id: int | None = None,
    target: str | None = None,
    ip_address: str | None = None,
    details: dict[str, Any] | str | None = None,
    commit: bool = False,
) -> AuditLog:
    """Registra un evento en `audit_logs` encadenado con el hash SHA-256 anterior."""
    last_entry = db.query(AuditLog).order_by(AuditLog.id.desc()).first()
    prev_hash = last_entry.current_hash if last_entry and last_entry.current_hash else GENESIS_HASH

    timestamp = utc_now()
    timestamp_iso = ensure_utc(timestamp).isoformat()
    details_stored = _canonicalize_details(details)
    details_canonical = details_stored if details_stored is not None else ""

    current_hash = compute_log_hash(
        prev_hash=prev_hash,
        timestamp_iso=timestamp_iso,
        actor_id=actor_id,
        action=action,
        target=target,
        ip_address=ip_address,
        details_canonical=details_canonical,
    )

    entry = AuditLog(
        timestamp=timestamp,
        actor_id=actor_id,
        action=action,
        target=target,
        ip_address=ip_address,
        details=details_stored,
        prev_hash=prev_hash,
        current_hash=current_hash,
    )
    db.add(entry)
    if commit:
        db.commit()
        db.refresh(entry)
    else:
        # Flush para que eventos consecutivos en una misma transacción encadenen el último hash
        db.flush()

    return entry


def verify_audit_chain(db: Session) -> dict[str, Any]:
    """Recorre todos los registros en orden ascendente y verifica la integridad SHA-256."""
    records = db.query(AuditLog).order_by(AuditLog.id.asc()).all()
    total_records = len(records)
    checked_at = datetime.now(timezone.utc).isoformat()

    expected_prev = GENESIS_HASH
    for row in records:
        if row.prev_hash != expected_prev:
            return {
                "valid": False,
                "total_records": total_records,
                "broken_at_id": row.id,
                "reason": "El prev_hash del registro no coincide con el hash del registro previo.",
                "checked_at": checked_at,
            }

        expected_hash = compute_log_hash(
            prev_hash=row.prev_hash,
            timestamp_iso=ensure_utc(row.timestamp).isoformat(),
            actor_id=row.actor_id,
            action=row.action,
            target=row.target,
            ip_address=row.ip_address,
            details_canonical=row.details if row.details is not None else "",
        )
        if not hmac.compare_digest(row.current_hash or "", expected_hash):
            return {
                "valid": False,
                "total_records": total_records,
                "broken_at_id": row.id,
                "reason": "El hash SHA-256 recalculado no coincide con current_hash.",
                "checked_at": checked_at,
            }

        expected_prev = row.current_hash

    return {
        "valid": True,
        "total_records": total_records,
        "broken_at_id": None,
        "reason": None,
        "checked_at": checked_at,
    }
