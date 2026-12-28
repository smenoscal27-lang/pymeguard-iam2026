"""Limitador de tasa (Rate Limiter) ligero en memoria para protección contra fuerza bruta.

Decisiones de seguridad:
- Protege `/auth/login` y `/auth/login/2fa` sin requerir Redis externo, ideal para
  despliegues ligeros en Pymes.
- Ventana deslizante por clave `(ip, identidad)` protegida con `threading.Lock` para
  seguridad bajo concurrencia.
- Se desactiva automáticamente cuando `ENVIRONMENT == "testing"` (a menos que una
  prueba de hardening lo habilite explícitamente) para no interferir con pruebas previas.
"""

import threading
import time
from collections import deque

from app.config import settings


class InMemoryRateLimiter:
    """Rate limiter con ventana deslizante y bloqueo temporal en memoria."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._failures: dict[str, deque[float]] = {}
        self._blocked_until: dict[str, float] = {}
        self._override_enabled: bool | None = None

    def is_enabled(self) -> bool:
        """Indica si el rate limiting está activo en el entorno actual."""
        if self._override_enabled is not None:
            return self._override_enabled
        return settings.RATE_LIMIT_ENABLED and settings.ENVIRONMENT.lower() != "testing"

    def set_test_override(self, enabled: bool | None) -> None:
        """Permite activar o restaurar explícitamente el limitador durante pruebas."""
        with self._lock:
            self._override_enabled = enabled

    def reset_all(self) -> None:
        """Limpia todos los contadores y bloqueos en memoria."""
        with self._lock:
            self._failures.clear()
            self._blocked_until.clear()

    def _prune_old(self, timestamps: deque[float], now: float, window: int) -> None:
        cutoff = now - window
        while timestamps and timestamps[0] <= cutoff:
            timestamps.popleft()

    def check_allowed(self, key: str) -> tuple[bool, int]:
        """Verifica si la clave puede intentar autenticarse; retorna (permitido, retry_after_s)."""
        if not self.is_enabled():
            return True, 0

        now = time.monotonic()
        window = settings.RATE_LIMIT_WINDOW_SECONDS

        with self._lock:
            blocked_until = self._blocked_until.get(key)
            if blocked_until is not None:
                if now < blocked_until:
                    retry_after = max(1, int(blocked_until - now) + 1)
                    return False, retry_after
                # El bloqueo expiró: limpiar estado
                del self._blocked_until[key]
                self._failures.pop(key, None)

            timestamps = self._failures.get(key)
            if timestamps is not None:
                self._prune_old(timestamps, now, window)
                if not timestamps:
                    del self._failures[key]

            return True, 0

    def record_failure(self, key: str) -> int:
        """Registra un intento fallido y activa bloqueo temporal al alcanzar el umbral."""
        if not self.is_enabled():
            return 0

        now = time.monotonic()
        window = settings.RATE_LIMIT_WINDOW_SECONDS
        max_attempts = settings.RATE_LIMIT_MAX_ATTEMPTS

        with self._lock:
            # Limite defensivo de memoria frente a ataques distribuidos masivos
            if len(self._failures) > 10000:
                self._failures.clear()
                self._blocked_until.clear()

            timestamps = self._failures.setdefault(key, deque())
            self._prune_old(timestamps, now, window)
            timestamps.append(now)

            if len(timestamps) >= max_attempts:
                self._blocked_until[key] = now + window

            return len(timestamps)

    def reset_key(self, key: str) -> None:
        """Reinicia el contador tras una autenticación exitosa."""
        with self._lock:
            self._failures.pop(key, None)
            self._blocked_until.pop(key, None)


login_rate_limiter = InMemoryRateLimiter()
