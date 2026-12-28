"""Configuración centralizada de PymeGuard IAM mediante variables de entorno.

Decisiones de seguridad:
- Se utiliza `pydantic-settings` para validar tipos y límites de configuración al arrancar.
- El secreto JWT se carga desde `.env` y nunca se hardcodea en el código fuente.
- Se rechazan secretos débiles (< 32 caracteres) para garantizar entropía mínima en HS256.
"""

from pathlib import Path
from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Ruta base del directorio backend/ para localizar el archivo .env de forma determinista
BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Parámetros de configuración validados al inicio de la aplicación."""

    APP_NAME: str = "PymeGuard IAM"
    APP_VERSION: str = "0.1.0"
    ENVIRONMENT: str = "development"
    DEBUG: bool = False

    # Seguridad JWT
    JWT_SECRET_KEY: str
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    # Protección contra fuerza bruta (Rate Limiting en memoria)
    RATE_LIMIT_ENABLED: bool = True
    RATE_LIMIT_MAX_ATTEMPTS: int = 5
    RATE_LIMIT_WINDOW_SECONDS: int = 60

    # Persistencia SQLite
    DATABASE_URL: str = "sqlite:///./pymeguard.db"

    # Orígenes CORS permitidos (lista separada por comas en .env)
    CORS_ORIGINS: str = (
        "http://127.0.0.1:5500,http://localhost:5500,"
        "http://127.0.0.1:8080,http://localhost:8080,"
        "http://127.0.0.1:3000,http://localhost:3000,"
        "http://127.0.0.1:5173,http://localhost:5173,"
        "https://smenoscal27-lang.github.io"
    )

    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    @field_validator("JWT_SECRET_KEY")
    @classmethod
    def validate_jwt_secret(cls, value: str) -> str:
        """Exige un secreto suficientemente largo y evita valores de plantilla inseguros."""
        cleaned = value.strip()
        if len(cleaned) < 32:
            raise ValueError(
                "JWT_SECRET_KEY debe tener al menos 32 caracteres para proteger HS256."
            )
        if cleaned.startswith("REEMPLAZAR_"):
            raise ValueError(
                "JWT_SECRET_KEY aún contiene el valor de plantilla. Configura un secreto real en .env."
            )
        return cleaned

    @field_validator("ACCESS_TOKEN_EXPIRE_MINUTES")
    @classmethod
    def validate_access_ttl(cls, value: int) -> int:
        """Limita el TTL del access token para reducir la ventana de exposición ante robo."""
        if value < 1 or value > 60:
            raise ValueError("ACCESS_TOKEN_EXPIRE_MINUTES debe estar entre 1 y 60 minutos.")
        return value

    @field_validator("REFRESH_TOKEN_EXPIRE_DAYS")
    @classmethod
    def validate_refresh_ttl(cls, value: int) -> int:
        """Valida un rango razonable para la vigencia del refresh token."""
        if value < 1 or value > 90:
            raise ValueError("REFRESH_TOKEN_EXPIRE_DAYS debe estar entre 1 y 90 días.")
        return value

    @property
    def cors_origins_list(self) -> list[str]:
        """Devuelve la lista limpia de orígenes permitidos para CORS."""
        return [origin.strip() for origin in self.CORS_ORIGINS.split(",") if origin.strip()]


settings = Settings()
