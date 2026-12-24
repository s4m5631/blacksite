"""Application settings, loaded from environment variables (prefix BLACKSITE_) or a .env file.

Security notes:
* BLACKSITE_SECRET_KEY signs login tokens. It must be >= 32 characters. If it is not set, a random
  key is generated for this process only (tokens stop working on restart) and a warning is logged.
  With BLACKSITE_ENV=production a missing key is a startup error.
* Registration is closed once the first operator exists, unless BLACKSITE_ALLOW_REGISTRATION=true.
"""
import logging
import secrets
from pathlib import Path

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

log = logging.getLogger("blacksite")
_WEAK_KEYS = {"change-me-in-production", "changeme", "secret", "replace-with-output-of-openssl-rand-hex-32"}


def _default_db_url() -> str:
    # One fixed location so the API and the CLI always share a database, whatever the working directory.
    return f"sqlite:///{Path.home() / '.blacksite' / 'blacksite.db'}"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="BLACKSITE_", env_file=".env", extra="ignore")

    env: str = "development"              # "production" makes missing secrets a hard error
    database_url: str = _default_db_url()  # Docker Compose overrides this with PostgreSQL
    secret_key: str = ""
    access_token_minutes: int = 60
    allow_registration: bool = False       # first operator can always register; later ones need this
    cors_origins: str = "http://localhost:5173"  # comma-separated
    login_max_failures: int = 5            # per (client, username) within the lockout window
    login_lockout_seconds: int = 900
    # Safety defaults copied into each new workspace
    default_max_rps: float = 2.0
    default_timeout_seconds: int = 10
    min_ipv4_prefix: int = 24              # refuse CIDR scopes broader than /24 (256 hosts)

    @model_validator(mode="after")
    def _check_secret(self):
        key = self.secret_key
        if not key:
            if self.env == "production":
                raise ValueError("BLACKSITE_SECRET_KEY must be set when BLACKSITE_ENV=production")
            self.secret_key = secrets.token_urlsafe(48)
            log.warning("BLACKSITE_SECRET_KEY not set: using a random key for this process only. "
                        "Logins will be invalidated on restart.")
        elif len(key) < 32 or key.lower() in _WEAK_KEYS:
            raise ValueError("BLACKSITE_SECRET_KEY is too short or a known placeholder (need >= 32 random characters; "
                             "generate one with: openssl rand -hex 32)")
        return self


settings = Settings()
