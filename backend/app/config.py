from functools import lru_cache
from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    APP_NAME: str = "DNS Security Analysis and Misconfiguration Detection System"
    APP_ENV: str = "development"
    SECRET_KEY: str = "dev-dns-shield-local-secret-key-9f4c2a8b1e7d6c3a5b0f9e2d4c6a8b1e"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 1440
    DATABASE_URL: str = "sqlite:///./dns_security.db"
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"
    DNS_TIMEOUT_SECONDS: float = 4.0
    DNS_LIFETIME_SECONDS: float = 8.0
    DNS_NAMESERVERS: str = "1.1.1.1,8.8.8.8"
    RATE_LIMIT_SCANS_PER_MINUTE: int = 15
    RATE_LIMIT_AUTH_PER_MINUTE: int = 30

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    @property
    def cors_origins_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

    @property
    def dns_nameservers_list(self) -> List[str]:
        return [ns.strip() for ns in self.DNS_NAMESERVERS.split(",") if ns.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
