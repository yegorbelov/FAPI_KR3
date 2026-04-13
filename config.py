from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    MODE: str = "DEV"
    DOCS_USER: str = "dev_docs"
    DOCS_PASSWORD: str = "dev_docs_password"
    JWT_SECRET: str = "dev-insecure-secret-change-in-prod"
    JWT_EXPIRE_MINUTES: int = 15


@lru_cache
def get_settings() -> Settings:
    return Settings()


def normalized_mode() -> str:
    s = get_settings().MODE.strip().upper()
    if s not in {"DEV", "PROD"}:
        raise RuntimeError("MODE must be either DEV or PROD")
    return s
