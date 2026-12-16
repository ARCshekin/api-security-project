import os
from dataclasses import dataclass
from functools import lru_cache


@dataclass(frozen=True)
class Settings:
    database_url: str
    jwt_secret: str
    extension_modules: tuple[str, ...]


@lru_cache
def get_settings() -> Settings:
    modules = tuple(
        x.strip() for x in os.getenv("MALWARAZON_EXTENSION_MODULES", "").split(",") if x.strip()
    )
    return Settings(
        database_url=os.getenv(
            "DATABASE_URL", "postgresql+psycopg://malwarazon:malwarazon@localhost:5432/malwarazon"
        ),
        jwt_secret=os.getenv("JWT_SECRET", "development-only-secret"),
        extension_modules=modules,
    )
