from collections.abc import Generator

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.pool import StaticPool

from malwarazon.config import get_settings


class Base(DeclarativeBase):
    pass


database_url = get_settings().database_url
options: dict = {"pool_pre_ping": True}
if database_url.startswith("sqlite"):
    options.update(connect_args={"check_same_thread": False}, poolclass=StaticPool)
engine = create_engine(database_url, **options)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def get_db() -> Generator[Session, None, None]:
    with SessionLocal() as session:
        yield session
