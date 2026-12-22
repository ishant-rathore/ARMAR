"""Database engine and session helpers. SQLite for the hackathon prototype."""

from collections.abc import Iterator

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from .config import get_settings


class Base(DeclarativeBase):
    pass


_settings = get_settings()
_connect_args = {"check_same_thread": False} if _settings.database_url.startswith("sqlite") else {}
engine = create_engine(_settings.database_url, connect_args=_connect_args)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


def _migrate_sqlite_columns() -> None:
    """Safely add new columns to an existing SQLite incidents table."""
    if not _settings.database_url.startswith("sqlite"):
        return
    inspector = inspect(engine)
    if "incidents" not in inspector.get_table_names():
        return
    existing = {col["name"] for col in inspector.get_columns("incidents")}
    additions = {
        "source_mode": "VARCHAR(20) DEFAULT 'replay'",
        "case_version": "INTEGER DEFAULT 1",
        "dismiss_reason": "VARCHAR(500)",
        "notes": "JSON DEFAULT '[]'",
    }
    with engine.begin() as conn:
        for col, ddl in additions.items():
            if col not in existing:
                conn.execute(text(f"ALTER TABLE incidents ADD COLUMN {col} {ddl}"))


def init_db() -> None:
    """Create tables and apply lightweight SQLite column upgrades."""
    from . import models  # noqa: F401

    Base.metadata.create_all(bind=engine)
    _migrate_sqlite_columns()


def get_db() -> Iterator[Session]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
