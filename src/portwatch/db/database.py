"""SQLAlchemy engine and session management.

Supports SQLite (local default) and PostgreSQL (via PORTWATCH_DATABASE_URL env var).
"""
from __future__ import annotations

import os
from typing import Generator

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from ..paths import get_runtime_dir

BASE_DIR = get_runtime_dir()
DEFAULT_DB_PATH = BASE_DIR / "portwatch.db"

DEFAULT_SQLITE_URL = f"sqlite:///{DEFAULT_DB_PATH}"
DATABASE_URL = os.environ.get("PORTWATCH_DATABASE_URL", DEFAULT_SQLITE_URL)

# Configure SQLite specifically for multi-threaded / concurrent access
connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}

engine = create_engine(
    DATABASE_URL,
    connect_args=connect_args,
    echo=False,
    future=True,
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


class Base(DeclarativeBase):
    pass


def _ensure_missing_columns() -> None:
    """Idempotently add new columns to existing SQLite/SQL tables on upgrade."""
    inspector = inspect(engine)
    dialect = engine.dialect.name
    for table in Base.metadata.sorted_tables:
        if not inspector.has_table(table.name):
            continue
        existing = {col["name"] for col in inspector.get_columns(table.name)}
        with engine.begin() as conn:
            for col in table.columns:
                if col.name in existing:
                    continue
                col_type = col.type.compile(dialect=engine.dialect)
                default_clause = ""
                if col.nullable is False:
                    if str(col_type).upper().startswith(("BOOL", "INT")):
                        default_clause = " NOT NULL DEFAULT 0"
                    else:
                        default_clause = " NOT NULL DEFAULT ''"
                if dialect == "sqlite":
                    conn.execute(text(f'ALTER TABLE "{table.name}" ADD COLUMN "{col.name}" {col_type}{default_clause}'))
                else:
                    conn.execute(text(f'ALTER TABLE {table.name} ADD COLUMN {col.name} {col_type}{default_clause}'))


def init_db() -> None:
    """Create all tables in the configured database."""
    Base.metadata.create_all(bind=engine)
    _ensure_missing_columns()


def get_db() -> Generator[Session, None, None]:
    """Dependency / generator yielding an isolated database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
