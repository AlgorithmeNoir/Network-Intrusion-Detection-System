"""SQLite connection lifecycle and schema initialization."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any


SCHEMA_PATH = Path(__file__).with_name("schema.sql")


class Database:
    """Own a SQLite connection and apply the project schema."""

    def __init__(self, database_path: str | Path) -> None:
        self.database_path = str(database_path)
        self.connection = sqlite3.connect(self.database_path)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA foreign_keys = ON")
        self.connection.execute("PRAGMA busy_timeout = 5000")
        self.connection.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))

    def __enter__(self) -> Database:
        return self

    def __exit__(
        self, exc_type: Any, exc_value: Any, traceback: Any
    ) -> bool:
        del exc_value, traceback
        try:
            if exc_type is None:
                self.commit()
            else:
                self.connection.rollback()
        finally:
            self.connection.close()
        return False

    def commit(self) -> None:
        self.connection.commit()
