"""Owned SQLite context lifetime for first-party Core analytics services.

A sqlite3.Connection context manager commits or rolls back, but its
__exit__ DOES NOT close the handle. Explicit closure prevents a delayed
last-owner WAL checkpoint after a v9→v10 source freeze.

Only use for connections owned by one with-block; never wrap external
or long-lived shared connections or a supposedly frozen SQLite source.
"""
from __future__ import annotations

import sqlite3


class OwnedSQLiteConnection(sqlite3.Connection):
    """Retain SQLite transaction semantics; always retire the owned FD."""

    def __exit__(self, exc_type, exc_value, traceback):
        try:
            return super().__exit__(exc_type, exc_value, traceback)
        finally:
            self.close()
