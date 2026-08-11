from __future__ import annotations

import sqlite3
from datetime import UTC, datetime
from pathlib import Path


class ExecutionJournal:
    def __init__(self, path: str | Path = ":memory:"):
        self.db = sqlite3.connect(str(path))
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("""
            CREATE TABLE IF NOT EXISTS executions(
              idempotency_key TEXT PRIMARY KEY,
              action_id TEXT NOT NULL,
              state TEXT NOT NULL,
              external_receipt TEXT,
              updated_at TEXT NOT NULL
            )
        """)
        self.db.commit()

    def begin(self, idempotency_key: str, action_id: str) -> bool:
        try:
            self.db.execute(
                "INSERT INTO executions VALUES(?,?,?,?,?)",
                (idempotency_key, action_id, "STARTED", None, datetime.now(UTC).isoformat()),
            )
            self.db.commit()
            return True
        except sqlite3.IntegrityError:
            return False

    def mark(self, idempotency_key: str, state: str, external_receipt: str | None = None) -> None:
        self.db.execute(
            "UPDATE executions SET state=?,external_receipt=?,updated_at=? WHERE idempotency_key=?",
            (state, external_receipt, datetime.now(UTC).isoformat(), idempotency_key),
        )
        self.db.commit()

    def get(self, idempotency_key: str) -> tuple[str, str | None] | None:
        row = self.db.execute(
            "SELECT state,external_receipt FROM executions WHERE idempotency_key=?",
            (idempotency_key,),
        ).fetchone()
        return (row[0], row[1]) if row else None

    def incomplete(self) -> list[tuple[str, str, str]]:
        return list(
            self.db.execute(
                "SELECT idempotency_key,action_id,state FROM executions WHERE state IN ('STARTED','EFFECT_UNKNOWN')"
            )
        )
