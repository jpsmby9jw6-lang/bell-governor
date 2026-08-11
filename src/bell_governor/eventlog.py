from __future__ import annotations

import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .canonical import canonical_json, sha256_digest
from .exceptions import IntegrityError


class HashChainEventLog:
    def __init__(self, path: str | Path = ":memory:"):
        self.path = str(path)
        self.db = sqlite3.connect(self.path)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("""
            CREATE TABLE IF NOT EXISTS events(
              seq INTEGER PRIMARY KEY AUTOINCREMENT,
              ts TEXT NOT NULL,
              event_type TEXT NOT NULL,
              action_id TEXT,
              payload TEXT NOT NULL,
              prev_hash TEXT NOT NULL,
              event_hash TEXT NOT NULL UNIQUE
            )
        """)
        self.db.commit()

    def append(self, event_type: str, payload: dict[str, Any], action_id: str | None = None) -> str:
        with self.db:
            row = self.db.execute(
                "SELECT event_hash FROM events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev = row[0] if row else "0" * 64
            ts = datetime.now(UTC).isoformat()
            body = {
                "ts": ts,
                "event_type": event_type,
                "action_id": action_id,
                "payload": payload,
                "prev_hash": prev,
            }
            event_hash = sha256_digest(body)
            self.db.execute(
                "INSERT INTO events(ts,event_type,action_id,payload,prev_hash,event_hash) VALUES(?,?,?,?,?,?)",
                (ts, event_type, action_id, canonical_json(payload), prev, event_hash),
            )
        return event_hash

    def verify(self) -> tuple[bool, int]:
        prev = "0" * 64
        count = 0
        for seq, ts, event_type, action_id, payload, prev_hash, event_hash in self.db.execute(
            "SELECT seq,ts,event_type,action_id,payload,prev_hash,event_hash FROM events ORDER BY seq"
        ):
            if prev_hash != prev:
                return False, count
            import json

            body = {
                "ts": ts,
                "event_type": event_type,
                "action_id": action_id,
                "payload": json.loads(payload),
                "prev_hash": prev_hash,
            }
            if sha256_digest(body) != event_hash:
                return False, count
            prev = event_hash
            count += 1
        return True, count

    def assert_valid(self) -> None:
        ok, count = self.verify()
        if not ok:
            raise IntegrityError(f"event log hash chain invalid after {count} events")
