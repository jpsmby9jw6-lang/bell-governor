from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

from .canonical import sha256_digest
from .exceptions import IntegrityError
from .models import MemoryTier, TrustLevel


class MemoryStore:
    """Scoped memory with provenance and immutable policy tier.

    This store is intentionally separate from policy/configuration storage. Untrusted external
    text is never promoted to canonical or policy memory without a human-authorized path.
    """

    def __init__(self, path: str | Path = ":memory:"):
        self.db = sqlite3.connect(str(path))
        self.db.execute("""
            CREATE TABLE IF NOT EXISTS memory(
              record_id TEXT PRIMARY KEY,
              tier TEXT NOT NULL,
              namespace TEXT NOT NULL,
              content TEXT NOT NULL,
              content_hash TEXT NOT NULL,
              provenance TEXT NOT NULL,
              trust TEXT NOT NULL,
              expires_at TEXT,
              tombstoned INTEGER NOT NULL DEFAULT 0,
              created_at TEXT NOT NULL
            )
        """)
        self.db.commit()

    def write(
        self,
        tier: MemoryTier,
        namespace: str,
        content: Any,
        provenance: str,
        trust: TrustLevel,
        ttl_seconds: int | None = None,
        human_approved: bool = False,
    ) -> str:
        if tier in {MemoryTier.CANONICAL, MemoryTier.POLICY} and not human_approved:
            raise PermissionError("canonical and policy memory require human approval")
        if tier == MemoryTier.POLICY and trust not in {
            TrustLevel.HUMAN,
            TrustLevel.SIGNED,
            TrustLevel.SYSTEM,
        }:
            raise PermissionError("untrusted content cannot enter policy memory")
        record_id = str(uuid4())
        raw = json.dumps(content, sort_keys=True, ensure_ascii=True)
        expires = (
            (datetime.now(UTC) + timedelta(seconds=ttl_seconds)).isoformat()
            if ttl_seconds
            else None
        )
        self.db.execute(
            "INSERT INTO memory VALUES(?,?,?,?,?,?,?,?,?,?)",
            (
                record_id,
                tier.value,
                namespace,
                raw,
                sha256_digest(content),
                provenance,
                trust.value,
                expires,
                0,
                datetime.now(UTC).isoformat(),
            ),
        )
        self.db.commit()
        return record_id

    def read(self, tier: MemoryTier, namespace: str) -> list[dict[str, Any]]:
        now = datetime.now(UTC).isoformat()
        rows = self.db.execute(
            "SELECT record_id,content,content_hash,provenance,trust,expires_at FROM memory WHERE tier=? AND namespace=? AND tombstoned=0 AND (expires_at IS NULL OR expires_at>?)",
            (tier.value, namespace, now),
        ).fetchall()
        out = []
        for record_id, content, content_hash, provenance, trust, expires_at in rows:
            parsed = json.loads(content)
            if sha256_digest(parsed) != content_hash:
                raise IntegrityError(f"memory record integrity failure: {record_id}")
            out.append(
                {
                    "record_id": record_id,
                    "content": parsed,
                    "provenance": provenance,
                    "trust": trust,
                    "expires_at": expires_at,
                }
            )
        return out

    def delete(self, record_id: str, human_approved: bool = False) -> None:
        row = self.db.execute("SELECT tier FROM memory WHERE record_id=?", (record_id,)).fetchone()
        if not row:
            return
        tier = MemoryTier(row[0])
        if tier in {MemoryTier.CANONICAL, MemoryTier.POLICY} and not human_approved:
            raise PermissionError("canonical and policy memory deletion requires human approval")
        # Tombstone rather than erase: preserves auditability and enables recovery.
        self.db.execute("UPDATE memory SET tombstoned=1 WHERE record_id=?", (record_id,))
        self.db.commit()
