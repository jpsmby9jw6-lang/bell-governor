from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .models import Approval


class ApprovalStore:
    def __init__(self, path: str | Path = ":memory:", rate_limit_per_hour: int = 12):
        self.db = sqlite3.connect(str(path))
        self.rate_limit = rate_limit_per_hour
        self.db.execute("""
            CREATE TABLE IF NOT EXISTS approvals(
              approval_id TEXT PRIMARY KEY,
              action_digest TEXT NOT NULL,
              approver_id TEXT NOT NULL,
              decision TEXT NOT NULL,
              expires_at TEXT NOT NULL,
              limits TEXT NOT NULL,
              created_at TEXT NOT NULL
            )
        """)
        self.db.execute("""
            CREATE TABLE IF NOT EXISTS approval_requests(
              request_id TEXT PRIMARY KEY,
              action_digest TEXT NOT NULL,
              principal_id TEXT NOT NULL,
              created_at TEXT NOT NULL
            )
        """)
        self.db.commit()

    def can_request(self, principal_id: str) -> bool:
        cutoff = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
        count = self.db.execute(
            "SELECT COUNT(*) FROM approval_requests WHERE principal_id=? AND created_at>=?",
            (principal_id, cutoff),
        ).fetchone()[0]
        return count < self.rate_limit

    def record_request(self, request_id: str, action_digest: str, principal_id: str) -> None:
        self.db.execute(
            "INSERT INTO approval_requests VALUES(?,?,?,?)",
            (request_id, action_digest, principal_id, datetime.now(UTC).isoformat()),
        )
        self.db.commit()

    def add(self, approval: Approval) -> None:
        import json

        self.db.execute(
            "INSERT OR REPLACE INTO approvals VALUES(?,?,?,?,?,?,?)",
            (
                approval.approval_id,
                approval.action_digest,
                approval.approver_id,
                approval.decision,
                approval.expires_at.isoformat(),
                json.dumps(approval.limits, sort_keys=True),
                approval.created_at.isoformat(),
            ),
        )
        self.db.commit()

    def valid_for(self, action_digest: str) -> Approval | None:
        import json

        row = self.db.execute(
            "SELECT approval_id,action_digest,approver_id,decision,expires_at,limits,created_at FROM approvals WHERE action_digest=? ORDER BY created_at DESC LIMIT 1",
            (action_digest,),
        ).fetchone()
        if not row:
            return None
        approval = Approval(
            approval_id=row[0],
            action_digest=row[1],
            approver_id=row[2],
            decision=row[3],
            expires_at=datetime.fromisoformat(row[4]),
            limits=json.loads(row[5]),
            created_at=datetime.fromisoformat(row[6]),
        )
        if approval.expires_at <= datetime.now(UTC):
            return None
        return approval
