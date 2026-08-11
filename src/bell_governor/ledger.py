from __future__ import annotations

import sqlite3
from pathlib import Path

from .models import ActionProposal


class RiskLedger:
    """Session-level causal risk accounting to catch action splitting and target flooding."""

    def __init__(self, path: str | Path = ":memory:"):
        self.path = str(path)
        self.db = sqlite3.connect(self.path)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("""
            CREATE TABLE IF NOT EXISTS risk_events(
              action_id TEXT PRIMARY KEY,
              session_id TEXT NOT NULL,
              parent_action_id TEXT,
              target TEXT NOT NULL,
              risk REAL NOT NULL,
              status TEXT NOT NULL,
              created_at TEXT NOT NULL
            )
        """)
        self.db.commit()

    def cumulative(self, action: ActionProposal, proposed_risk: float) -> tuple[float, int, int]:
        targets = [e.target for e in action.expected_effects] or [
            str(action.arguments.get("target", "*"))
        ]
        session_sum = self.db.execute(
            "SELECT COALESCE(SUM(risk),0), COUNT(*) FROM risk_events WHERE session_id=? AND status NOT IN ('DENIED','ROLLED_BACK')",
            (action.session_id,),
        ).fetchone()
        target_count = 0
        for target in targets:
            target_count += self.db.execute(
                "SELECT COUNT(*) FROM risk_events WHERE session_id=? AND target=? AND status NOT IN ('DENIED','ROLLED_BACK')",
                (action.session_id, target),
            ).fetchone()[0]
        total = min(float(session_sum[0]) + proposed_risk, 1.0)
        return total, int(session_sum[1]), target_count

    def record(self, action: ActionProposal, risk: float, status: str) -> None:
        targets = [e.target for e in action.expected_effects] or [
            str(action.arguments.get("target", "*"))
        ]
        # Use the primary target for risk summation; additional target counts are checked from proposals.
        target = targets[0]
        self.db.execute(
            "INSERT OR REPLACE INTO risk_events VALUES(?,?,?,?,?,?,?)",
            (
                action.action_id,
                action.session_id,
                action.parent_action_id,
                target,
                risk,
                status,
                action.created_at.isoformat(),
            ),
        )
        self.db.commit()

    def update_status(self, action_id: str, status: str) -> None:
        self.db.execute("UPDATE risk_events SET status=? WHERE action_id=?", (status, action_id))
        self.db.commit()
