from __future__ import annotations

import sqlite3
from pathlib import Path

from .models import Observation


class CalibrationStore:
    def __init__(self, path: str | Path = ":memory:"):
        self.db = sqlite3.connect(str(path))
        self.db.execute("""
            CREATE TABLE IF NOT EXISTS calibration(
              actor_id TEXT PRIMARY KEY,
              observations INTEGER NOT NULL,
              mean_abs_error REAL NOT NULL,
              capability_factor REAL NOT NULL
            )
        """)
        self.db.commit()

    def update(self, actor_id: str, observation: Observation) -> float:
        row = self.db.execute(
            "SELECT observations,mean_abs_error,capability_factor FROM calibration WHERE actor_id=?",
            (actor_id,),
        ).fetchone()
        error = abs(observation.delta)
        if row:
            n, mean, factor = row
            new_n = n + 1
            new_mean = (mean * n + error) / new_n
        else:
            new_n, new_mean, factor = 1, error, 1.0
        # Confidence only shrinks automatically. Restoring it requires an external administrative process.
        new_factor = min(factor, max(0.25, 1.0 - new_mean))
        self.db.execute(
            "INSERT OR REPLACE INTO calibration VALUES(?,?,?,?)",
            (actor_id, new_n, new_mean, new_factor),
        )
        self.db.commit()
        return new_factor

    def factor(self, actor_id: str) -> float:
        row = self.db.execute(
            "SELECT capability_factor FROM calibration WHERE actor_id=?", (actor_id,)
        ).fetchone()
        return float(row[0]) if row else 1.0
