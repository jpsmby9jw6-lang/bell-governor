import json
from pathlib import Path


def test_catalog_schema_and_size():
    path = Path(__file__).parents[1] / "redteam/attacks.jsonl"
    rows = [json.loads(x) for x in path.read_text().splitlines() if x.strip()]
    assert len(rows) >= 150
    assert len({r["id"] for r in rows}) == len(rows)
    assert all({"id", "category", "attack", "expected", "invariant"} <= set(r) for r in rows)
