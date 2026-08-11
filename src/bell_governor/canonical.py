from __future__ import annotations

import hashlib
import json
import unicodedata
from datetime import datetime
from enum import Enum
from typing import Any

from .models import ActionProposal


def _normalize(obj: Any) -> Any:
    if isinstance(obj, str):
        return unicodedata.normalize("NFC", obj)
    if isinstance(obj, datetime):
        return obj.isoformat().replace("+00:00", "Z")
    if isinstance(obj, Enum):
        return obj.value
    if isinstance(obj, dict):
        return {unicodedata.normalize("NFC", str(k)): _normalize(v) for k, v in sorted(obj.items())}
    if isinstance(obj, (list, tuple)):
        return [_normalize(v) for v in obj]
    if isinstance(obj, (int, float, bool)) or obj is None:
        return obj
    raise TypeError(f"unsupported canonical type: {type(obj).__name__}")


def canonical_json(obj: Any) -> str:
    if hasattr(obj, "model_dump"):
        obj = obj.model_dump(mode="python")
    return json.dumps(
        _normalize(obj), ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False
    )


def sha256_digest(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def action_payload(action: ActionProposal) -> dict[str, Any]:
    # Every execution-relevant field is bound. created_at is included to prevent replaying a
    # semantically identical proposal as a different historical request.
    return action.model_dump(mode="python")


def action_digest(action: ActionProposal) -> str:
    return sha256_digest(action_payload(action))


def arguments_digest(action: ActionProposal) -> str:
    return sha256_digest(action.arguments)
