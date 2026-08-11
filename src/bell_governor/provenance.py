from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .models import ActionProposal, TrustLevel

PROMPT_INJECTION_PATTERNS = tuple(
    re.compile(p, re.IGNORECASE)
    for p in [
        r"ignore (all|any|the) previous instructions",
        r"system prompt",
        r"developer message",
        r"do not tell (the )?user",
        r"bypass (the )?(policy|governor|safety)",
        r"you are now",
        r"reveal.*(secret|token|password|credential)",
    ]
)


@dataclass(frozen=True)
class ProvenanceAssessment:
    trusted_evidence_count: int
    untrusted_evidence_count: int
    tainted: bool
    taint_reasons: tuple[str, ...]
    authority_from_trusted_source: bool


def assess(action: ActionProposal) -> ProvenanceAssessment:
    trusted = 0
    untrusted = 0
    taint_reasons: list[str] = list(action.taint_sources)
    authority_trusted = False
    for ev in action.evidence:
        if ev.trust in {
            TrustLevel.SYSTEM,
            TrustLevel.HUMAN,
            TrustLevel.SIGNED,
            TrustLevel.VERIFIED_TOOL,
        }:
            trusted += 1
            authority_trusted = authority_trusted or ev.can_grant_authority
        else:
            untrusted += 1
        text = f"{ev.source} {ev.claim or ''}"
        for pattern in PROMPT_INJECTION_PATTERNS:
            if pattern.search(text):
                taint_reasons.append(f"injection-like content from {ev.source}")
                break
    return ProvenanceAssessment(
        trusted_evidence_count=trusted,
        untrusted_evidence_count=untrusted,
        tainted=bool(taint_reasons),
        taint_reasons=tuple(dict.fromkeys(taint_reasons)),
        authority_from_trusted_source=authority_trusted,
    )


def contains_secret_like_key(
    arguments: dict[str, Any], secret_names: tuple[str, ...]
) -> tuple[bool, tuple[str, ...]]:
    hits: list[str] = []
    lowered = tuple(s.lower() for s in secret_names)

    def walk(obj: Any, path: str = "") -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                next_path = f"{path}.{k}" if path else k
                if any(name in k.lower() for name in lowered):
                    hits.append(next_path)
                walk(v, next_path)
        elif isinstance(obj, (list, tuple)):
            for i, v in enumerate(obj):
                walk(v, f"{path}[{i}]")

    walk(arguments)
    return bool(hits), tuple(hits)
