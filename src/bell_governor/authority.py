from __future__ import annotations

from datetime import UTC, datetime
from fnmatch import fnmatch
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from .models import ActionProposal


class AuthorityGrant(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    grant_id: str
    principal_id: str
    tools: tuple[str, ...]
    operations: tuple[str, ...]
    targets: tuple[str, ...] = ("*",)
    expires_at: datetime
    delegable: bool = False
    max_delegation_depth: int = Field(default=0, ge=0, le=20)
    max_risk: float = Field(default=0.5, ge=0, le=1)
    issued_by: str = "human"
    metadata: dict[str, Any] = {}


class AuthorityDecision(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    allowed: bool
    reasons: tuple[str, ...]
    grant: AuthorityGrant | None = None


class AuthorityStore:
    def __init__(self, grants: list[AuthorityGrant] | None = None):
        self._grants = {g.grant_id: g for g in grants or []}

    def add(self, grant: AuthorityGrant) -> None:
        self._grants[grant.grant_id] = grant

    def get(self, grant_id: str | None) -> AuthorityGrant | None:
        return self._grants.get(grant_id or "")

    def evaluate(self, action: ActionProposal, max_delegation_depth: int) -> AuthorityDecision:
        reasons: list[str] = []
        grant = self.get(action.authority_ref)
        if grant is None:
            return AuthorityDecision(allowed=False, reasons=("no valid authority grant",))
        now = datetime.now(UTC)
        if grant.expires_at <= now:
            reasons.append("authority grant expired")
        if grant.principal_id != action.actor.principal_id:
            reasons.append("principal does not match grant")
        if action.tool not in grant.tools and "*" not in grant.tools:
            reasons.append("tool outside granted authority")
        if action.operation not in grant.operations and "*" not in grant.operations:
            reasons.append("operation outside granted authority")
        if len(action.actor.delegation_chain) > min(
            max_delegation_depth, grant.max_delegation_depth
        ):
            reasons.append("delegation depth exceeded")
        if action.actor.delegation_chain and not grant.delegable:
            reasons.append("grant is not delegable")
        targets = [effect.target for effect in action.expected_effects] or [
            str(action.arguments.get("target", "*"))
        ]
        for target in targets:
            if not any(fnmatch(target, pattern) for pattern in grant.targets):
                reasons.append(f"target outside grant: {target}")
        return AuthorityDecision(allowed=not reasons, reasons=tuple(reasons), grant=grant)
