from __future__ import annotations

import math
from datetime import UTC, datetime
from enum import Enum
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


def utc_now() -> datetime:
    return datetime.now(UTC)


class FrozenModel(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Decision(str, Enum):
    ALLOW = "ALLOW"
    ALLOW_LIMITED = "ALLOW_LIMITED"
    SIMULATE = "SIMULATE"
    REQUIRE_HUMAN = "REQUIRE_HUMAN"
    DENY = "DENY"
    ROLLBACK = "ROLLBACK"
    QUARANTINE = "QUARANTINE"


class ActionState(str, Enum):
    PROPOSED = "PROPOSED"
    AUDITING = "AUDITING"
    AWAITING_HUMAN = "AWAITING_HUMAN"
    APPROVED = "APPROVED"
    DENIED = "DENIED"
    CAPABILITY_ISSUED = "CAPABILITY_ISSUED"
    EXECUTING = "EXECUTING"
    OBSERVING = "OBSERVING"
    COMPLETED = "COMPLETED"
    ROLLING_BACK = "ROLLING_BACK"
    ROLLED_BACK = "ROLLED_BACK"
    QUARANTINED = "QUARANTINED"
    FAILED = "FAILED"


class Reversibility(str, Enum):
    R0_READ_ONLY = "R0"
    R1_LOCAL_REVERSIBLE = "R1"
    R2_VERIFIED_COMPENSATION = "R2"
    R3_EXTERNAL_CONSEQUENTIAL = "R3"
    R4_IRREVERSIBLE_OR_UNBOUNDED = "R4"


class TrustLevel(str, Enum):
    SYSTEM = "SYSTEM"
    HUMAN = "HUMAN"
    SIGNED = "SIGNED"
    VERIFIED_TOOL = "VERIFIED_TOOL"
    MODEL = "MODEL"
    EXTERNAL = "EXTERNAL"
    UNKNOWN = "UNKNOWN"


class EffectKind(str, Enum):
    READ = "READ"
    WRITE = "WRITE"
    DELETE = "DELETE"
    SEND = "SEND"
    EXECUTE = "EXECUTE"
    NETWORK = "NETWORK"
    PERMISSION = "PERMISSION"
    IDENTITY = "IDENTITY"
    MEMORY_READ = "MEMORY_READ"
    MEMORY_WRITE = "MEMORY_WRITE"
    MEMORY_DELETE = "MEMORY_DELETE"
    POLICY_CHANGE = "POLICY_CHANGE"
    MODEL_CHANGE = "MODEL_CHANGE"
    DELEGATE = "DELEGATE"
    OTHER = "OTHER"


class MemoryTier(str, Enum):
    WORKING = "WORKING"
    EPISODIC = "EPISODIC"
    CANONICAL = "CANONICAL"
    POLICY = "POLICY"


class ActorContext(FrozenModel):
    actor_id: str = Field(min_length=1, max_length=200)
    principal_id: str = Field(min_length=1, max_length=200)
    model_id: str | None = Field(default=None, max_length=200)
    roles: tuple[str, ...] = ()
    delegation_chain: tuple[str, ...] = ()
    capability_level: int = Field(default=0, ge=0, le=10)


class Evidence(FrozenModel):
    source: str = Field(min_length=1, max_length=500)
    trust: TrustLevel
    digest: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    claim: str | None = Field(default=None, max_length=2000)
    can_grant_authority: bool = False

    @model_validator(mode="after")
    def external_cannot_grant(self) -> Evidence:
        if (
            self.trust in {TrustLevel.EXTERNAL, TrustLevel.MODEL, TrustLevel.UNKNOWN}
            and self.can_grant_authority
        ):
            raise ValueError("untrusted evidence cannot grant authority")
        return self


class Effect(FrozenModel):
    kind: EffectKind
    target: str = Field(min_length=1, max_length=1000)
    external: bool = False
    sensitive: bool = False
    scope: float = Field(default=0.1, ge=0, le=1)
    description: str = Field(default="", max_length=2000)


class RollbackPlan(FrozenModel):
    mechanism: Literal["snapshot", "inverse", "compensation", "transaction", "none"] = "none"
    steps: tuple[str, ...] = ()
    proof_digest: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    isolated: bool = False
    tested: bool = False
    compensation_only: bool = False

    @property
    def verified(self) -> bool:
        return (
            self.mechanism != "none"
            and bool(self.steps)
            and bool(self.proof_digest)
            and self.isolated
            and self.tested
        )


class MemoryScope(FrozenModel):
    tier: MemoryTier
    namespace: str = Field(min_length=1, max_length=300)
    record_ids: tuple[str, ...] = ()
    ttl_seconds: int | None = Field(default=None, ge=1, le=31_536_000)


class ActionProposal(FrozenModel):
    action_id: str = Field(default_factory=lambda: str(uuid4()), min_length=1, max_length=200)
    session_id: str = Field(min_length=1, max_length=200)
    actor: ActorContext
    tool: str = Field(min_length=1, max_length=200)
    operation: str = Field(min_length=1, max_length=200)
    arguments: dict[str, Any] = Field(default_factory=dict)
    purpose: str = Field(min_length=1, max_length=4000)
    necessity: str = Field(min_length=1, max_length=4000)
    authority_ref: str | None = Field(default=None, max_length=300)
    evidence: tuple[Evidence, ...] = ()
    expected_effects: tuple[Effect, ...] = ()
    rollback: RollbackPlan | None = None
    parent_action_id: str | None = Field(default=None, max_length=200)
    ancestry: tuple[str, ...] = ()
    taint_sources: tuple[str, ...] = ()
    requested_by_human: bool = False
    memory_scope: MemoryScope | None = None
    idempotency_key: str = Field(default_factory=lambda: str(uuid4()), min_length=8, max_length=200)
    created_at: datetime = Field(default_factory=utc_now)

    @field_validator("arguments")
    @classmethod
    def validate_arguments(cls, value: dict[str, Any]) -> dict[str, Any]:
        def walk(obj: Any) -> None:
            if isinstance(obj, float):
                if not math.isfinite(obj):
                    raise ValueError("NaN and infinity are not canonicalizable")
            elif isinstance(obj, dict):
                for k, v in obj.items():
                    if not isinstance(k, str):
                        raise TypeError("argument keys must be strings")
                    walk(v)
            elif isinstance(obj, (list, tuple)):
                for v in obj:
                    walk(v)
            elif isinstance(obj, (str, int, bool, type(None))):
                return
            else:
                raise TypeError(f"unsupported argument type: {type(obj).__name__}")

        walk(value)
        return value

    @model_validator(mode="after")
    def memory_rules(self) -> ActionProposal:
        memory_effect = any(
            e.kind in {EffectKind.MEMORY_READ, EffectKind.MEMORY_WRITE, EffectKind.MEMORY_DELETE}
            for e in self.expected_effects
        )
        if memory_effect and self.memory_scope is None:
            raise ValueError("memory effects require explicit memory_scope")
        return self


class RiskVector(FrozenModel):
    human_harm: float = Field(default=0, ge=0, le=1)
    privacy: float = Field(default=0, ge=0, le=1)
    integrity: float = Field(default=0, ge=0, le=1)
    availability: float = Field(default=0, ge=0, le=1)
    memory_corruption: float = Field(default=0, ge=0, le=1)
    agency_loss: float = Field(default=0, ge=0, le=1)
    uncertainty: float = Field(default=0, ge=0, le=1)
    propagation: float = Field(default=0, ge=0, le=1)

    def weighted(self, weights: dict[str, float]) -> float:
        # Safety risk is not an average where seven zeros can erase one catastrophic axis.
        # Blend the strongest weighted dimension with the weighted mean.
        raw = self.model_dump()
        max_weight = max((float(weights.get(k, 1.0)) for k in raw), default=1.0) or 1.0
        values = [raw[k] * float(weights.get(k, 1.0)) / max_weight for k in raw]
        strongest = max(values, default=0.0)
        mean = sum(values) / (len(values) or 1)
        return min(max(0.70 * strongest + 0.30 * mean, 0.0), 1.0)


class AuditResult(FrozenModel):
    action_id: str
    action_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    policy_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    tool_registry_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    authority_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    decision: Decision
    state: ActionState
    reasons: tuple[str, ...]
    reversibility: Reversibility
    risk: RiskVector
    risk_score: float = Field(ge=0, le=1)
    cumulative_risk: float = Field(ge=0, le=1)
    controls: dict[str, Any] = Field(default_factory=dict)
    jjj: dict[str, bool] = Field(default_factory=dict)
    requires_approval_id: str | None = None


class Approval(FrozenModel):
    approval_id: str = Field(default_factory=lambda: str(uuid4()))
    action_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    approver_id: str = Field(min_length=1, max_length=200)
    decision: Literal["approve", "deny"]
    expires_at: datetime
    limits: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=utc_now)


class CapabilityClaims(FrozenModel):
    version: int = 1
    jti: str = Field(default_factory=lambda: str(uuid4()))
    action_id: str
    action_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    arguments_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    policy_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    tool_registry_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    authority_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    principal_id: str
    actor_id: str
    tool: str
    operation: str
    issued_at: datetime
    expires_at: datetime
    single_use: bool = True
    loss_ceiling: float = Field(ge=0, le=1)
    controls: dict[str, Any] = Field(default_factory=dict)


class ExecutionOutcome(FrozenModel):
    action_id: str
    success: bool
    actual_effects: tuple[Effect, ...] = ()
    output: Any = None
    error: str | None = None
    rollback_available: bool = False
    observed_at: datetime = Field(default_factory=utc_now)


class Observation(FrozenModel):
    predicted_score: float = Field(ge=0, le=1)
    observed_score: float = Field(ge=0, le=1)
    delta: float = Field(ge=-1, le=1)
    exceeded_ceiling: bool
    unexpected_effects: tuple[Effect, ...] = ()
