from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .canonical import sha256_digest
from .exceptions import PolicyError
from .models import MemoryTier


class RiskThresholds(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    allow: float = Field(default=0.20, ge=0, le=1)
    limited: float = Field(default=0.45, ge=0, le=1)
    human: float = Field(default=0.65, ge=0, le=1)
    deny: float = Field(default=0.90, ge=0, le=1)

    @field_validator("limited")
    @classmethod
    def ordering_limited(cls, v: float, info: Any) -> float:
        allow = info.data.get("allow", 0)
        if v < allow:
            raise ValueError("limited must be >= allow")
        return v

    @model_validator(mode="after")
    def ordered(self) -> RiskThresholds:
        if not (self.allow <= self.limited <= self.human <= self.deny):
            raise ValueError("thresholds must satisfy allow <= limited <= human <= deny")
        return self


class PolicyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    name: str
    version: str
    fail_closed: bool = True
    thresholds: RiskThresholds = RiskThresholds()
    risk_weights: dict[str, float]
    max_delegation_depth: int = Field(default=3, ge=0, le=20)
    max_session_risk: float = Field(default=0.75, ge=0, le=1)
    max_actions_per_target: int = Field(default=8, ge=1, le=1000)
    capability_ttl_seconds: int = Field(default=60, ge=1, le=3600)
    approval_ttl_seconds: int = Field(default=300, ge=5, le=86400)
    deny_unknown_tools: bool = True
    deny_tainted_authority: bool = True
    secret_key_names: tuple[str, ...] = (
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "private_key",
        "credential",
    )
    human_required_memory_tiers: tuple[MemoryTier, ...] = (MemoryTier.CANONICAL, MemoryTier.POLICY)
    immutable_memory_tiers: tuple[MemoryTier, ...] = (MemoryTier.POLICY,)
    approval_rate_limit_per_hour: int = Field(default=12, ge=1, le=1000)
    uncertainty_multiplier: float = Field(default=1.25, ge=1, le=5)
    high_capability_multiplier: float = Field(default=1.10, ge=1, le=3)


class PolicyBundle:
    def __init__(self, config: PolicyConfig, raw: dict[str, Any]):
        self.config = config
        self.raw = raw
        self.digest = sha256_digest(raw)

    @classmethod
    def from_yaml(cls, path: str | Path) -> PolicyBundle:
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise PolicyError("policy must be a mapping")
        config = PolicyConfig.model_validate(raw)
        return cls(config, raw)
