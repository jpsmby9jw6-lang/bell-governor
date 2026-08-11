from __future__ import annotations

import base64
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .canonical import arguments_digest, canonical_json
from .exceptions import CapabilityError, ReplayError
from .models import ActionProposal, AuditResult, CapabilityClaims


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64d(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


class ReplayCache:
    def __init__(self, path: str | Path = ":memory:"):
        self.db = sqlite3.connect(str(path))
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS used_tokens(jti TEXT PRIMARY KEY, used_at TEXT NOT NULL)"
        )
        self.db.commit()

    def consume(self, jti: str) -> None:
        try:
            self.db.execute(
                "INSERT INTO used_tokens VALUES(?,?)", (jti, datetime.now(UTC).isoformat())
            )
            self.db.commit()
        except sqlite3.IntegrityError as exc:
            raise ReplayError("capability token already used") from exc


class CapabilityIssuer:
    def __init__(self, private_key: Ed25519PrivateKey | None = None):
        self.private_key = private_key or Ed25519PrivateKey.generate()

    def public_key_pem(self) -> bytes:
        return self.private_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def private_key_pem(self) -> bytes:
        return self.private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

    def issue(self, action: ActionProposal, audit: AuditResult, ttl_seconds: int) -> str:
        now = datetime.now(UTC)
        claims = CapabilityClaims(
            action_id=action.action_id,
            action_digest=audit.action_digest,
            arguments_digest=arguments_digest(action),
            policy_digest=audit.policy_digest,
            tool_registry_digest=audit.tool_registry_digest,
            authority_digest=audit.authority_digest,
            principal_id=action.actor.principal_id,
            actor_id=action.actor.actor_id,
            tool=action.tool,
            operation=action.operation,
            issued_at=now,
            expires_at=now + timedelta(seconds=ttl_seconds),
            loss_ceiling=max(
                audit.risk_score, float(audit.controls.get("loss_ceiling", audit.risk_score))
            ),
            controls=audit.controls,
        )
        raw = canonical_json(claims).encode("utf-8")
        sig = self.private_key.sign(raw)
        return f"{_b64e(raw)}.{_b64e(sig)}"


class CapabilityVerifier:
    def __init__(self, public_key_pem: bytes, replay_cache: ReplayCache | None = None):
        self.public_key = serialization.load_pem_public_key(public_key_pem)
        if not isinstance(self.public_key, Ed25519PublicKey):
            raise TypeError("expected Ed25519 public key")
        self.replay_cache = replay_cache or ReplayCache()

    def verify(
        self,
        token: str,
        action: ActionProposal,
        policy_digest: str,
        tool_registry_digest: str,
        authority_digest: str,
        consume: bool = False,
    ) -> CapabilityClaims:
        try:
            p, s = token.split(".", 1)
            raw, sig = _b64d(p), _b64d(s)
            self.public_key.verify(sig, raw)
            claims = CapabilityClaims.model_validate_json(raw)
        except Exception as exc:
            raise CapabilityError("invalid capability token") from exc
        now = datetime.now(UTC)
        if claims.expires_at <= now:
            raise CapabilityError("capability expired")
        if claims.action_id != action.action_id or claims.action_digest != __import__(
            "bell_governor.canonical", fromlist=["action_digest"]
        ).action_digest(action):
            raise CapabilityError("capability is not bound to this action")
        if claims.arguments_digest != arguments_digest(action):
            raise CapabilityError("action arguments changed after authorization")
        if claims.policy_digest != policy_digest:
            raise CapabilityError("policy changed after capability issuance")
        if claims.tool_registry_digest != tool_registry_digest:
            raise CapabilityError("tool manifest registry changed after capability issuance")
        if claims.authority_digest != authority_digest:
            raise CapabilityError("authority grant changed after capability issuance")
        if (
            claims.principal_id != action.actor.principal_id
            or claims.actor_id != action.actor.actor_id
        ):
            raise CapabilityError("actor identity mismatch")
        if claims.tool != action.tool or claims.operation != action.operation:
            raise CapabilityError("tool substitution detected")
        if consume and claims.single_use:
            self.replay_cache.consume(claims.jti)
        return claims
