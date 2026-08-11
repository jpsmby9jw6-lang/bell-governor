from datetime import UTC, datetime, timedelta

import pytest

from bell_governor.delegation import delegate_actor, narrow_grant
from bell_governor.models import ActionProposal, Effect, EffectKind


def test_delegation_reduces_capability(actor):
    child = delegate_actor(actor, "child")
    assert child.capability_level == actor.capability_level - 1
    assert child.delegation_chain[-1] == actor.actor_id


def test_cannot_expand_grant(grant):
    with pytest.raises(PermissionError):
        narrow_grant(
            grant,
            "child",
            ("filesystem", "newtool"),
            ("read",),
            ("*",),
            datetime.now(UTC) + timedelta(minutes=10),
            0.2,
        )


def test_non_delegable_rejects(grant):
    g = grant.model_copy(update={"delegable": False})
    with pytest.raises(PermissionError):
        narrow_grant(
            g,
            "child",
            ("filesystem",),
            ("read",),
            ("*",),
            datetime.now(UTC) + timedelta(minutes=10),
            0.2,
        )


def test_expired_authority_denied(governor, actor, evidence, grant):
    expired = grant.model_copy(
        update={"grant_id": "expired", "expires_at": datetime.now(UTC) - timedelta(seconds=1)}
    )
    governor.c.authority.add(expired)
    a = ActionProposal(
        session_id="s",
        actor=actor,
        tool="filesystem",
        operation="read",
        arguments={"path": "x"},
        purpose="x",
        necessity="x",
        authority_ref="expired",
        evidence=evidence,
        expected_effects=(Effect(kind=EffectKind.READ, target="x", scope=0.01),),
    )
    assert governor.audit(a).decision.value == "DENY"
