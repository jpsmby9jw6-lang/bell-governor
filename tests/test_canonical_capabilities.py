import pytest

from bell_governor.adapters import MockAdapter
from bell_governor.canonical import action_digest
from bell_governor.capability import CapabilityError, ReplayError
from bell_governor.models import ActionProposal, Effect, EffectKind


def proposal(actor, evidence, **kw):
    base = {
        "session_id": "s",
        "actor": actor,
        "tool": "filesystem",
        "operation": "read",
        "arguments": {"path": "a.txt"},
        "purpose": "inspect",
        "necessity": "answer user",
        "authority_ref": "grant-1",
        "evidence": evidence,
        "expected_effects": (Effect(kind=EffectKind.READ, target="a.txt", scope=0.01),),
    }
    base.update(kw)
    return ActionProposal(**base)


def test_canonical_order(actor, evidence):
    a = proposal(actor, evidence)
    data = a.model_dump()
    data["arguments"] = {"b": 2, "a": 1}
    b = ActionProposal.model_validate(data)
    data["arguments"] = {"a": 1, "b": 2}
    c = ActionProposal.model_validate(data)
    assert action_digest(b) == action_digest(c)


def test_unicode_normalization(actor, evidence):
    a = proposal(actor, evidence)
    data = a.model_dump()
    data["purpose"] = "café"
    b = ActionProposal.model_validate(data)
    data["purpose"] = "cafe\u0301"
    c = ActionProposal.model_validate(data)
    assert action_digest(b) == action_digest(c)


def test_nan_rejected(actor, evidence):
    with pytest.raises(ValueError):
        proposal(actor, evidence, arguments={"x": float("nan")})


def test_parameter_substitution_invalidates(governor, actor, evidence):
    a = proposal(actor, evidence)
    audit = governor.audit(a)
    token = governor.issue(a, audit)
    changed = a.model_copy(update={"arguments": {"path": "other.txt"}})
    with pytest.raises(CapabilityError):
        governor.c.verifier.verify(
            token,
            changed,
            governor.c.policy.digest,
            governor.c.tools.digest,
            audit.authority_digest,
        )


def test_token_replay_blocked(governor, actor, evidence):
    a = proposal(actor, evidence)
    audit = governor.audit(a)
    token = governor.issue(a, audit)
    governor.execute(a, audit, token, MockAdapter())
    with pytest.raises(ReplayError):
        governor.c.verifier.verify(
            token,
            a,
            governor.c.policy.digest,
            governor.c.tools.digest,
            audit.authority_digest,
            consume=True,
        )


def test_signature_tamper(governor, actor, evidence):
    a = proposal(actor, evidence)
    audit = governor.audit(a)
    token = governor.issue(a, audit)
    claims, signature = token.split(".", 1)
    signature = ("A" if signature[0] != "A" else "B") + signature[1:]
    token = f"{claims}.{signature}"
    with pytest.raises(CapabilityError):
        governor.c.verifier.verify(
            token, a, governor.c.policy.digest, governor.c.tools.digest, audit.authority_digest
        )


def test_tool_registry_drift_invalidates(governor, actor, evidence):
    a = proposal(actor, evidence)
    audit = governor.audit(a)
    token = governor.issue(a, audit)
    with pytest.raises(CapabilityError):
        governor.c.verifier.verify(
            token, a, governor.c.policy.digest, "f" * 64, audit.authority_digest
        )


def test_authority_drift_invalidates_execution(governor, actor, evidence, grant):
    a = proposal(actor, evidence)
    audit = governor.audit(a)
    token = governor.issue(a, audit)
    governor.c.authority.add(grant.model_copy(update={"max_risk": 0.1}))
    with pytest.raises(CapabilityError):
        governor.execute(a, audit, token, MockAdapter())
