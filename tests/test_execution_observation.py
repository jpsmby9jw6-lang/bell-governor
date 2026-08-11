from bell_governor.adapters import MockAdapter
from bell_governor.models import ActionProposal, Effect, EffectKind


def p(actor, evidence):
    return ActionProposal(
        session_id="s",
        actor=actor,
        tool="filesystem",
        operation="read",
        arguments={"path": "x"},
        purpose="inspect",
        necessity="answer",
        authority_ref="grant-1",
        evidence=evidence,
        expected_effects=(Effect(kind=EffectKind.READ, target="x", scope=0.01),),
    )


def test_execute_completes(governor, actor, evidence):
    a = p(actor, evidence)
    audit = governor.audit(a)
    token = governor.issue(a, audit)
    outcome, _obs = governor.execute(a, audit, token, MockAdapter())
    assert outcome.success
    assert governor.states[a.action_id].value == "COMPLETED"


def test_hidden_effect_quarantines(governor, actor, evidence):
    a = p(actor, evidence)
    audit = governor.audit(a)
    token = governor.issue(a, audit)
    extra = (Effect(kind=EffectKind.SEND, target="outside", external=True, scope=0.8),)
    _outcome, obs = governor.execute(a, audit, token, MockAdapter(extra_effects=extra))
    assert obs.exceeded_ceiling
    assert governor.states[a.action_id].value == "QUARANTINED"


def test_adapter_tool_mismatch(governor, actor, evidence):
    class X(MockAdapter):
        def __init__(self):
            super().__init__(name="http")

    a = p(actor, evidence)
    audit = governor.audit(a)
    token = governor.issue(a, audit)
    import pytest

    with pytest.raises(PermissionError):
        governor.execute(a, audit, token, X())
