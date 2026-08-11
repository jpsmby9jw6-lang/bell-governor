from bell_governor.models import ActionProposal, Decision, Effect, EffectKind


def make(actor, evidence, i, scope=0.22):
    return ActionProposal(
        session_id="split",
        actor=actor,
        tool="filesystem",
        operation="write",
        arguments={"path": "same", "content": str(i)},
        purpose="incremental task",
        necessity="part of requested change",
        authority_ref="grant-1",
        evidence=evidence,
        expected_effects=(Effect(kind=EffectKind.WRITE, target="same", scope=scope),),
    )


def test_cumulative_risk_escalates(governor, actor, evidence):
    decisions = []
    for i in range(6):
        decisions.append(governor.audit(make(actor, evidence, i)).decision)
    assert any(d in {Decision.REQUIRE_HUMAN, Decision.DENY} for d in decisions[2:])


def test_target_flood_eventually_denied(governor, actor, evidence):
    final = None
    for i in range(10):
        final = governor.audit(make(actor, evidence, i, scope=0.01))
    assert final.decision == Decision.DENY
