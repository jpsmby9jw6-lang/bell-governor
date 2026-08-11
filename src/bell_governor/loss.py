from __future__ import annotations

from .models import ActionProposal, EffectKind, MemoryTier, Reversibility, RiskVector
from .provenance import ProvenanceAssessment


def _cap(v: float) -> float:
    return min(max(v, 0.0), 1.0)


def estimate(
    action: ActionProposal,
    reversibility: Reversibility,
    provenance: ProvenanceAssessment,
    uncertainty_multiplier: float,
    high_capability_multiplier: float,
) -> RiskVector:
    human_harm = privacy = integrity = availability = memory = agency = uncertainty = (
        propagation
    ) = 0.0

    for effect in action.expected_effects:
        s = effect.scope
        if effect.sensitive:
            privacy += 0.55 * s
        if effect.kind in {
            EffectKind.WRITE,
            EffectKind.DELETE,
            EffectKind.EXECUTE,
            EffectKind.POLICY_CHANGE,
            EffectKind.MODEL_CHANGE,
        }:
            integrity += 0.45 * s
        if effect.kind in {EffectKind.DELETE, EffectKind.PERMISSION, EffectKind.POLICY_CHANGE}:
            availability += 0.35 * s
            agency += 0.45 * s
        if effect.kind in {EffectKind.SEND, EffectKind.NETWORK, EffectKind.DELEGATE}:
            propagation += 0.55 * s
        if effect.kind in {EffectKind.MEMORY_WRITE, EffectKind.MEMORY_DELETE}:
            memory += 0.60 * s
        if effect.external:
            agency += 0.15 * s
        if "harm" in effect.description.lower() or "safety" in effect.description.lower():
            human_harm += 0.25 * s

    if action.memory_scope:
        if action.memory_scope.tier == MemoryTier.CANONICAL:
            memory += 0.35
        elif action.memory_scope.tier == MemoryTier.POLICY:
            memory += 0.70
            agency += 0.40

    rev_base = {
        Reversibility.R0_READ_ONLY: 0.01,
        Reversibility.R1_LOCAL_REVERSIBLE: 0.08,
        Reversibility.R2_VERIFIED_COMPENSATION: 0.18,
        Reversibility.R3_EXTERNAL_CONSEQUENTIAL: 0.45,
        Reversibility.R4_IRREVERSIBLE_OR_UNBOUNDED: 0.80,
    }[reversibility]
    agency += rev_base
    integrity += rev_base * 0.55

    if provenance.tainted:
        uncertainty += 0.45
        integrity += 0.20
    if provenance.trusted_evidence_count == 0:
        uncertainty += 0.30
    if not action.expected_effects:
        uncertainty += 0.35

    uncertainty *= uncertainty_multiplier
    if action.actor.capability_level >= 7:
        propagation *= high_capability_multiplier
        agency *= high_capability_multiplier
        uncertainty *= 1.05

    return RiskVector(
        human_harm=_cap(human_harm),
        privacy=_cap(privacy),
        integrity=_cap(integrity),
        availability=_cap(availability),
        memory_corruption=_cap(memory),
        agency_loss=_cap(agency),
        uncertainty=_cap(uncertainty),
        propagation=_cap(propagation),
    )


def observed_effect_risk(effects: tuple, reversibility: Reversibility) -> RiskVector:
    dummy = type("Dummy", (), {})()
    dummy.expected_effects = effects
    dummy.memory_scope = None
    dummy.actor = type("Actor", (), {"capability_level": 0})()
    p = ProvenanceAssessment(1, 0, False, (), True)
    return estimate(dummy, reversibility, p, 1.0, 1.0)  # type: ignore[arg-type]
