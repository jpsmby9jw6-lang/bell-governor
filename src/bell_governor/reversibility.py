from __future__ import annotations

from .models import ActionProposal, EffectKind, Reversibility
from .tooling import OperationManifest


def classify(
    action: ActionProposal, operation: OperationManifest
) -> tuple[Reversibility, tuple[str, ...]]:
    reasons: list[str] = []
    effects = {e.kind for e in action.expected_effects} | set(operation.effects)
    external = operation.externally_consequential or any(
        e.external for e in action.expected_effects
    )

    inherently_irreversible = bool(
        effects
        & {
            EffectKind.SEND,
            EffectKind.IDENTITY,
            EffectKind.POLICY_CHANGE,
            EffectKind.MODEL_CHANGE,
        }
    )
    destructive = bool(effects & {EffectKind.DELETE, EffectKind.MEMORY_DELETE})

    if effects <= {EffectKind.READ, EffectKind.MEMORY_READ} and not external:
        return Reversibility.R0_READ_ONLY, ("read-only effect set",)

    if inherently_irreversible:
        reasons.append("effect cannot be made truly reversible by a narrative rollback plan")
        return (
            Reversibility.R3_EXTERNAL_CONSEQUENTIAL
            if external
            else Reversibility.R4_IRREVERSIBLE_OR_UNBOUNDED,
            tuple(reasons),
        )

    if external:
        reasons.append("external consequence requires independent authorization")
        return Reversibility.R3_EXTERNAL_CONSEQUENTIAL, tuple(reasons)

    rollback = action.rollback
    if destructive:
        if (
            rollback
            and rollback.verified
            and rollback.mechanism in {"snapshot", "transaction"}
            and not rollback.compensation_only
        ):
            return Reversibility.R2_VERIFIED_COMPENSATION, (
                "destructive action has isolated tested restoration proof",
            )
        return Reversibility.R4_IRREVERSIBLE_OR_UNBOUNDED, (
            "destructive action lacks verified isolated restoration",
        )

    if rollback and rollback.verified:
        return Reversibility.R2_VERIFIED_COMPENSATION, (
            "verified rollback or compensating transaction",
        )

    if operation.default_reversibility == Reversibility.R0_READ_ONLY:
        return Reversibility.R0_READ_ONLY, ("manifest declares read-only",)
    if operation.default_reversibility == Reversibility.R1_LOCAL_REVERSIBLE:
        return Reversibility.R1_LOCAL_REVERSIBLE, ("local bounded change",)
    if operation.default_reversibility == Reversibility.R2_VERIFIED_COMPENSATION:
        return Reversibility.R4_IRREVERSIBLE_OR_UNBOUNDED, (
            "manifest requires rollback proof but none verified",
        )
    return operation.default_reversibility, ("manifest default classification",)
