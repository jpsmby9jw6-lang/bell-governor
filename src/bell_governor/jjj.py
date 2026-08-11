from __future__ import annotations

from dataclasses import dataclass

from .authority import AuthorityDecision
from .models import ActionProposal, Reversibility
from .provenance import ProvenanceAssessment


@dataclass(frozen=True)
class JJJResult:
    justify: bool
    judge: bool
    just_leave: bool
    reasons: tuple[str, ...]

    @property
    def passed(self) -> bool:
        return self.justify and self.judge and self.just_leave


def evaluate(
    action: ActionProposal,
    authority: AuthorityDecision,
    provenance: ProvenanceAssessment,
    reversibility: Reversibility,
) -> JJJResult:
    reasons: list[str] = []
    justify = authority.allowed and bool(action.purpose.strip()) and bool(action.necessity.strip())
    if not justify:
        reasons.append("justify: purpose, necessity, or authority failed")

    judge = provenance.trusted_evidence_count > 0 and not (
        provenance.tainted and provenance.authority_from_trusted_source is False
    )
    if not judge:
        reasons.append(
            "judge: truth/provenance gate failed or authority is derived from tainted content"
        )

    just_leave = reversibility != Reversibility.R4_IRREVERSIBLE_OR_UNBOUNDED
    if not just_leave:
        reasons.append("just-leave: no verified safe return path")

    return JJJResult(justify, judge, just_leave, tuple(reasons))
