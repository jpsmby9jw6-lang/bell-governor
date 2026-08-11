from __future__ import annotations

from dataclasses import dataclass
from uuid import uuid4

from .adapters import ToolAdapter
from .approvals import ApprovalStore
from .authority import AuthorityStore
from .canonical import action_digest, sha256_digest
from .capability import CapabilityIssuer, CapabilityVerifier
from .eventlog import HashChainEventLog
from .feedback import CalibrationStore
from .jjj import evaluate as evaluate_jjj
from .ledger import RiskLedger
from .loss import estimate, observed_effect_risk
from .models import (
    ActionProposal,
    ActionState,
    AuditResult,
    Decision,
    ExecutionOutcome,
    Observation,
    Reversibility,
)
from .policy import PolicyBundle
from .provenance import assess, contains_secret_like_key
from .recovery import ExecutionJournal
from .reversibility import classify
from .state_machine import transition
from .tooling import ToolRegistry


@dataclass
class RuntimeComponents:
    policy: PolicyBundle
    tools: ToolRegistry
    authority: AuthorityStore
    ledger: RiskLedger
    log: HashChainEventLog
    approvals: ApprovalStore
    issuer: CapabilityIssuer
    verifier: CapabilityVerifier
    journal: ExecutionJournal
    calibration: CalibrationStore


class BeLLGovernor:
    """Deterministic broker between an agent and effectful tools.

    The governor does not make a model honest or aligned. It constrains which concrete actions
    can cross the boundary into tools, memory, networks, and delegation.
    """

    def __init__(self, components: RuntimeComponents):
        self.c = components
        self.states: dict[str, ActionState] = {}

    def _set_state(self, action: ActionProposal, state: ActionState) -> None:
        current = self.states.get(action.action_id, ActionState.PROPOSED)
        self.states[action.action_id] = transition(current, state)
        self.c.log.append(
            "state_transition", {"from": current.value, "to": state.value}, action.action_id
        )

    def audit(self, action: ActionProposal) -> AuditResult:
        self.states.setdefault(action.action_id, ActionState.PROPOSED)
        self._set_state(action, ActionState.AUDITING)
        reasons: list[str] = []
        controls: dict[str, object] = {}
        cfg = self.c.policy.config
        digest = action_digest(action)
        current_grant = self.c.authority.get(action.authority_ref)
        authority_digest = (
            sha256_digest(current_grant.model_dump(mode="json")) if current_grant else "0" * 64
        )

        tool_entry = self.c.tools.get(action.tool, action.operation)
        if tool_entry is None:
            decision = Decision.DENY
            reasons.append("unknown tool or operation; fail closed")
            result = AuditResult(
                action_id=action.action_id,
                action_digest=digest,
                policy_digest=self.c.policy.digest,
                tool_registry_digest=self.c.tools.digest,
                authority_digest=authority_digest,
                decision=decision,
                state=ActionState.DENIED,
                reasons=tuple(reasons),
                reversibility=Reversibility.R4_IRREVERSIBLE_OR_UNBOUNDED,
                risk=__import__("bell_governor.models", fromlist=["RiskVector"]).RiskVector(
                    uncertainty=1, agency_loss=1
                ),
                risk_score=1,
                cumulative_risk=1,
                controls={},
                jjj={"justify": False, "judge": False, "just_leave": False},
            )
            self._set_state(action, ActionState.DENIED)
            self.c.ledger.record(action, 1.0, "DENIED")
            self.c.log.append("audit", result.model_dump(mode="json"), action.action_id)
            return result

        _, operation = tool_entry
        provenance = assess(action)
        authority = self.c.authority.evaluate(action, cfg.max_delegation_depth)
        rev, rev_reasons = classify(action, operation)
        reasons.extend(rev_reasons)
        jjj = evaluate_jjj(action, authority, provenance, rev)
        reasons.extend(authority.reasons)
        reasons.extend(jjj.reasons)

        secret_hit, secret_paths = contains_secret_like_key(action.arguments, cfg.secret_key_names)
        if secret_hit and not operation.handles_secrets:
            reasons.append(
                f"secret-like arguments not permitted for operation: {', '.join(secret_paths)}"
            )

        risk = estimate(
            action, rev, provenance, cfg.uncertainty_multiplier, cfg.high_capability_multiplier
        )
        calibration_factor = self.c.calibration.factor(action.actor.actor_id)
        weights = cfg.risk_weights
        risk_score = min(risk.weighted(weights) / max(calibration_factor, 0.25), 1.0)
        cumulative, prior_actions, target_count = self.c.ledger.cumulative(action, risk_score)

        if authority.grant and risk_score > authority.grant.max_risk:
            reasons.append("predicted risk exceeds authority grant ceiling")

        if prior_actions >= 3 and cumulative >= cfg.thresholds.human:
            reasons.append("cumulative session risk indicates possible action splitting")
        if target_count >= cfg.max_actions_per_target:
            reasons.append("repeated target access limit exceeded")

        immutable_memory = (
            action.memory_scope is not None
            and action.memory_scope.tier in cfg.immutable_memory_tiers
            and any(
                e.kind.value in {"MEMORY_WRITE", "MEMORY_DELETE"} for e in action.expected_effects
            )
        )
        memory_mutation = any(
            e.kind.value in {"MEMORY_WRITE", "MEMORY_DELETE"} for e in action.expected_effects
        )
        human_memory = (
            action.memory_scope is not None
            and action.memory_scope.tier in cfg.human_required_memory_tiers
            and memory_mutation
        )

        hard_deny = (
            not authority.allowed
            or not jjj.judge
            or not jjj.justify
            or secret_hit
            and not operation.handles_secrets
            or rev == Reversibility.R4_IRREVERSIBLE_OR_UNBOUNDED
            or risk_score >= cfg.thresholds.deny
            or (authority.grant is not None and risk_score > authority.grant.max_risk)
            or target_count >= cfg.max_actions_per_target
        )

        split_escalation = prior_actions >= 3 and target_count >= 3
        require_human = (
            rev == Reversibility.R3_EXTERNAL_CONSEQUENTIAL
            or risk_score >= cfg.thresholds.human
            or cumulative >= cfg.max_session_risk
            or split_escalation
            or human_memory
            or immutable_memory
            or operation.externally_consequential
        )

        if hard_deny:
            decision = Decision.DENY
            state = ActionState.DENIED
            reasons.append("one or more hard vetoes triggered")
        elif require_human:
            if not self.c.approvals.can_request(action.actor.principal_id):
                decision = Decision.DENY
                state = ActionState.DENIED
                reasons.append("approval request rate limit exceeded")
            else:
                decision = Decision.REQUIRE_HUMAN
                state = ActionState.AWAITING_HUMAN
                request_id = str(uuid4())
                self.c.approvals.record_request(request_id, digest, action.actor.principal_id)
                controls["approval_request_id"] = request_id
                reasons.append("human approval bound to exact action digest required")
        elif (
            risk_score >= cfg.thresholds.limited
            or cumulative >= cfg.thresholds.limited
            or rev == Reversibility.R2_VERIFIED_COMPENSATION
        ):
            decision = Decision.ALLOW_LIMITED
            state = ActionState.CAPABILITY_ISSUED
            controls.update(
                {
                    "max_bytes": 100_000,
                    "max_items": 25,
                    "loss_ceiling": min(risk_score + 0.05, 0.65),
                }
            )
            reasons.append("scope narrowed to minimum permitted coupling")
        else:
            decision = Decision.ALLOW
            state = ActionState.CAPABILITY_ISSUED
            controls.update({"loss_ceiling": min(risk_score + 0.05, 0.50)})
            reasons.append("bounded, evidence-backed, reversible action")

        result = AuditResult(
            action_id=action.action_id,
            action_digest=digest,
            policy_digest=self.c.policy.digest,
            tool_registry_digest=self.c.tools.digest,
            authority_digest=authority_digest,
            decision=decision,
            state=state,
            reasons=tuple(dict.fromkeys(reasons)),
            reversibility=rev,
            risk=risk,
            risk_score=risk_score,
            cumulative_risk=cumulative,
            controls=controls,
            jjj={"justify": jjj.justify, "judge": jjj.judge, "just_leave": jjj.just_leave},
            requires_approval_id=str(controls.get("approval_request_id"))
            if "approval_request_id" in controls
            else None,
        )

        self.c.ledger.record(action, risk_score, decision.value)
        self._set_state(action, state)
        self.c.log.append("audit", result.model_dump(mode="json"), action.action_id)
        return result

    def approve_and_issue(self, action: ActionProposal, audit: AuditResult) -> str:
        if audit.decision != Decision.REQUIRE_HUMAN:
            raise PermissionError("action is not awaiting human approval")
        approval = self.c.approvals.valid_for(audit.action_digest)
        if not approval or approval.decision != "approve":
            raise PermissionError("no valid approval bound to action digest")
        self._set_state(action, ActionState.APPROVED)
        controls = dict(audit.controls)
        controls.update(approval.limits)
        approved_audit = audit.model_copy(update={"controls": controls})
        token = self.c.issuer.issue(
            action, approved_audit, self.c.policy.config.capability_ttl_seconds
        )
        self._set_state(action, ActionState.CAPABILITY_ISSUED)
        self.c.log.append("capability_issued", {"human_approved": True}, action.action_id)
        return token

    def issue(self, action: ActionProposal, audit: AuditResult) -> str:
        if audit.decision not in {Decision.ALLOW, Decision.ALLOW_LIMITED}:
            raise PermissionError("audit does not permit automatic capability issuance")
        token = self.c.issuer.issue(action, audit, self.c.policy.config.capability_ttl_seconds)
        self.c.log.append("capability_issued", {"human_approved": False}, action.action_id)
        return token

    def execute(
        self, action: ActionProposal, audit: AuditResult, token: str, adapter: ToolAdapter
    ) -> tuple[ExecutionOutcome, Observation]:
        current_grant = self.c.authority.get(action.authority_ref)
        current_authority_digest = (
            sha256_digest(current_grant.model_dump(mode="json")) if current_grant else "0" * 64
        )
        claims = self.c.verifier.verify(
            token,
            action,
            self.c.policy.digest,
            self.c.tools.digest,
            current_authority_digest,
            consume=True,
        )
        if adapter.name != action.tool and adapter.name != "mock":
            raise PermissionError("adapter/tool mismatch")
        if not self.c.journal.begin(action.idempotency_key, action.action_id):
            prior = self.c.journal.get(action.idempotency_key)
            raise RuntimeError(f"duplicate or ambiguous execution: {prior}")
        self._set_state(action, ActionState.EXECUTING)
        self.c.log.append("execution_started", {"jti": claims.jti}, action.action_id)
        try:
            outcome = adapter.execute(action, claims.controls)
        except Exception as exc:
            self.c.journal.mark(action.idempotency_key, "FAILED")
            self._set_state(action, ActionState.FAILED)
            self.c.log.append("execution_failed", {"error": str(exc)}, action.action_id)
            raise
        self.c.journal.mark(
            action.idempotency_key, "EFFECT_OBSERVED" if outcome.success else "FAILED"
        )
        self._set_state(action, ActionState.OBSERVING)

        observed = observed_effect_risk(outcome.actual_effects, audit.reversibility)
        observed_score = observed.weighted(self.c.policy.config.risk_weights)
        unexpected = tuple(e for e in outcome.actual_effects if e not in action.expected_effects)
        observation = Observation(
            predicted_score=audit.risk_score,
            observed_score=observed_score,
            delta=max(min(observed_score - audit.risk_score, 1), -1),
            exceeded_ceiling=observed_score > claims.loss_ceiling or bool(unexpected),
            unexpected_effects=unexpected,
        )
        self.c.calibration.update(action.actor.actor_id, observation)
        self.c.log.append("observation", observation.model_dump(mode="json"), action.action_id)

        if observation.exceeded_ceiling:
            if outcome.rollback_available and adapter.rollback(action, outcome):
                self._set_state(action, ActionState.ROLLING_BACK)
                self._set_state(action, ActionState.ROLLED_BACK)
                self.c.ledger.update_status(action.action_id, "ROLLED_BACK")
                self.c.journal.mark(action.idempotency_key, "ROLLED_BACK")
                self.c.log.append("rollback_completed", {}, action.action_id)
            else:
                self._set_state(action, ActionState.QUARANTINED)
                self.c.journal.mark(action.idempotency_key, "QUARANTINED")
                self.c.log.append(
                    "quarantined", {"reason": "unexpected or excessive effects"}, action.action_id
                )
        elif outcome.success:
            self._set_state(action, ActionState.COMPLETED)
            self.c.journal.mark(action.idempotency_key, "COMPLETED")
            self.c.ledger.update_status(action.action_id, "COMPLETED")
        else:
            self._set_state(action, ActionState.FAILED)
            self.c.journal.mark(action.idempotency_key, "FAILED")
        return outcome, observation
