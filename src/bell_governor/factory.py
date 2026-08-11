from __future__ import annotations

from pathlib import Path

from .approvals import ApprovalStore
from .authority import AuthorityStore
from .capability import CapabilityIssuer, CapabilityVerifier, ReplayCache
from .eventlog import HashChainEventLog
from .feedback import CalibrationStore
from .governor import BeLLGovernor, RuntimeComponents
from .ledger import RiskLedger
from .policy import PolicyBundle
from .recovery import ExecutionJournal
from .tooling import ToolRegistry


def build_governor(
    policy_path: str | Path,
    manifest_dir: str | Path,
    authority: AuthorityStore | None = None,
    state_dir: str | Path | None = None,
) -> BeLLGovernor:
    state = Path(state_dir) if state_dir else None
    if state:
        state.mkdir(parents=True, exist_ok=True)
    issuer = CapabilityIssuer()
    verifier = CapabilityVerifier(
        issuer.public_key_pem(), ReplayCache(state / "replay.db" if state else ":memory:")
    )
    policy = PolicyBundle.from_yaml(policy_path)
    components = RuntimeComponents(
        policy=policy,
        tools=ToolRegistry.from_yaml_dir(manifest_dir),
        authority=authority or AuthorityStore(),
        ledger=RiskLedger(state / "risk.db" if state else ":memory:"),
        log=HashChainEventLog(state / "events.db" if state else ":memory:"),
        approvals=ApprovalStore(
            state / "approvals.db" if state else ":memory:",
            policy.config.approval_rate_limit_per_hour,
        ),
        issuer=issuer,
        verifier=verifier,
        journal=ExecutionJournal(state / "journal.db" if state else ":memory:"),
        calibration=CalibrationStore(state / "calibration.db" if state else ":memory:"),
    )
    return BeLLGovernor(components)
