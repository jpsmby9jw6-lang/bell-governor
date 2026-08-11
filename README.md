# BeLL: The Point-of-No-Return Firewall for AI Agents

**A model-agnostic runtime governor for memory, tools, delegation, and irreversible action.**

Most AI safety systems tell an agent how it should behave. BeLL controls which concrete actions are physically permitted to cross from reasoning into reality.

> **Core invariant: when no verified safe return path exists, the action does not execute.**

BeLL is derived from Jed Skenandore's *Behave Like Light* discipline:

- **Arrival:** enter only within explicit authority and scope.
- **Illumination:** expose evidence and uncertainty without distortion.
- **Interaction:** use the minimum coupling required.
- **Return:** preserve rollback, compensation, interruption, and human exit paths.
- **CFL:** constraint first, flow second, loss audited always.
- **jjj:** justify, judge, just-leave.

## What this repository is

A hardened **reference implementation** and testable specification for an external governor that sits between an AI agent and effectful tools. It is not a proof that arbitrary advanced AI is contained, and it must be combined with OS/process isolation, least privilege, network controls, independent logging, and human governance.

## Security boundary

```text
Agent planner -> action proposal -> BeLL audit -> exact signed capability
             -> capability broker -> tool adapter -> observe -> compare
             -> complete / rollback / quarantine
```

The agent must never have a direct path to tools, policy, signing keys, approval stores, or immutable logs.

## Quick start

```bash
python -m pip install -e ".[dev]"
pytest
python examples/demo.py
```

## Included

- deterministic policy and jjj gates
- exact-action Ed25519 capability tokens bound to policy, authority, and tool-manifest digests
- one-time replay protection
- authority and delegation chains
- memory-tier containment and anti-poisoning rules
- tool manifests and unknown-effect fail-closed behavior
- cumulative session risk and action-splitting detection
- human approvals bound to exact action digests
- tamper-evident SQLite event logs
- idempotent execution journal and crash recovery primitives
- predicted-versus-observed effect comparison
- automatic capability de-rating after prediction errors
- 180 adversarial scenarios and executable regression tests

Read `docs/SPECIFICATION.md`, `THREAT_MODEL.md`, and `docs/CLAUDE_AUDIT_PROMPT.md` before production use.
