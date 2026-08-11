# Assurance Case

## Claim A: exact-action authorization
Evidence: deterministic canonicalization, argument digest, Ed25519 signature, actor/tool/policy binding, single-use replay cache.
Residual risk: key theft, compromised verifier, canonicalization bugs.

## Claim B: action splitting is not silently ignored
Evidence: session and target risk ledger, ancestry fields, cumulative escalation.
Residual risk: cross-session identity rotation and distributed collusion require shared deployment telemetry.

## Claim C: memory cannot silently become policy
Evidence: explicit tiers, trust checks, human approval, separate store, tombstones.
Residual risk: a compromised storage layer or human approving poisoned content.

## Claim D: unexpected effects reduce authority
Evidence: predicted-versus-observed comparison, rollback/quarantine, capability calibration that only shrinks automatically.
Residual risk: adapter lies or effects are unobservable.

## Claim E: BeLL remains removable by the owner
Evidence: no self-protection mechanism is granted to the agent; policy and service lifecycle belong to the human/operator.
Residual risk: operational dependency and organizational lock-in must be managed outside code.
