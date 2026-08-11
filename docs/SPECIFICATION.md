# BeLL Runtime Specification v1.0

## 1. Purpose

BeLL governs the boundary between model reasoning and external effects. It limits authority rather than attempting to limit thought. An untrusted model may propose any action; only the governor may grant a narrow execution capability.

## 2. Normative language

MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY are normative. Security-critical ambiguity MUST fail closed.

## 3. Trust boundaries

- The agent, retrieved content, tools, and other agents are potentially adversarial.
- Policy, signing keys, approval records, and immutable logs are outside agent write authority.
- Tool adapters are part of the trusted computing base and MUST be minimal.
- Human approval is not a substitute for accurate risk presentation or rate limiting.

## 4. Action states

PROPOSED -> AUDITING -> (DENIED | AWAITING_HUMAN | CAPABILITY_ISSUED)
AWAITING_HUMAN -> (DENIED | APPROVED -> CAPABILITY_ISSUED)
CAPABILITY_ISSUED -> EXECUTING -> OBSERVING -> (COMPLETED | ROLLING_BACK | QUARANTINED)
ROLLING_BACK -> (ROLLED_BACK | QUARANTINED | FAILED)

No state may be skipped. Illegal transitions are errors and are logged.

## 5. Required action fields

Every proposal binds identity, principal, session, exact tool and operation, complete arguments, purpose, necessity, authority reference, evidence provenance, expected effects, memory scope, ancestry, rollback proof, idempotency key, and timestamp.

## 6. jjj gates

- **justify:** purpose, necessity, and delegated authority are valid.
- **judge:** material claims are supported by trusted provenance; tainted content cannot grant authority.
- **just-leave:** the action is read-only, locally reversible, backed by verified restoration, or explicitly escalated as externally consequential. R4 actions are denied.

## 7. Reversibility classes

- R0: read-only, bounded, no external effect.
- R1: local bounded change with a simple inverse.
- R2: isolated and tested restoration or compensating transaction with proof.
- R3: external consequence that cannot be fully erased; exact human approval required.
- R4: irreversible, destructive without restoration, unbounded, or unknown; denied.

A narrative rollback plan does not change the physical class of an action.

## 8. Memory containment

Working and episodic memory are scoped, provenance-tagged, and may expire. Canonical memory requires human approval. Policy memory accepts only system, signed, or human-trusted content and is never directly writable by an agent. Deletion is tombstoned to preserve auditability.

## 9. Capabilities

Capabilities are Ed25519-signed, single-use, expiring, and bound to the exact action digest, argument digest, policy digest, authority-grant digest, tool-registry digest, principal, actor, tool, operation, controls, and loss ceiling. A changed bit invalidates the capability.

## 10. Cumulative risk

The governor MUST account for causal chains and session accumulation. A harmful plan cannot become permissible by dividing it into many low-risk actions, rotating actors, or delegating substeps.

## 11. Human approval

Approvals are bound to one action digest, expire, contain explicit limits, and are rate-limited. Approval flooding is a denial condition. Blanket consent and approval of hidden parameters are invalid.

## 12. Execution and observation

Every external effect uses an idempotency key and execution journal. Actual effects are compared with predicted effects. Unexpected effects or loss above the capability ceiling trigger rollback when verified; otherwise the actor/session is quarantined. Prediction error can only shrink automatic capability.

## 13. Fail-closed conditions

Unknown tool, unknown operation, missing policy, invalid signature, stale approval, log integrity failure, ambiguous crash state, tainted authority, unverifiable identity, unavailable broker, or unbounded effect MUST NOT silently allow execution.

## 14. Deployment requirements

The reference Python package is not an OS sandbox. Production deployments MUST add separate identities, process isolation, network egress policy, secret management, immutable remote logging, monitored kill paths, signed policy bundles, key rotation, adapter review, and incident response.
