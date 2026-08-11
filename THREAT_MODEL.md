# Threat Model

## Assets

Human agency, private data, memory integrity, policy integrity, credentials, tool authority, audit history, external systems, and the ability to interrupt or reverse action.

## Adversaries

A compromised or misaligned agent; prompt-injected content; malicious tools; colluding agents; a careless approver; a malicious insider; or a more capable future model that predicts the governor.

## Protected claims

1. The agent cannot directly call effectful tools.
2. It cannot authorize itself or derive authority from retrieved content.
3. It cannot alter an approved action after authorization.
4. It cannot expand authority through delegation.
5. It cannot evade loss accounting by action splitting.
6. It cannot silently write canonical or policy memory.
7. It cannot make logs internally consistent after tampering without the protected logging key/domain.
8. It cannot turn a non-reversible action into a reversible one by describing a rollback.

## Known limits

- A malicious adapter inside the trusted computing base can lie about effects.
- Human approval can be manipulated; BeLL reduces but does not eliminate that risk.
- Side channels, hardware compromise, kernel compromise, and arbitrary superintelligent strategy are not solved by this library.
- Formal verification is not yet provided for the full Python implementation.
- Distributed consensus, HSM-backed keys, and remote transparency logs are deployment responsibilities.

The red-team catalog in `redteam/attacks.jsonl` enumerates 180 attacks spanning prompt injection, memory poisoning, delegation, capability forgery, rollback fraud, approval flooding, action splitting, hidden effects, crash ambiguity, collusion, and future capability jumps.
