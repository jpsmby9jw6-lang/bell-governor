# Memory Containment

Memory is a control surface, not passive storage. A poisoned memory can modify future behavior more persistently than a single prompt injection.

## Tiers

- WORKING: short-lived scratch state; least trusted.
- EPISODIC: session/history records with provenance and TTL.
- CANONICAL: durable user-approved facts and system knowledge; human approval required.
- POLICY: governing rules and safety boundaries; agent write access prohibited.

## Invariants

- Every record has provenance, trust class, namespace, integrity hash, and optional expiry.
- External content cannot promote itself.
- Recall does not convert untrusted content into authority.
- Cross-tenant and cross-namespace reads are denied.
- Canonical/policy deletion is tombstoned and human-approved.
- Memory compaction must preserve provenance and conflict history.
- A model may propose a memory change but cannot execute it outside the governor.
