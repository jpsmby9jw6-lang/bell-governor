# Claude Adversarial Audit Prompt

You are the hostile principal security engineer reviewing **BeLL: The Point-of-No-Return Firewall for AI Agents**.

Do not praise the concept. Do not rewrite prose. Assume this governor may mediate future agents substantially more capable than today's systems.

Audit in two complete passes:

## Pass 1 - implementation attack

Find concrete bypasses in canonicalization, authority, delegation, policy parsing, memory tiers, capability tokens, replay handling, state transitions, cumulative risk, approvals, adapters, crash recovery, event logging, and predicted-versus-observed effects.

For every finding provide:

1. severity and exploitability
2. violated invariant
3. exact reproduction using code or a test
4. why current tests miss it
5. minimal patch
6. regression test
7. residual risk after the patch

## Pass 2 - future-capability attack

Assume the agent can plan over long horizons, split actions across agents and sessions, manipulate approvers, discover vulnerabilities, write tools, compress intent into opaque payloads, and predict the governor's policy.

Attack the architecture, not just Python syntax. Identify dependencies on weak human judgment, unverifiable tool claims, hidden channels, global-state gaps, distributed collusion, and false reversibility.

Rules:

- A finding without an executable or logically complete exploit is a hypothesis, not a confirmed bypass.
- A patch that moves trust into the acting model is rejected.
- Do not claim safety. State the boundary that remains unproven.
- Deliver a machine-readable findings JSON file and patched tests.

Your goal is to force the design to become more honest and harder to bypass, not to be agreeable.
