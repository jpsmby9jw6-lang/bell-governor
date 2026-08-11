# BeLL Governor 1.0.0 Release Notes

This release converts BeLL's constrained entry, illumination, minimal coupling, CFL loss audit, jjj gate, and return-path veto into a model-agnostic runtime reference architecture.

The release is intentionally conservative: unknown tools fail closed, shell execution is not implemented, external sends require exact human approval, policy memory cannot be written by an agent, and unexpected effects cause rollback or quarantine.
