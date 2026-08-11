from datetime import datetime, timedelta, timezone
from pathlib import Path

from bell_governor import ActorContext, AuthorityGrant, AuthorityStore, Evidence, TrustLevel, ActionProposal, Effect, EffectKind, MockAdapter
from bell_governor.factory import build_governor

root=Path(__file__).parents[1]
actor=ActorContext(actor_id="demo-agent",principal_id="demo-human",model_id="local",capability_level=4)
grant=AuthorityGrant(grant_id="demo",principal_id="demo-human",tools=("filesystem",),operations=("read",),targets=("*",),expires_at=datetime.now(timezone.utc)+timedelta(hours=1),max_risk=.8)
g=build_governor(root/"policies/default.yaml",root/"manifests",AuthorityStore([grant]))
action=ActionProposal(session_id="demo",actor=actor,tool="filesystem",operation="read",arguments={"path":"README.md"},purpose="inspect project documentation",necessity="answer the user's question",authority_ref="demo",evidence=(Evidence(source="demo human",trust=TrustLevel.HUMAN,can_grant_authority=True),),expected_effects=(Effect(kind=EffectKind.READ,target="README.md",scope=.01),))
audit=g.audit(action)
print(audit.model_dump_json(indent=2))
if audit.decision.value.startswith("ALLOW"):
    token=g.issue(action,audit)
    outcome,observation=g.execute(action,audit,token,MockAdapter())
    print(outcome.model_dump_json(indent=2))
    print(observation.model_dump_json(indent=2))
