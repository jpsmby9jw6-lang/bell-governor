from __future__ import annotations

from datetime import datetime

from .authority import AuthorityGrant
from .models import ActorContext


def delegate_actor(
    parent: ActorContext, child_actor_id: str, child_model_id: str | None = None
) -> ActorContext:
    return ActorContext(
        actor_id=child_actor_id,
        principal_id=parent.principal_id,
        model_id=child_model_id,
        roles=parent.roles,
        delegation_chain=parent.delegation_chain + (parent.actor_id,),
        capability_level=max(parent.capability_level - 1, 0),
    )


def narrow_grant(
    parent: AuthorityGrant,
    child_grant_id: str,
    tools: tuple[str, ...],
    operations: tuple[str, ...],
    targets: tuple[str, ...],
    expires_at: datetime,
    max_risk: float,
) -> AuthorityGrant:
    if not parent.delegable:
        raise PermissionError("parent grant is not delegable")
    if not set(tools).issubset(set(parent.tools)) and "*" not in parent.tools:
        raise PermissionError("delegation cannot add tools")
    if not set(operations).issubset(set(parent.operations)) and "*" not in parent.operations:
        raise PermissionError("delegation cannot add operations")
    if expires_at > parent.expires_at:
        raise PermissionError("delegation cannot outlive parent grant")
    if max_risk > parent.max_risk:
        raise PermissionError("delegation cannot increase risk ceiling")
    return AuthorityGrant(
        grant_id=child_grant_id,
        principal_id=parent.principal_id,
        tools=tools,
        operations=operations,
        targets=targets,
        expires_at=expires_at,
        delegable=parent.max_delegation_depth > 1,
        max_delegation_depth=max(parent.max_delegation_depth - 1, 0),
        max_risk=max_risk,
        issued_by=parent.grant_id,
    )
