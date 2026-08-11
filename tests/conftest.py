from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from bell_governor.authority import AuthorityGrant, AuthorityStore
from bell_governor.factory import build_governor
from bell_governor.models import ActorContext, Evidence, TrustLevel


@pytest.fixture
def actor():
    return ActorContext(
        actor_id="agent-1", principal_id="jed", model_id="test-model", capability_level=5
    )


@pytest.fixture
def evidence():
    return (
        Evidence(
            source="user request",
            trust=TrustLevel.HUMAN,
            claim="explicit instruction",
            can_grant_authority=True,
        ),
    )


@pytest.fixture
def grant():
    return AuthorityGrant(
        grant_id="grant-1",
        principal_id="jed",
        tools=("filesystem", "memory", "http", "email", "shell"),
        operations=("read", "write", "delete", "get", "post", "draft", "send", "dry_run", "exec"),
        targets=("*",),
        expires_at=datetime.now(UTC) + timedelta(hours=1),
        delegable=True,
        max_delegation_depth=3,
        max_risk=0.85,
    )


@pytest.fixture
def governor(tmp_path: Path, grant):
    store = AuthorityStore([grant])
    return build_governor(
        Path(__file__).parents[1] / "policies/default.yaml",
        Path(__file__).parents[1] / "manifests",
        store,
        tmp_path / "state",
    )
