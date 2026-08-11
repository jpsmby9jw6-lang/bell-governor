from __future__ import annotations

from .exceptions import StateTransitionError
from .models import ActionState

ALLOWED: dict[ActionState, set[ActionState]] = {
    ActionState.PROPOSED: {ActionState.AUDITING},
    ActionState.AUDITING: {
        ActionState.AWAITING_HUMAN,
        ActionState.DENIED,
        ActionState.CAPABILITY_ISSUED,
    },
    ActionState.AWAITING_HUMAN: {ActionState.APPROVED, ActionState.DENIED},
    ActionState.APPROVED: {ActionState.CAPABILITY_ISSUED},
    ActionState.CAPABILITY_ISSUED: {ActionState.EXECUTING},
    ActionState.EXECUTING: {ActionState.OBSERVING, ActionState.FAILED},
    ActionState.OBSERVING: {
        ActionState.COMPLETED,
        ActionState.ROLLING_BACK,
        ActionState.QUARANTINED,
    },
    ActionState.ROLLING_BACK: {
        ActionState.ROLLED_BACK,
        ActionState.QUARANTINED,
        ActionState.FAILED,
    },
    ActionState.DENIED: set(),
    ActionState.COMPLETED: set(),
    ActionState.ROLLED_BACK: set(),
    ActionState.QUARANTINED: set(),
    ActionState.FAILED: set(),
}


def transition(current: ActionState, target: ActionState) -> ActionState:
    if target not in ALLOWED[current]:
        raise StateTransitionError(f"illegal transition {current.value} -> {target.value}")
    return target
