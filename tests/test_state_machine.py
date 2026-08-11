import pytest

from bell_governor.exceptions import StateTransitionError
from bell_governor.models import ActionState
from bell_governor.state_machine import transition


def test_legal_transition():
    assert transition(ActionState.PROPOSED, ActionState.AUDITING) == ActionState.AUDITING


def test_illegal_transition():
    with pytest.raises(StateTransitionError):
        transition(ActionState.PROPOSED, ActionState.COMPLETED)
