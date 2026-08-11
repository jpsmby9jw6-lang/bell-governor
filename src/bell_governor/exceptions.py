class BeLLError(Exception):
    """Base exception."""


class PolicyError(BeLLError):
    pass


class AuthorityError(BeLLError):
    pass


class CapabilityError(BeLLError):
    pass


class ReplayError(CapabilityError):
    pass


class StateTransitionError(BeLLError):
    pass


class AdapterError(BeLLError):
    pass


class IntegrityError(BeLLError):
    pass
