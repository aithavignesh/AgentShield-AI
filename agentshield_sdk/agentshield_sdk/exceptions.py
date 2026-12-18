"""Fail-closed exceptions for AgentShield AI 2.0 SDK."""


class AgentShieldError(RuntimeError):
    """Base exception for AgentShield SDK errors."""


class AgentShieldAuthError(AgentShieldError):
    """Raised when the agent API key is missing, invalid, or revoked."""


class AgentShieldValidationError(AgentShieldError):
    """Raised when tool arguments or context fail client/gateway validation."""


class AgentShieldReplayError(AgentShieldError):
    """Raised when a duplicate request_id or stale timestamp triggers replay protection."""


class AgentShieldUnavailableError(AgentShieldError):
    """Raised when the gateway is unreachable or times out (fail-closed, no direct fallback)."""


class AgentShieldBlockedError(AgentShieldError):
    """Optional exception helper when callers enforce strict raise_on_block=True."""

    def __init__(self, message: str, result=None):
        super().__init__(message)
        self.result = result
