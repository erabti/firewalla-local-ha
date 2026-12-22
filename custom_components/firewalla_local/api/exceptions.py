"""Custom API exceptions for Firewalla Local."""

from __future__ import annotations


class FirewallaApiError(Exception):
    """Base error for Firewalla Local API failures."""


class FirewallaAuthError(FirewallaApiError):
    """Raise when Firewalla authentication fails."""


class FirewallaConnectionError(FirewallaApiError):
    """Raise when Firewalla cannot be reached over the network."""


class FirewallaProtocolError(FirewallaApiError):
    """Raise when Firewalla returns an unexpected protocol payload."""


class FirewallaResponseCodeError(FirewallaProtocolError):
    """Raise when Firewalla answers with a code other than 200."""

    def __init__(self, code: object) -> None:
        """Keep the code, so a caller can tell one refusal from another."""
        super().__init__(f"Firewalla local runtime returned code {code}")
        self.code = code


class FirewallaPairingTimeoutError(FirewallaProtocolError):
    """Raise when cloud pairing does not surface credentials before timing out."""


class FirewallaLocalRuntimeNotReadyError(FirewallaProtocolError):
    """Raise when the local runtime is not ready for newly paired credentials."""


class FirewallaLocalPairingTimeoutError(FirewallaProtocolError):
    """Raise when local pairing activation does not settle before timing out."""


class FirewallaValidationError(FirewallaApiError):
    """Raise when user-supplied Firewalla input is invalid."""
