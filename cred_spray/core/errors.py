"""Exceptions and error classification shared by protocol modules."""


class AccountLockedError(Exception):
    """The server explicitly reported an account lockout or revocation."""


class AuthenticationNotRequiredError(Exception):
    """The service grants access without validating the supplied credential."""


class UnsupportedCredentialError(Exception):
    """A backend cannot authenticate with the supplied credential type."""


_LOCKOUT_MARKERS = (
    "account_locked",
    "account is locked",
    "account has been locked",
    "account locked out",
    "account is disabled",
    "client_revoked",
    "ora-28000",
    "ora-28001",
)


def looks_like_lockout(error: BaseException | str) -> bool:
    text = str(error).lower().replace("-", "_").replace(" ", "_")
    return any(marker.replace(" ", "_") in text for marker in _LOCKOUT_MARKERS)
