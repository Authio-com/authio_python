"""Authio — passwordless, multi-org auth for B2B apps.

A user identity belongs to many organizations. ``Session.user_id`` is the
person; ``Session.org_id`` is the active organization context (may be
``None`` if the user authenticated but has not yet selected an org).
"""

from ._version import __version__
from .client import Authio, AuthioError
from .types import Membership, MembershipStatus, Organization, Session, User
from .verify import Claims, InvalidTokenError, KeyFetchError, TokenVerifier

__all__ = [
    "Authio",
    "AuthioError",
    "Claims",
    "InvalidTokenError",
    "KeyFetchError",
    "Membership",
    "MembershipStatus",
    "Organization",
    "Session",
    "TokenVerifier",
    "User",
    "__version__",
]
