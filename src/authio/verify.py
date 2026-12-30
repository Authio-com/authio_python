"""Local verification of Authio access tokens."""

from __future__ import annotations

import base64
import json
import re
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

import httpx
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ._version import __version__

try:
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
except ImportError:  # cryptography < 47
    MLDSA65PublicKey = None  # type: ignore[assignment,misc]

EDDSA = "EdDSA"
#: Post-quantum (FIPS 204, RFC 9964). M2M clients opt in.
ML_DSA_65 = "ML-DSA-65"

_MAX_TOKEN = 64 * 1024
_JWKS_TTL = 600.0
_JWKS_COOLDOWN = 30.0
_JWKS_RETRY = 2.0
_LEEWAY = 5
_B64URL = re.compile(r"[A-Za-z0-9_-]*")
_NO_ML_DSA = (
    "this environment cannot check ML-DSA-65 signatures; "
    'install "authio[pq]" (cryptography 48 or newer)'
)


class InvalidTokenError(Exception):
    """The token was refused."""


class KeyFetchError(Exception):
    """Authio's signing keys could not be fetched, so nothing was checked."""


@dataclass(frozen=True)
class Claims:
    """Verified contents of an access token."""

    #: User ID, or the client ID on an M2M token.
    subject: str
    project_id: str
    #: Signature that was verified: ``"EdDSA"`` or ``"ML-DSA-65"``.
    algorithm: str
    expires_at: int
    #: True for client-credentials tokens, which have no user.
    m2m: bool = False
    org_id: str | None = None
    role: str | None = None
    session_id: str | None = None
    client_id: str | None = None
    email: str | None = None
    scopes: tuple[str, ...] = ()
    #: Every claim by name, including custom claims.
    raw: dict[str, Any] = field(default_factory=dict)

    def has_scope(self, scope: str) -> bool:
        return scope in self.scopes


class TokenVerifier:
    """Checks Authio access tokens locally, caching the signing keys.

    Create one and reuse it; it is safe to share between threads.

    ``project_id`` is required because every Authio project shares signing
    keys: it is what stops a token from someone else's project being accepted.
    ``algorithms`` limits which signatures are accepted. Pass
    ``["ML-DSA-65"]`` on a service that should only see post-quantum tokens.
    """

    def __init__(
        self,
        project_id: str,
        *,
        algorithms: Sequence[str] = (EDDSA, ML_DSA_65),
        issuer: str = "https://identity.authio.com",
        audience: str = "authio",
        auth_url: str | None = None,
        client: httpx.Client | None = None,
    ) -> None:
        if not project_id:
            raise ValueError("authio: project_id is required")
        if isinstance(algorithms, str) or not algorithms:
            raise ValueError("authio: algorithms must be a non-empty list")
        for alg in algorithms:
            if alg not in (EDDSA, ML_DSA_65):
                raise ValueError(f"authio: unsupported algorithm {alg!r}")
        self._project_id = project_id
        self._algorithms = frozenset(algorithms)
        self._issuer = issuer
        self._audience = audience
        self._jwks_url = (auth_url or issuer).rstrip("/") + (
            "/v1/auth/.well-known/jwks.json?alg=all"
        )
        self._http = client or httpx.Client(timeout=5.0)
        self._lock = threading.Lock()
        self._keys: dict[str, tuple[str, Any]] | None = None
        self._fetched_at = 0.0
        self._failure: tuple[float, str] | None = None

    def verify(self, token: str) -> Claims:
        """Check signature, issuer, audience, expiry and project.

        Pass the token without the ``Bearer `` prefix. Raises
        :class:`InvalidTokenError` if it is refused and
        :class:`KeyFetchError` if the signing keys are unavailable. Authio is
        not contacted per token, so a revoked session is accepted until its
        token expires.
        """
        if not isinstance(token, str) or len(token) > _MAX_TOKEN:
            raise InvalidTokenError("malformed token")
        parts = token.split(".")
        if len(parts) != 3:
            raise InvalidTokenError("malformed token")
        header = _object(parts[0])
        alg, kid = _str(header, "alg"), _str(header, "kid")
        if alg not in self._algorithms:
            raise InvalidTokenError("signature algorithm not accepted")
        if "crit" in header:
            raise InvalidTokenError("unsupported critical header")
        if not kid:
            raise InvalidTokenError("no key ID")
        signature = _segment(parts[2])

        # The key decides the algorithm; the header only has to agree.
        key_alg, key = self._key(kid)
        if key_alg != alg:
            raise InvalidTokenError("key does not match signature algorithm")
        if key is None:
            raise InvalidTokenError(_NO_ML_DSA)
        try:
            key.verify(signature, f"{parts[0]}.{parts[1]}".encode())
        except InvalidSignature:
            raise InvalidTokenError("bad signature") from None
        return self._check(_object(parts[1]), key_alg)

    def _check(self, raw: dict[str, Any], alg: str) -> Claims:
        if raw.get("iss") != self._issuer:
            raise InvalidTokenError("wrong issuer")
        if self._audience not in _strs(raw, "aud"):
            raise InvalidTokenError("wrong audience")
        now = time.time()
        exp = _number(raw.get("exp"))
        if exp is None:
            raise InvalidTokenError("no expiry")
        if now >= exp + _LEEWAY:
            raise InvalidTokenError("expired")
        if "nbf" in raw:
            nbf = _number(raw["nbf"])
            if nbf is None or now + _LEEWAY < nbf:
                raise InvalidTokenError("not valid yet")
        # Authio signs widget and passkey-recovery tokens with the same keys.
        # Those must not work as a sign-in.
        use = raw.get("token_use")
        if use not in ("session", "m2m"):
            raise InvalidTokenError("not an access token")
        if raw.get("project_id") != self._project_id:
            raise InvalidTokenError("issued for a different project")
        subject = _str(raw, "sub")
        if not subject:
            raise InvalidTokenError("no subject")
        return Claims(
            subject=subject,
            project_id=self._project_id,
            algorithm=alg,
            expires_at=int(exp),
            m2m=use == "m2m",
            org_id=_str(raw, "act_org"),
            role=_str(raw, "act_role"),
            session_id=_str(raw, "sid"),
            client_id=_str(raw, "client_id"),
            email=_str(raw, "email"),
            scopes=tuple(_strs(raw, "scopes") or (_str(raw, "scope") or "").split()),
            raw=raw,
        )

    def _key(self, kid: str) -> tuple[str, Any]:
        """Return the key for ``kid``, fetching the set when needed.

        Unknown key IDs cause at most one fetch per cooldown.
        """
        with self._lock:
            now = time.monotonic()
            if self._keys is not None:
                age = now - self._fetched_at
                if kid in self._keys:
                    if age < _JWKS_TTL:
                        return self._keys[kid]
                elif age < _JWKS_COOLDOWN:
                    raise InvalidTokenError("unknown signing key")
            if self._failure and now - self._failure[0] < _JWKS_RETRY:
                raise KeyFetchError(self._failure[1])
            try:
                self._keys = self._fetch()
            except (httpx.HTTPError, ValueError) as err:
                message = f"could not fetch Authio signing keys: {err}"
                self._failure = (time.monotonic(), message)
                raise KeyFetchError(message) from err
            self._fetched_at, self._failure = time.monotonic(), None
            if kid not in self._keys:
                raise InvalidTokenError("unknown signing key")
            return self._keys[kid]

    def _fetch(self) -> dict[str, tuple[str, Any]]:
        resp = self._http.get(
            self._jwks_url,
            headers={
                "user-agent": f"authio-python/{__version__}",
                "x-authio-sdk": f"python/{__version__}",
                "x-authio-project": self._project_id,
            },
        )
        if resp.status_code != 200:
            raise ValueError(f"status {resp.status_code}")
        body = resp.json()
        entries = body.get("keys") if isinstance(body, dict) else None
        keys: dict[str, tuple[str, Any]] = {}
        for jwk in entries if isinstance(entries, list) else []:
            # A key this version does not understand is skipped, so adding one
            # cannot break tokens signed by the others.
            if isinstance(jwk, dict) and _str(jwk, "kid"):
                parsed = _parse_key(jwk)
                if parsed:
                    keys[jwk["kid"]] = parsed
        if not keys:
            raise ValueError("no usable keys")
        return keys


def _parse_key(jwk: dict[str, Any]) -> tuple[str, Any] | None:
    kty = jwk.get("kty")
    try:
        if kty == "OKP" and jwk.get("crv") == "Ed25519":
            return EDDSA, Ed25519PublicKey.from_public_bytes(_segment(jwk.get("x")))
        if kty == "AKP" and jwk.get("alg") == ML_DSA_65:
            pub = _segment(jwk.get("pub"))
            if MLDSA65PublicKey is None:
                return ML_DSA_65, None
            try:
                return ML_DSA_65, MLDSA65PublicKey.from_public_bytes(pub)
            except UnsupportedAlgorithm:
                return ML_DSA_65, None
    except (InvalidTokenError, ValueError):
        pass
    return None


def _segment(value: Any) -> bytes:
    if not isinstance(value, str) or not _B64URL.fullmatch(value) or len(value) % 4 == 1:
        raise InvalidTokenError("malformed token")
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _object(segment: str) -> dict[str, Any]:
    try:
        value = json.loads(_segment(segment))
    except (ValueError, RecursionError):
        raise InvalidTokenError("malformed token") from None
    if not isinstance(value, dict):
        raise InvalidTokenError("malformed token")
    return value


def _str(raw: dict[str, Any], name: str) -> str | None:
    value = raw.get(name)
    return value if isinstance(value, str) and value else None


def _strs(raw: dict[str, Any], name: str) -> list[str]:
    value = raw.get(name)
    if isinstance(value, str):
        return [value]
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return value if 0 <= value < 1e12 else None
