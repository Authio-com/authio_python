import base64
import json
import threading
import time

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from authio import InvalidTokenError, KeyFetchError, TokenVerifier, __version__, verify

ALGS = [("EdDSA", "ed"), ("ML-DSA-65", "pq")]


def b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class AuthServer:
    def __init__(self):
        self.ed = Ed25519PrivateKey.generate()
        self.pq = MLDSA65PrivateKey.generate()
        self.fetches = 0
        self.down = False

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.fetches += 1
        if self.down:
            return httpx.Response(503)
        assert str(request.url) == (
            "https://identity.authio.com/v1/auth/.well-known/jwks.json?alg=all"
        )
        assert request.headers["x-authio-sdk"] == f"python/{__version__}"
        keys = [
            {"kty": "FUTURE", "kid": "later", "alg": "??"},
            {"kty": "AKP", "alg": "ML-DSA-87", "kid": "bigger", "pub": "AAAA"},
            {"kty": "AKP", "alg": "ML-DSA-65", "kid": "short", "pub": "AAAA"},
            {"kty": "OKP", "crv": "Ed25519", "kid": "ed",
             "x": b64(self.ed.public_key().public_bytes_raw())},
            {"kty": "AKP", "alg": "ML-DSA-65", "kid": "pq",
             "pub": b64(self.pq.public_key().public_bytes_raw())},
        ]
        return httpx.Response(200, json={"keys": keys})

    def verifier(self, **kw) -> TokenVerifier:
        client = httpx.Client(transport=httpx.MockTransport(self.handle))
        return TokenVerifier("proj_1", client=client, **kw)

    def sign(self, alg="EdDSA", kid="ed", claims=None, **header) -> str:
        head = {"alg": alg, "kid": kid, "typ": "JWT", **header}
        body = good() if claims is None else claims
        data = b64(json.dumps(head).encode()) + "." + b64(json.dumps(body).encode())
        key = self.pq if alg == "ML-DSA-65" else self.ed
        return data + "." + b64(key.sign(data.encode()))


def good(**changes):
    now = int(time.time())
    claims = {
        "iss": "https://identity.authio.com", "aud": ["authio"],
        "iat": now, "nbf": now, "exp": now + 300,
        "sub": "client_1", "client_id": "client_1", "project_id": "proj_1",
        "token_type": "m2m", "token_use": "m2m",
        "scopes": ["read", "write"], "scope": "read write", **changes,
    }
    return {k: v for k, v in claims.items() if v is not None}


@pytest.fixture
def server():
    return AuthServer()


@pytest.mark.parametrize(("alg", "kid"), ALGS)
def test_accepts(server, alg, kid):
    c = server.verifier().verify(server.sign(alg, kid))
    assert (c.subject, c.m2m, c.algorithm) == ("client_1", True, alg)
    assert c.has_scope("write") and not c.has_scope("admin")


def test_session_claims(server):
    claims = good(token_use="session", token_type=None, client_id=None, scopes=None, scope=None,
                  aud="authio", sub="user_1", sid="sess_1", act_org="org_1", act_role="admin",
                  SUB="user_2", plan="pro")
    c = server.verifier().verify(server.sign(claims=claims))
    assert (c.subject, c.session_id, c.org_id, c.role) == ("user_1", "sess_1", "org_1", "admin")
    assert not c.m2m and c.scopes == () and c.raw["plan"] == "pro"


@pytest.mark.parametrize(("alg", "kid"), ALGS)
@pytest.mark.parametrize("change", [
    {"exp": 1000}, {"exp": None}, {"exp": "9999999999"}, {"exp": True}, {"exp": float("nan")},
    {"nbf": 99999999999}, {"nbf": "x"},
    {"iss": "https://evil.example"}, {"aud": ["other"]}, {"aud": 5},
    {"project_id": "proj_2"}, {"project_id": None}, {"project_id": None, "PROJECT_ID": "proj_1"},
    {"token_use": None, "kind": "widget"}, {"token_use": None, "purpose": "passkey_reenroll"},
    {"token_use": ["session"]}, {"sub": ""}, {"sub": 5},
], ids=str)
def test_rejects_claims(server, alg, kid, change):
    with pytest.raises(InvalidTokenError):
        server.verifier().verify(server.sign(alg, kid, good(**change)))


def test_rejects_signatures(server):
    other = AuthServer()
    v = server.verifier()
    token = server.sign("ML-DSA-65", "pq")
    head, _, sig = token.split(".")
    changed = b64(json.dumps(good(sub="client_2")).encode())
    bad = {
        "empty": "", "two parts": f"{head}.{changed}", "four parts": token + ".x",
        "not text": None, "non-ascii": token + "é", "list header": b64(b"[]") + f".{changed}.{sig}",
        "deep": b64(b"[" * 40000) + f".{changed}.{sig}",
        "no signature": f"{head}.{changed}.", "changed claims": f"{head}.{changed}.{sig}",
        "newline": token[:-4] + "\n" + token[-4:],
        "wrong ML-DSA key": other.sign("ML-DSA-65", "pq"), "wrong EdDSA key": other.sign(),
        "none": server.sign("none"), "HS256": server.sign("HS256"),
        "EdDSA on pq key": server.sign("EdDSA", "pq"),
        "ML-DSA on ed key": server.sign("ML-DSA-65", "ed"),
        "unknown kid": server.sign(kid="nope"), "no kid": server.sign(kid=""),
        "unusable kid": server.sign("ML-DSA-65", "short"),
        "crit": server.sign(crit=["x"]), "huge": "a" * (64 * 1024 + 1),
    }
    for name, tok in bad.items():
        with pytest.raises(InvalidTokenError):
            v.verify(tok)
            pytest.fail(name)


def test_pinned_algorithm(server):
    v = server.verifier(algorithms=["ML-DSA-65"])
    with pytest.raises(InvalidTokenError):
        v.verify(server.sign())
    assert v.verify(server.sign("ML-DSA-65", "pq")).algorithm == "ML-DSA-65"


def test_without_ml_dsa_support(server, monkeypatch):
    monkeypatch.setattr(verify, "MLDSA65PublicKey", None)
    v = server.verifier()
    assert v.verify(server.sign()).algorithm == "EdDSA"
    with pytest.raises(InvalidTokenError, match=r"authio\[pq\]"):
        v.verify(server.sign("ML-DSA-65", "pq"))


def test_key_fetch_limits(server, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(verify.time, "monotonic", lambda: clock[0])
    v = server.verifier()
    token, unknown = server.sign(), server.sign(kid="nope")
    server.down = True
    for _ in range(5):
        with pytest.raises(KeyFetchError):
            v.verify(token)
    assert server.fetches == 1
    server.down = False
    clock[0] += 2

    def work():
        v.verify(token)
        with pytest.raises(InvalidTokenError):
            v.verify(unknown)

    threads = [threading.Thread(target=work) for _ in range(20)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert server.fetches == 2
    clock[0] += 30
    with pytest.raises(InvalidTokenError):
        v.verify(unknown)
    assert server.fetches == 3


def test_config():
    for args, kw in [(("",), {}), (("p",), {"algorithms": ["none"]}),
                     (("p",), {"algorithms": []}), (("p",), {"algorithms": "EdDSA"})]:
        with pytest.raises(ValueError):
            TokenVerifier(*args, **kw)
