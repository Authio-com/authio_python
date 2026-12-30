<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/logo-dark.png">
    <img alt="Authio" src=".github/logo-light.png" width="220">
  </picture>
</p>

# authio (Python)

> Part of **[Authio Lobby](https://authio.com/products/lobby)** —
> Authio's drop-in passwordless authentication. Learn more at
> https://authio.com/products/lobby.

Authio Python server SDK. Multi-org-first auth for B2B Python apps (FastAPI, Django, Flask, Litestar, etc.).

## What's new — 2026-05-23 WorkOS-parity sprint

Four new product surfaces shipped on the Authio API
([`authio_proto`](https://github.com/authio-com/authio_proto)). Python idiomatic bindings for all four are on the next-release roadmap;
Flask snippets for the HMAC verifier are already published on the docs:

- **Embeddable widgets** — drop-in React surface; mint widget tokens
  from any Python BFF via `POST /v1/widget-tokens`. See
  [docs.authio.com/widgets/overview](https://docs.authio.com/widgets/overview).
- **Synchronous Actions** — customer-hosted HTTPS webhook with
  HMAC-SHA256 envelope. Python (Flask) signature verification on
  [docs.authio.com/actions/signature-verification](https://docs.authio.com/actions/signature-verification).
- **Dynamic Client Registration + CIMD** — RFC 7591 / 7592 +
  MCP-spec 2025-11-25 preferred path. See
  [docs.authio.com/guides/mcp-integration](https://docs.authio.com/guides/mcp-integration).
- **Roles + permissions on the JWT** — read them from
  `claims.raw["roles"]` (str in single-role mode, list in multi-role) and
  `claims.raw["permissions"]` (always a list). See
  [docs.authio.com/concepts/roles-and-permissions](https://docs.authio.com/concepts/roles-and-permissions).

## Install

```bash
pip install authio
```

## Quick start

```python
from authio import Authio

client = Authio(api_key="sk_live_...")
memberships = client.list_memberships("user_01HX...")
```

## Verify access tokens

`TokenVerifier` checks a token's signature, issuer, audience, expiry and
project on your server. It caches Authio's signing keys, so there is no call
to Authio per request.

```python
from authio import InvalidTokenError, KeyFetchError, TokenVerifier

verifier = TokenVerifier(project_id="proj_...")  # create once, reuse

try:
    claims = verifier.verify(token)  # without the "Bearer " prefix
except InvalidTokenError:
    ...  # respond 401
except KeyFetchError:
    ...  # respond 503: the signing keys could not be fetched

claims.subject, claims.org_id, claims.role, claims.has_scope("read"), claims.m2m
```

A revoked session is accepted until its token expires.

### Post-quantum tokens

To verify tokens signed with ML-DSA-65, install the `pq` extra, which requires
`cryptography` 48 or newer:

```bash
pip install "authio[pq]"
```

To refuse everything else, for example on a service only your agents call:

```python
TokenVerifier(project_id="proj_...", algorithms=["ML-DSA-65"])
```

These tokens are about 5 KB, so check the header limit of any proxy in front
of your service. See [the docs](https://docs.authio.com/concepts/post-quantum)
to turn them on.

## License

MIT
