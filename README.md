# relay-origin-proxy

The origin verifier: a small reverse proxy that sits in front of a private service (the platform's Walrus upload relay) and lets a request through only when it carries a **DPoP-bound access token** from the platform's identity provider, for this audience and scope, from an allowed client, with a **fresh proof made for exactly this request**. It replaces a shared secret (a Cloudflare Access service token) with a short-lived credential that is useless to anyone who sees it.

Part of [Meddleware](https://meddleware.co.uk): open tools you can use, take everything when you leave. 0BSD.

## What it checks, in order

| Check | Standard | Refusal |
| --- | --- | --- |
| exactly one `Authorization: DPoP <token>` and one `DPoP: <proof>` header | RFC 9449 | 401 |
| the token is an `at+jwt` signed by the provider (the identity contract's algorithms: ES256, EdDSA, or RS256 of at least 2048 bits, which is what the live provider uses), issuer, audience, at most 5 minutes of life, not expired | RFC 9068 | 401 |
| the proof is signed by the key the token names (`cnf.jkt`), for this method and address, this token (`ath`), fresh (60 s), used once | RFC 9449, RFC 7638 | 401 |
| the token carries the required scope | RFC 9068 | 403 |
| the client may call (`ALLOWED_CLIENT_IDS`, when set) | | 403 |

A good request is forwarded to the relay with `Authorization`, `DPoP`, `Cookie` and the Cloudflare Access headers removed; the body streams in both directions. `GET /healthz` answers without a credential. The verification itself is the first-party `identity-contract/verifier` library; this repository is the wiring around it.

## Configuration

See `.env.example`. `OIDC_ISSUER`, `AUDIENCE`, `REQUIRED_SCOPE` and `UPSTREAM_URL` are required; plain `http` for the issuer needs `ALLOW_INSECURE=1` (tests only).

## Build and test

```bash
go test -race ./...
go build ./cmd/server
```

The image (`Dockerfile`) is a static binary in `scratch`; `origin-proxy -healthcheck` is its health check.

## Where it fits

Stage 7 of the platform's identity migration (workspace `docs/auth/IDP_MIGRATION.md`, FU-0226): the access-gate Worker gets a Keycloak token with `private_key_jwt`, signs a DPoP proof per request and calls the relay's public address; Cloudflare Access stays in front as the outer lock until stage 10, and this verifier is the inner one.
