# relay-origin-proxy: audit

First-pass audit of the origin verifier (workspace audit lenses; written with the code, 2026-11-28). Findings use the house format; none is open.

## Threat model

An attacker who can reach the verifier's public address (the internet, behind Cloudflare), who may have seen one request of the legitimate caller, and who may be able to read its logs. They want to upload to the relay, or learn how the checks work.

| Threat | Control | Test |
| --- | --- | --- |
| Replay of a seen request | the proof is bound to method, address, token and a one-use `jti`; five-minute tokens | `TestAProofIsUsedOnce`, refusal table |
| Stolen token used elsewhere | `cnf.jkt` binds it to the caller's key | "bound to another key", "a proof signed by another key" |
| Algorithm confusion | algorithms pinned, never taken from the token | "an HMAC token", "alg none" |
| An ID token used as an access token | `typ` must be `at+jwt` | "an ID token" |
| Probing which check failed | one uniform answer | the body check in the refusal table |
| A credential leaking to the relay | headers removed before forwarding | `TestForwardsAGoodRequestWithoutItsCredentials` |
| Provider outage | 503, keys cached for at most an hour | `TestProbeAndProviderOutage` |

## RFC (standards inventory, B.RFC-1)

| Standard | Where |
| --- | --- |
| RFC 9068 JWT access tokens | the token checks (via identity-contract) |
| RFC 9449 DPoP | the proof checks |
| RFC 7638 JWK thumbprint | `cnf.jkt` comparison |
| RFC 9457 problem details | every refusal |
| OpenID Connect Discovery | the issuer's discovery document and key set |

## IOP (portability and exit, B.IOP-2)

Nothing is stored; there is nothing to export. The only dependency outside the repository is the identity provider, named by configuration; any provider that issues RFC 9068 tokens with DPoP binding and publishes the contract's discovery document works. Exit: change `OIDC_ISSUER`.

## PRIV

No personal data is stored or logged: a refusal logs a status, a short code and the method. The `sub` is never logged.
