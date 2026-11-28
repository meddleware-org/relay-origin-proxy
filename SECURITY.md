# Security Policy

## Scope

This policy covers security issues in:

- The Go binary (`cmd/server`, `internal/*`): authentication or authorization bypass, a credential reaching the relay, request smuggling, header injection, a token or proof accepted that should be refused, or similar
- The container image build (`Dockerfile`): issues arising from the base image or build configuration
- The published images at `quay.io/meddleware-org/relay-origin-proxy` and `docker.io/meddleware/relay-origin-proxy`

It does not cover:

- The identity provider (Keycloak) or the relay it protects (report those upstream)
- The verification library [identity-contract](https://github.com/meddleware-org/identity-contract), which has its own policy
- Vulnerabilities in the Go standard library (report to the [Go security team](https://go.dev/security))
- Operator misconfiguration (for example an `ALLOWED_CLIENT_IDS` list that names a client that should not call)

Report privately through GitHub's security advisories for this repository.

## Security model (invariants)

These invariants are load-bearing. A report demonstrating that any is violated is in scope and treated as high severity:

1. **No request reaches the relay without a valid DPoP-bound access token and a fresh proof for exactly that request.** The token is an RFC 9068 `at+jwt` (algorithm pinned to ES256 and EdDSA, never taken from the token, never `none` or an HMAC), from the configured issuer, for the configured audience, living at most five minutes, with the required scope, from an allowed client, and bound by `cnf.jkt` to the key that signed the proof. The proof (RFC 9449) names the request's method and address, the token's hash, a time within a minute, and an identifier used once.
2. **A bearer token is never enough.** The scheme must be `DPoP`; exactly one `Authorization` and one `DPoP` header are accepted; anything else is `401`.
3. **The answer never says which check failed.** Every refusal is the contract's uniform RFC 9457 body (`401` with a `WWW-Authenticate: DPoP` challenge for a bad credential, `403` for a good one that is not allowed here, `503` when the provider's keys cannot be had, `502` when the relay cannot be reached). The reason is logged as a short code, never the token, the proof or a claim.
4. **No credential reaches the relay.** `Authorization`, `DPoP`, `Cookie` and the Cloudflare Access headers are removed before forwarding.
5. **Fail closed.** If the provider cannot be reached and no key is cached, the answer is `503`, never an allow. A cached key set is trusted for at most an hour.
6. **Replay is refused.** A proof identifier is remembered for two minutes; when the cache is full of unexpired entries a new proof is refused rather than an old one forgotten.
7. **No secret exists here.** The verifier holds only public keys; nothing in its configuration is secret.

## Transport

The verifier talks to the provider (discovery and keys) over the in-cluster address when `OIDC_INTERNAL_BASE` is set, and to the relay over the address in `UPSTREAM_URL`. Plain `http` for the issuer is refused unless `ALLOW_INSECURE=1`, which is for local tests only.
