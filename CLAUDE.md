# relay-origin-proxy: agent context

**Purpose.** Verifying reverse proxy in front of the Walrus relay: DPoP-bound access token (RFC 9068 + RFC 9449) or nothing. Go, stdlib + `github.com/meddleware-org/identity-contract/verifier`. 0BSD.

**Layout.** `cmd/server/main.go` (wiring, `-healthcheck`), `internal/config` (environment, refuses weak combinations), `internal/proxy/handler.go` (the checks and the forwarding), `internal/proxy/provider.go` (discovery and key set through a transport that moves the issuer's public origin to `OIDC_INTERNAL_BASE`).

**Commands.** `go vet ./... && go test -race ./...`; `golangci-lint run ./...`; `go build ./cmd/server`.

**Hard rules.** No check is written here: verification is `identity-contract/verifier` only. A refusal never says which check failed (log the code, answer the uniform body). No credential is forwarded. Fail closed. Patch-only versions until mainnet. 0BSD. Comments say why.

**Gotchas.** `KeySet` reports both "unknown key" and "provider down" as `CodeKey`: the handler tells them apart with `Provider.Failing()` (503 vs 401). The DPoP `htu` is built from `PUBLIC_URL` (the audience by default), not from the request's Host. The Dockerfile's `-healthcheck` flag is in `main.go`.

**Related.** Workspace `docs/auth/IDP_MIGRATION.md` stage 7, FU-0226; `identity-contract` (the library and the conformance suite).
