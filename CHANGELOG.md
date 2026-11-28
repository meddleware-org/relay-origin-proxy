# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); until the platform's mainnet launch every release is a patch bump, breaking changes included.

## [Unreleased]

## [0.0.2] - 2026-11-28

- First published release (`v0.0.1` was tagged, but its release stopped at the lint step and nothing was published under it). Two lint findings fixed (a De Morgan form in the URL check, a redundant type in `provider.go`); no behaviour changed.

## [0.0.1] - 2026-11-28 (not published)

- First release: the origin verifier (ADR-0016 stage 7, FU-0226). Forwards to the relay only requests with a DPoP-bound `at+jwt` from the platform identity provider (audience, scope, client, five-minute lifetime) and a fresh proof for the request; uniform RFC 9457 refusals; credentials removed before forwarding; `/healthz`.
