# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); until the platform's mainnet launch every release is a patch bump, breaking changes included.

## [Unreleased]

## [0.0.1] - 2026-11-28

- First release: the origin verifier (ADR-0016 stage 7, FU-0226). Forwards to the relay only requests with a DPoP-bound `at+jwt` from the platform identity provider (audience, scope, client, five-minute lifetime) and a fresh proof for the request; uniform RFC 9457 refusals; credentials removed before forwarding; `/healthz`.
