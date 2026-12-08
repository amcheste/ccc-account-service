# Changelog

All notable changes to this project are documented here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-08

### Added

- REST API for login, token refresh, and logout, with cookie sessions
  and problem+json errors.
- Self-service profile, password, and session management.
- Admin user management with admin and member roles.
- Ed25519 JWT issuance with a JWKS endpoint, argon2id password hashing,
  and refresh token rotation with reuse detection.
- PostgreSQL store with embedded migrations, and first-admin bootstrap.
- Health and readiness probes, a kustomize base, and a local kind
  overlay.
- Multi-arch container image (linux/arm64, linux/amd64) on GHCR.

### Not yet implemented

- The gRPC API (`ccc.account.v1`). Nothing listens on port 9090.
