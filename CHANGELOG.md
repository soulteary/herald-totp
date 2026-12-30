# Changelog

All notable changes to herald-totp are documented in this file.

The project follows [Semantic Versioning](https://semver.org/). Dates use the
`YYYY-MM-DD` format.

## [Unreleased]

## [2.0.9] - 2026-12-30

Herald TOTP updates its shared Go modules for Redis storage, health checks, logging and metrics. The Redis compatibility job now runs against Redis 8.12.2. [Dependency changes](docs/releases/v2.0.9.md)

## [2.0.6] - 2026-12-05

The TOTP service and client now use the updated Redis, health-check, metrics, logging, and version modules. [Dependency changes](docs/releases/v2.0.6.md)

## [2.0.5] - 2026-11-26

### Dependencies

- `github.com/soulteary/health-kit/v4`: `v4.0.9` → `v4.0.10`.
- `github.com/soulteary/metrics-kit/v3`: `v3.0.7` → `v3.0.8`.
- `github.com/soulteary/logger-kit/v3`: `v3.0.7` → `v3.0.8`.
- `github.com/soulteary/version-kit/v4`: `v4.0.6` → `v4.0.7`.

The service API, configuration keys and persisted record formats are unchanged by this dependency refresh. Go remains 1.27.4.

See [upgrade and rollback notes](docs/releases/v2.0.5.md).

## [2.0.4] - 2026-11-13

### Dependencies

- Require Go 1.27.4 (previously 1.27.3) in `go.mod` and build the container
  image with `golang:1.27.4-alpine3.24`. Go 1.27.4 is a security release and
  includes the net/http fix for GO-2026-6859.
- Update Fiber from v3.6.1 to v3.7.0.
- Update kit modules: cli-kit v1.9.3 to v1.9.4, health-kit/v4 v4.0.5 to v4.0.7,
  logger-kit/v3 v3.0.4 to v3.0.6, metrics-kit/v3 v3.0.4 to v3.0.6, redis-kit
  v1.8.1 to v1.8.2, secure-kit/v2 v2.1.4 to v2.1.5 and version-kit/v4 v4.0.3
  to v4.0.5.
- Refresh indirect modules: gofiber/schema v1.9.2 to v1.9.3, gofiber/utils/v2
  v2.6.3 to v2.6.4, fasthttp v1.77.0 to v1.78.0, golang.org/x/crypto v0.58.0
  to v0.59.0, x/sys v0.49.0 to v0.50.0, x/term v0.47.0 to v0.48.0 and x/text
  v0.43.0 to v0.44.0.

### Compatibility and operations

- This release contains no changes to herald-totp source code. The `/v2` Go
  module path, `/v1` routes, SDK signatures, configuration and stored records
  are the same as in v2.0.3; no Redis, encryption-key or namespace migration
  or TOTP re-enrollment is needed.
- Building from source, or importing the Go module, now requires Go 1.27.4 or
  later.

## [2.0.3] - 2026-11-08

### Dependencies

- Update secure-kit/v2 to the released v2.1.4. Unicode masking in diagnostic
  fields now preserves complete code points. Existing ASCII output is unchanged;
  cryptographic operations and TOTP validation behavior are unchanged.

### Documentation

- Align English and Chinese guidance with HMAC v2, required business credentials,
  Herald proxy ownership, confirmation quotas and configured six/eight-digit codes.

### Compatibility and operations

- Keep the `/v2` Go module, `/v1` routes, SDK signatures, JSON records, HMAC and
  nonce protocol, shared quotas and credential-snapshot guard unchanged.
  No Redis, encryption-key or namespace migration or TOTP re-enrollment is needed.
- Preserve pending enrollments, credentials, backup-code/counter consumption,
  replay and quota state during upgrade or rollback. An existing v2.0.2 binary
  or image uses the older masking dependency and retains its snapshot guard.
  For Go application rebuilds, restore the pre-upgrade `go.mod`/`go.sum` and
  inspect selected versions: downgrading the parent module alone may retain
  newer dependencies. Rollback does not undo completed operations or values
  already written by callers.

## [2.0.2] - 2026-11-07

### Fixed

- Bind TOTP counter/challenge commits to the enabled credential snapshot used
  for code validation. A changed encrypted secret, creation time or TOTP
  parameter rejects the stale commit without advancing the replacement record
  or consuming its challenge. Counter progress on the same credential remains
  supported, and the snapshot check is repeated after transaction conflicts.

### Compatibility and operations

- Existing credential records, SDK methods and HTTP success payloads are
  unchanged. Replace all service instances to obtain the commit guard; older
  instances and rollback retain the earlier unbound commit behavior. Preserve
  Redis data, encryption keys and replay records during either direction.
- Keep the existing JSON requirements, HMAC v2 signing and nonce protocol, and
  shared quota policy. No data conversion or TOTP re-enrollment is required.
  The guard does not cancel requests committed before the credential changed.

## [2.0.1] - 2026-11-07

### Fixed

- Apply the existing shared subject and peer-IP quotas to enrollment confirmation
  before secret decryption or code validation. Unknown enrollment IDs consume
  the IP budget; subjects are taken only from stored enrollment records. Quota
  errors fail closed without changing enrollments or credentials. Operators must
  allow enough shared budget for both enrollment start and confirmation.

### Compatibility and operations

- Keep the `/v2` Go module, HMAC v2 protocol, `/v1` HTTP routes and successful
  enrollment response unchanged. No Redis schema or encryption-key migration.
- Confirmation returns `429/rate_limited` when the shared budget is exhausted.
  Reserve capacity for enrollment start, confirmation and incorrect attempts;
  a subject limit of one blocks confirmation after start until the hourly reset,
  and the pending enrollment may expire before then. Proxy callers share the
  upstream peer-IP budget.
- Preserve Redis data, active quota windows, replay state and the existing
  encryption key through upgrade or rollback. A rollback to v2.0.0 restores the
  missing confirmation quota; it must not clear counters or pending state to
  bypass a rejection. Older pre-v2 deployments still require the separate v2
  authentication and enrollment-index migration rules.

## [2.0.0] - 2026-11-07

### Breaking changes

- Move the service and SDK root module to `github.com/soulteary/herald-totp/v2`.
  The SDK import is `github.com/soulteary/herald-totp/v2/pkg/heraldtotp`.
  HTTP routes remain `/v1`; the module major and HMAC wire version do not rename
  HTTP endpoints.
- Require operation-bound HMAC v2 signatures and one-use nonces. Authenticate the
  method, escaped path, raw query, key ID, timestamp, service, nonce, and body hash.
  Legacy `timestamp:service:body` signatures are rejected without a fallback switch.
- Reject incomplete or invalid HMAC attempts even when a valid API key is also
  supplied. When both credentials are configured, the SDK sends HMAC only.
- Require JSON on POST routes before authentication or nonce consumption.
- Reject authenticated SDK redirects instead of forwarding credentials or bodies.
- Limit service names to 1–128 bytes and explicit key IDs to at most 128 bytes.
  Startup rejects oversized mapped IDs; SDK signing rejects invalid identifiers
  before reading randomness, changing headers, or sending a request.

### Security

- Atomically consume request-authentication nonces in Redis. Timestamp tolerance
  is 60 seconds; replay records live for 150 seconds and bind the actual secret,
  service, and nonce, including aliases of the same key. Backend failures return
  503 rather than bypassing authentication.
- Preserve single-key omitted-ID selection; multiple mapped keys require an
  explicit key ID. API-key-only authentication and TLS verification remain supported.

### Migration

- Pause HMAC callers and drain pending operations. Deploy the v2 service and
  upgrade every HMAC caller, including Herald, before resuming traffic. A v1 SDK
  using legacy signatures cannot authenticate to the v2 service.
- Run `go get github.com/soulteary/herald-totp/v2@v2.0.0` and update Go imports.
  Pin the service container to `ghcr.io/soulteary/herald-totp:v2.0.0`.
- API-key-only callers can migrate independently, but must use JSON POSTs and the
  final service URL; redirects are rejected. Review identifier byte lengths.
- Preserve the Redis dataset and encryption key. This release does not convert
  credential records or change TOTP secrets, backup-code formats, or configured
  factors. Prior enrollment-index upgrade restrictions still apply.
- Do not roll back HMAC servers or callers independently. A coordinated rollback
  restores the old signature/replay weaknesses. Preserve Redis and the encryption
  key; see [the migration guide](docs/enUS/MIGRATION_V2.md).


## [1.2.8] - 2026-11-02

### Fixed

- Exit with status 1 when HTTP shutdown fails, including a deadline, instead of
  returning success after the existing `shutdown error` warning. Normal drain
  still exits 0. API/configuration, warning fields/level and stored records are
  unchanged; review supervisor restart policy and reconcile uncertain operations
  before retrying. Rollback restores the old failure exit status.
- Add a real subprocess regression that requires the shutdown diagnostic and
  exit status 1, with standard Go child coverage instrumentation.

### Documentation

- Give container stop-grace examples margin beyond the unchanged application
  shutdown budget so forced termination does not preempt failure reporting.
- Label the key-generating Docker example as disposable and point existing
  deployments to the existing encryption-key reuse and Redis persistence guide.

## [1.2.7] - 2026-11-02

### Tests

- Verify real startup failures and the shutdown deadline for an enrollment
  blocked on entropy. Cover unavailable random sources without committing a
  credential or consuming enrollment state.
- Verify TLS trust fallback, Redis authentication failures, corrupt/rebound
  enrollment records and a challenge claimed after verification prechecks.
- Verify existing rejection of explicit-nonce GCM under strict FIPS runtime
  policy in an isolated subprocess.
- Raise the CI coverage floor from 95% to 98%; Linux race tests reach 98.25%
  total statement coverage while retaining defensive production error paths.
  API, configuration, stored records and replay guarantees are unchanged.

## [1.2.6] - 2026-11-02

### Tests

- Verify startup and graceful shutdown, enrollment conflicts, persistence failures,
  transaction contention exhaustion, Redis TLS trust and client error contracts.
- Test a real Redis commit followed by a simulated lost acknowledgement: retries
  retain the committed verification counter and challenge and reject reuse.
- Enforce at least 95% total statement coverage without excluding production code.
- Correct current Go and kit module requirements in English and Chinese guides.


### Changed

- Update `cli-kit` to v1.9.3, `health-kit/v4` to v4.0.5,
  `logger-kit/v3` and `metrics-kit/v3` to v3.0.4, `middleware-kit/v3`
  to v3.0.4, `redis-kit` to v1.8.1, `secure-kit/v2` to v2.1.3 and
  `version-kit/v4` to v4.0.3; refresh the required transitive graph and checksums.

### Upgrading from v1.2.5

- Pin the binary or container to v1.2.6. HTTP routes, HMAC authentication,
  environment variables and stored Redis credential formats remain compatible;
  no data migration or encryption-key change is required.
- Keep the existing encryption key and Redis data. The Redis integration tests
  verify enrollment, replay prevention, single-use backup codes, expiry and
  ambiguous commit acknowledgements against a real server.

## [1.2.5] - 2026-10-22

### Changed

- Require Go 1.27.3 and align build images and CI toolchains.
- Update compatible Go dependencies and published Kit versions; refresh module checksums.
- Preserve the project toolchain after quality report generation.


## [1.2.3] - 2026-09-21

### Changed

- Upgraded every soulteary kit dependency to its latest major version:
  `health-kit` v2.3.0 to v4.0.0, `logger-kit` v2.3.0 to v3.0.0, `metrics-kit`
  v2.2.0 to v3.0.0, `middleware-kit` v2.2.0 to v3.0.0, `secure-kit` v1.6.0 to
  v2.1.0, `version-kit` v2.2.0 to v4.0.0, and `redis-kit` v1.6.0 to v1.7.0.
  A Go major version is a distinct import path, so each of these changed the
  module path as well as the version.
- Each kit moved its Fiber support out of the root package and into a
  `fiberadapter` subpackage, so importing a kit's root package no longer links
  Fiber and fasthttp. The router now calls `loggerfiber.Middleware`,
  `healthfiber.Handler`, `metricsfiber.HandlerFor` and `mwfiber.CombinedAuth`,
  and the Redis health check moved to the `redisprobe` subpackage of
  `health-kit`. The Fiber-typed hooks moved with them, so the logger and
  auth configurations are now the framework-neutral config embedded in the
  adapter's own config type.
- Build scripts inject the version through `version-kit/v4` rather than
  `version-kit/v2`. A build left on the old path still compiles, but reports
  its version as `dev`.

The service contract is unchanged: routes, authentication outcomes, `/healthz`
and `/metrics` responses, log fields and metric names are all as they were.

## [1.0.0] - 2026-08-26

The first stable release defines the HTTP API, Redis-backed credential model,
and Go client as the supported v1 contract.

### Added

- Redis TLS support, including server-name verification and custom CA bundles.
- Multi-key HMAC authentication with deterministic `X-Key-Id` selection.
- Atomic replay protection for TOTP counters, backup codes, and challenge IDs.
- Centralized startup validation for encryption, Redis, TOTP, TLS, enrollment,
  and rate-limit configuration.
- Multi-platform release binaries, SHA-256 checksums, and multi-architecture
  container images.

### Changed

- Enrollment confirmation consumes the TOTP counter used to confirm the
  credential. The same code cannot immediately be reused for verification.
- Starting a new enrollment no longer replaces an existing credential. Revoke
  the credential before enrolling the subject again.
- Newly generated backup codes use the `XXXX-XXXX-XXXX-XXXX` format and carry
  approximately 80 bits of entropy.
- `HERALD_TOTP_ENCRYPTION_KEY` is validated at startup and must be exactly 32
  bytes.
- Multiple HMAC keys require an explicit `X-Key-Id`; a single mapped key remains
  unambiguous without the header.
- The Go client preserves the complete verify response (`subject`, `amr`, and
  `issued_at`) and supports HMAC key IDs.
- The container runs as the unprivileged numeric user and group `10001:10001`.

### Upgrade notes from v0.6.0

1. Set `HERALD_TOTP_ENCRYPTION_KEY` to the existing 32-byte encryption key
   before starting the service. Changing it without migrating credentials makes
   existing TOTP secrets unreadable.
2. Check all environment variables against the validation ranges in
   `docs/enUS/DEPLOYMENT.md` or `docs/zhCN/DEPLOYMENT.md`.
3. When `HERALD_TOTP_HMAC_KEYS` contains multiple entries, configure callers to
   send the matching `X-Key-Id`.
4. Update clients to handle enrollment conflicts (`409 already_enrolled` and
   `409 enrollment_in_progress`) and the documented verify status codes.
5. Do not retry the TOTP code used for enrollment confirmation as an immediate
   login verification code; wait for a new TOTP period.

Existing credential and backup-code records keep their Redis key and JSON
formats. Backup codes issued before v1.0.0 remain valid until consumed or the
credential is revoked; only newly generated codes use the longer format.

[Unreleased]: https://github.com/soulteary/herald-totp/compare/v2.0.0...HEAD
[2.0.0]: https://github.com/soulteary/herald-totp/compare/v1.2.8...v2.0.0
[1.2.8]: https://github.com/soulteary/herald-totp/compare/v1.2.7...v1.2.8
[1.2.7]: https://github.com/soulteary/herald-totp/compare/v1.2.6...v1.2.7
[1.2.6]: https://github.com/soulteary/herald-totp/compare/v1.2.5...v1.2.6
[1.2.5]: https://github.com/soulteary/herald-totp/compare/v1.2.4...v1.2.5
[1.2.3]: https://github.com/soulteary/herald-totp/compare/v1.2.2...v1.2.3
[1.0.0]: https://github.com/soulteary/herald-totp/compare/v0.6.0...v1.0.0
