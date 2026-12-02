# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.17] - 2026-12-02

### Changed

- The `gm-crypto` dependency requirement moves from `^0.3` to `^0.4`.
  `gm-crypto 0.4.0` splits its algorithm families into individual Cargo
  features; `gm-tls` keeps the default feature set, so its own public API is
  unchanged.

### Tested against

- `gm-crypto 0.4.0` — the sibling-crate version this release was built and
  tested against (the dependency requirement is `^0.4`).

### Fixed

- **`clippy::unnecessary_to_owned` in `tests/property_tests.rs`.** The ALPN
  property test allocated a `String` per assertion (`selected.to_string()`)
  only to hand it to `Vec::<String>::contains`, which needs a `&String`. The
  assertion is now an iterator comparison (`server.iter().any(|s| s ==
  selected)`), which drops the allocation. The lint had been failing the
  workspace `clippy` CI job since the nightly toolchain picked it up; no
  behaviour change.

## [0.2.16] - 2026-10-09

### Fixed

- **`AsyncRead::poll_read` non-resumable short reads**: the record
  layer's `poll_read` (in `gm-tls/src/record_layer.rs`, the
  `impl AsyncRead for GmTlsStream<S>`) read the 5-byte record header
  and the record body into stack-local buffers. On a short read
  followed by `Poll::Pending` the bytes already pulled off the wire
  were dropped on the next poll — because each `poll_read` is a
  fresh synchronous frame — and the stream desynchronised,
  surfacing as `expected application_data record 0x17`,
  `TLS record too short`, `TLS record exceeds size limit`, or
  `TLS record read incomplete` depending on which bytes landed in
  the partial buffer. Partial header / body bytes now live on a
  private `ReadState` field on `GmTlsStream` so a short read resumes
  on the next poll. No public API change.
  - New regression test in
    `gm-tls/tests/record_layer_partial_read_regression.rs`
    exercises the schedule with a one-byte ring buffer.

> **Status**: The entries below cover gm-tls **0.2.3 → 0.2.14** (PR-4.6 /
> 4.9 / 4.10 / 4.13 / 4.16 / 4.18 / 4.20 / 4.22 / 4.23 / 4.25 / 4.28 / 4.29). Each
> version bump is annotated inline (`gm-tls bumped to 0.2.X (from 0.2.Y)`).
> The block is intentionally held under a single `[Unreleased]` heading
> because none of these versions have been published or tagged yet; once
> a `gm-tls-v0.2.X` annotated tag is created, the matching entries will
> be promoted into their own `## [0.2.X] - YYYY-MM-DD` sections following
> the existing `[0.2.2]` precedent.

### Added

- **Structured `gmtls_cert_verification_errors_total{code}`**
  (PR-4.28 / mirror of PR-4.22/4.27): new
  `gm_tls::metrics::record_cert_error_code(code: ErrorCode)`
  emits `gmtls_cert_verification_errors_total{code="<ErrorCode
  Debug>"}` with the canonical `code` label — matches the
  shape of `gmtls_handshake_errors_total{role, code}`
  (PR-4.22) and `gmca_errors_total{code}` (PR-4.27), so
  dashboards can use a unified `{code}`-label query pattern
  across the three crates.
  - PR-4.28 also documents the **two cert-related error
    counters** side by side: `gmtls_handshake_errors_total`
    emits once per failed handshake (PR-4.22 wrap path);
    `gmtls_cert_verification_errors_total` emits per cert
    verification attempt (this PR). Use the former for
    handshake success / error rate SLOs; use the latter for
    PKI-level anomalies independent of the handshake state
    machine (e.g. session-ticket fail-closed reject before a
    full handshake even starts).
- **PR-4.28 unit tests** (3) in
  `mod pr428_record_cert_error_code_tests`:
  - `record_cert_error_code_accepts_all_variants` —
    every `ErrorCode` variant (22 of them) is reachable.
  - `legacy_record_cert_error_still_callable` — the
    deprecated `record_cert_error(&str)` API continues to
    emit `gmtls_cert_verification_errors_total{reason="..."}`
    for one release cycle so existing dashboards do not
    break.
  - `record_cert_error_code_is_thread_safe` — 8 threads × 3
    variants concurrent exercise (no panics, no races).

### Changed

- **gm-tls bumped to 0.2.14** (from 0.2.13). The new
  `record_cert_error_code` API is observable. No public
  function signatures were broken (the legacy
  `record_cert_error(&str)` API is retained and deprecated —
  see below).

### Fixed

- **`record_cert_error(&str)` API deprecated**: continues
  to emit `gmtls_cert_verification_errors_total{reason="..."}`
  (legacy string label) but emits a `#[deprecated(since =
  "0.2.14")]` compile-time warning. New call-sites should
  use `record_cert_error_code(ErrorCode::Xxx)` for
  compile-time-checked label values. The legacy `reason`
  label will be removed in gm-tls 0.3.0 — at that point
  callers still passing strings will get a build break,
  prompting them to migrate.
- **The one `record_cert_error` call-site in `gm.rs`** (the
  session-ticket fail-closed reject path) migrated to
  `record_cert_error_code(ErrorCode::SessionTicket)`. The
  legacy `record_cert_error` import was removed from `gm.rs`;
  `record_cert_error_code` is now the only cert-error metrics
  surface used internally.
- **`describe_metrics` updated**: the
  `gmtls_cert_verification_errors_total` description now
  documents the PR-4.28 dual-label contract (both `code` and
  `reason` are emitted during the migration window).

### Added (prior)

- **RAII `HandshakeTimer` guard** (PR-4.25): the handshake
  timer now self-records on drop with
  `gmtls_handshakes_total{role, result="error"}` and
  `gmtls_handshake_duration_seconds{role}` whenever the
  caller does **not** explicitly call
  `timer.finish("success")`. The timer keeps the public
  API (`new(role)` + `finish(self, result)`) intact and
  adds a `Drop` impl that fires the conservative
  `result="error"` emission path for any handshake that
  leaves scope without an explicit success call — `?`
  early-returns, panics, unwinds, or simply forgotten
  manual cleanups.
  - **Motivation**: prior to PR-4.25 the `finish()` call
    had to be made at *every* control-flow exit point of
    `connect_gm_rust_inner` / `accept_gm_rust_inner`
    (currently 8 sites total — `gm.rs` lines 280, 353,
    386, 433, 539, 579, 583 — plus the inner
    `accept_gm_rust_inner_with_cert`). Adding a new
    failure path (e.g. PR-4.22 error-code metrics,
    PR-4.23 timeout) was a recurring source of bugs that
    silently under-counted the handshake-error histogram
    and the
    `gmtls_handshakes_total{result="error"}` counter.
  - **Idempotency**: explicit `finish()` calls continue
    to work. A private `recorded: Option<String>` field
    ensures that both `finish()` and `Drop` funnel
    through one `record()` helper and emit exactly one
    counter + histogram pair per handshake.
  - **PR-4.25 unit tests** (4) in
    `mod pr425_handshake_timer_raii_tests`: pin that
    dropping a timer without `finish()` does not panic,
    that `finish("success")` and `finish("error")` are
    still callable, and that 64 concurrent timer drops
    do not deadlock.
  - **No behavior change for callers**: the existing
    `timer.finish("success")` and `timer.finish("error")`
    sites in `gm.rs` keep working. PR-4.25's drop
    semantics kick in for the paths that *did not*
    already manually finish (e.g. a future `?` early
    return that someone forgets to instrument).

### Changed

- **gm-tls bumped to 0.2.13** (from 0.2.12). The public
  API of `HandshakeTimer` is unchanged (new + finish);
  only the *Drop semantics* are added. Existing
  callers see no observable change.

### Added (prior)

- **Handshake wall-clock timeout** (PR-4.23 / P2-12):
  new `HandshakeOptions::handshake_timeout: Duration`
  field with default **30 seconds**, plus
  `TlsConfig::with_handshake_timeout(Duration)` builder.
  The timeout is wrapped around the inner handshake
  coroutine via `tokio::time::timeout`; on expiry the
  handshake returns
  [`TlsError::HandshakeFailed`]("handshake timeout
  after Ns ...")`, which is automatically classified
  as `ErrorCode::HandshakeFailed` by the PR-4.22
  metric (`gmtls_handshake_errors_total{role, code}`
  — see also below). Pass `Duration::ZERO` to disable
  the timeout entirely (tests only — **not
  recommended in production**).
  - Slowloris-style DoS mitigation: an attacker who
    opens a TCP connection and then dribbles bytes
    is now terminated after `handshake_timeout`
    even if the underlying TCP read/write would
    otherwise block indefinitely.
  - Default 30s balances Go `crypto/tls` (15s) and
    OpenSSL (≈60s, platform-dependent). Operators
    with stricter needs (service-mesh sidecars
    behind an L4 LB) can shorten to e.g. 5s; HSM-
    backed signers may want 120s.
  - Wired through all three wrap points:
    `connect_gm_rust` (`"client"` role),
    `accept_gm_rust` and
    `accept_gm_rust_with_client_cert` (`"server"`
    role).
- **PR-4.23 unit tests** (3): pin the
  `handshake_timeout = Duration::from_secs(30)`
  default, pin `crl_grace_period` to remain
  `Duration::ZERO` (so the manual `impl Default`
  doesn't accidentally bump every `Duration` field),
  and pin the pre-PR-4.23 defaults of every other
  `HandshakeOptions` field
  (`mod pr423_handshake_timeout_tests` in
  `handshake.rs`).
- **PR-4.23 loopback integration tests**
  (`tests/handshake_timeout.rs`, 2 tests):
  - `pr423_accept_times_out_on_slow_client`:
    server-side timeout fires after 1s when the
    client sends 1 byte and stalls; asserts the
    error message contains `"handshake timeout"`
    and the elapsed wall-clock time is in
    `[0.9s, 4s]`.
  - `pr423_zero_timeout_disables_check`:
    `Duration::ZERO` does NOT cause the handshake
    to fail when both sides complete normally.

### Changed

- **gm-tls bumped to 0.2.12** (from 0.2.11); the new
  `with_handshake_timeout` builder and the
  `HandshakeOptions::handshake_timeout` field are
  observable. No public function signatures were
  broken. **Behavioral change**: pre-PR-4.23 the
  handshake had no wall-clock timeout (Slowloris-
  vulnerable); with the 0.2.12 default, the
  handshake now terminates after 30s of inactivity
  on either side. Operators that rely on longer
  timeouts should call
  `with_handshake_timeout(Duration::from_secs(N))`
  with `N > 30` at config-build time, or
  `Duration::ZERO` for the pre-PR-4.23 unbounded
  behavior (tests only).
- `HandshakeOptions` switched from `#[derive(Default)]`
  to a hand-written `impl Default` so that the new
  `handshake_timeout` field gets a non-zero
  default (the manual impl preserves every other
  field's pre-PR-4.23 default byte-for-byte).

### Changed

- **gm-tls bumped to 0.2.11** (from 0.2.10); the new public
  function `record_handshake_error_code` and the new counter
  `gmtls_handshake_errors_total` are observable. No public
  function signatures were broken; `gmtls_handshakes_total` and
  `gmtls_cert_verification_errors_total` continue to be emitted
  unchanged for backward compatibility.

- **Opt-in CRL grace period** (PR-4.20 / P2-11): new
  `HandshakeOptions::crl_grace_period: Duration` field
  (default: `Duration::ZERO`) + `TlsConfig::with_crl_grace_period(period)`
  builder. Lets operators tolerate transient CRL publisher
  outages (recommended: `Duration::from_secs(600)`, matching
  Microsoft WinHTTP's default). Both client and server CRL
  check call sites now pass `now + grace_period` as the
  verification time; `verify_crl` internally compares
  against `crl.next_update`, so passing `now + grace` lets
  the CRL stay valid for the configured grace past its
  nominal `next_update`. Security note: grace period only
  extends the freshness window — cert serial numbers in
  the CRL's revoked list are always rejected (handled
  inside `verify_crl`). Default is `Duration::ZERO` so
  pre-PR-4.20 callers see byte-for-byte identical
  behaviour. Three new unit tests cover the field
  default + builder round-trip. Bumps gm-tls to 0.2.10
  (patch; new field + new builder, `#[non_exhaustive]`
  protects downstream `match`es).

- **Typed `TlsError` variants for cipher / handshake / SM2-key / KAT** (PR-4.18 / PR-4.16 follow-up): four new typed variants replace the remaining 27 string-only `HandshakeFailed(format!(...))` call sites:
  - `TlsError::CipherError(String)` — GM cipher primitive failed (SM3 hash, SM4-GCM encrypt/decrypt, SM2 sign/verify, close_notify). Maps to `ErrorCode::Cipher`.
  - `TlsError::HandshakeMessageParse(String)` — handshake message parse/validate failed (Finished, Certificate, CertificateVerify). Maps to `ErrorCode::HandshakeMessageParse`.
  - `TlsError::Sm2KeyError(String)` — SM2 key construction/parse failed (PEM decode, key load). Maps to `ErrorCode::Sm2Key`.
  - `TlsError::KatFailed(String)` — KAT self-test failed. Maps to `ErrorCode::Kat` (deployment-health indicator).

  Six new unit tests in
  `pr418_typed_crypto_errors_tests` cover the new typed
  surface (ErrorCode mapping, Display prefix preservation
  for log scrapers, distinctness from
  `ErrorCode::HandshakeFailed`, distinctness from each
  other). The remaining 15 `HandshakeFailed(format!(...))`
  sites in `kdf.rs` / `key_update.rs` / `lib.rs` /
  `session_ticket.rs` stay typed-by-string because they
  don't carry differentiated metric / alert value (per
  PR-4.18 SPEC §2.3). Also fixes a pre-existing
  `uninlined_format_args` lint in `gm-der` so
  downstream users on stable toolchains see clean
  clippy output. Bumps gm-tls to 0.2.9 (patch; additive;
  `#[non_exhaustive]` protects downstream callers).

- **Typed session-ticket error variants** (PR-4.16 /
  PR-4.13 follow-up): new `TlsError::SessionTicketInvalid`,
  `SessionTicketExpired`, `SessionTicketReplay` variants
  replace the string-format dispatch that PR-4.13 had to
  use via `classify_ticket_error` substring-matching.
  `decrypt_session_ticket` now returns the typed variants
  directly, the classifier uses exhaustive `match`, and a
  new `ErrorCode::SessionTicket` distinguishes ticket
  errors from generic `HandshakeFailed` in metrics /
  alerts. Eight new unit tests in
  `pr416_typed_ticket_errors_tests`. The PR-4.13
  string-based tests were reworked to use the typed
  variants (same assertions, no string parsing). Bumps
  gm-tls to 0.2.8 (patch; `#[non_exhaustive]` protects
  downstream callers).

- **`TlsConfig::with_session_ticket_fail_closed(bool)` opt-in
  fail-closed mode** (PR-4.13 / P2-4): pre-PR-4.13, a
  session-ticket decryption failure silently fell back to a
  full handshake (fail-open, RFC 5077 §3.3 behavior). This
  allowed an attacker controlling bogus session tickets to
  force repeated full handshakes — a CPU DoS amplification
  vector. PR-4.13 introduces:
  - `HandshakeOptions::session_ticket_fail_closed: bool`
    field (default `false` — pre-PR-4.13 behavior preserved).
  - `TlsConfig::with_session_ticket_fail_closed(bool)` builder.
  - `TicketErrorClass` enum + `classify_ticket_error()`
    helper in `session_ticket.rs` that distinguishes
    `ReplayDetected` (always abort), `Expired` (always
    fall back — legitimate), `TamperedOrForged`
    (fall back unless fail-closed), `Other`.
  - 11 new unit tests in `pr413_fail_closed_tests`.
  Bumps gm-tls to 0.2.7 (patch; default fail-open
  preserved, opt-in hardening).

### Changed

- **`gmtls_handshakes_total{result="error"}` now wired through the
  tonic layer** (PR-4.10 / P2-3): the gRPC integration layer
  (`GmTlsIncoming` accept loop + `GmTlsConnector::call`) now
  records both handshake outcomes into the existing
  `gmtls_handshakes_total{role, result}` counter via
  `HandshakeTimer::finish`. Pre-PR-4.10 the failure branches
  emitted only `tracing::warn!` with no metric, so operators had
  no Prometheus / OTLP signal to alert on handshake failure
  rates. `tracing::warn!` is preserved for oncall debugging;
  metrics and logs now have distinct, complementary roles.
  Added 4 unit tests in `pr410_handshake_metrics_tests` covering
  the counter-emission contract (success / error / multi-call
  accumulation / timer-finish). End-to-end coverage is provided
  by the existing `tests/gmssl_interop_tests.rs` interop suite.
  Bumps gm-tls to 0.2.6 (patch; counter schema unchanged, only
  emission sites added).

### Fixed

- **`GmTlsConnector` URI host+port resolution** (PR-4.9 / P2-2 + P2-5):
  the connector now (a) rejects URIs without an explicit port when
  no `default_port` was configured (closing the silent-fallback-to-50051
  hole) instead of erroring out only after a 30-second connect
  timeout; (b) handles IPv6 literal hostnames (`http://[::1]:8080/`)
  by re-bracketing before building the connect string (the prior
  code's `format!("{}:{}", host, port)` produced an unparseable
  `::1:8080` for IPv6 hosts, hanging the connect attempt). Added
  `GmTlsConnector::with_default_port(u16)` builder for opt-in
  fallback; existing callers that always pass an explicit port
  see no behavior change. Added 13 unit tests in
  `pr49_uri_resolve_tests` covering IPv4 / IPv6 / hostname paths,
  default-port fallback, port-override-default precedence, and the
  silent-fallback regression guard. Bumps gm-tls to 0.2.5 (patch;
  the silent-fallback removal is a fail-fast improvement, not a
  breaking API change).

- **`GmTlsIncoming::local_addr()` no longer returns
  `Err(AddrNotAvailable)`** (PR-4.6 / P1-6): the implementation
  previously was a stub ("We need to reconstruct this - just return
  error for now"). tonic middleware depending on
  `ConnectInfo.local_addr` (rate limiting by local port, audit
  logging, Prometheus labels keyed on listener address) had no
  usable API. PR-4.6 captures the bound address at construction
  time (before the listener is moved into the inner stream) and
  returns it from `local_addr()`. Returns
  `Err(AddrNotAvailable)` only in the rare case where
  `TcpListener::local_addr()` itself failed at construction.
  Added `tests/gmssl_interop_tests.rs::pr46_local_addr_returns_bound_address`
  and `pr46_local_addr_consistent_across_calls` integration tests
  (bind 127.0.0.1:0, build `GmTlsIncoming`, verify
  `local_addr()` returns the bound address and is stable across
  multiple calls).

### Added

- **`TlsConfig::with_expected_uri(String)`** (PR-2.4): pins the peer
  cert's URI SAN (SPIFFE ID) per [`gm_crypto::x509::verify::validate_uri_only`].
  The check runs after the chain verification step and is orthogonal to
  the existing DNS-hostname `with_domain` builder — operators can pin
  both a hostname and a SPIFFE ID on the same peer (mTLS-to-SPIRE-SVID
  deployments).
- **`TlsConfig::with_distid_policy(DistidPolicy)`** (PR-2.4): overrides
  the SM2 signature distid policy (gm-crypto 0.3.5+). Default
  `None` retains `Strict` (only the GM/T standard distid
  `"1234567812345678"` is accepted). Pass
  `DistidPolicy::Permissive { fallback_distids: vec![""] }` for
  OpenSSL 3.x interop (which defaults to the empty SM2 distid).
- **`tests/spiffe_uri.rs`** (PR-2.4): end-to-end loopback handshake
  tests for the new builders — 4 tests covering exact-match,
  prefix-match, mismatch rejection, and policy-type surface.

### Changed

- **gm-tls now depends on `gm-crypto 0.3.6`** (was 0.3.3); this picks
  up the URI/SPIFFE ID parsing surface (`SpiffeId`, `UriMatchPolicy`,
  `validate_uri_only`) and the `DistidPolicy` enum used by the new
  builder. `gm-crypto` remains a path dep, so the workspace stays
  buildable offline.

### Fixed

- **Loopback tests re-enabled** (`tests/gmssl_interop_tests.rs`): the
  three `#[ignore]`'d PR-2.2 follow-ups (`test_loopback_handshake`,
  `test_loopback_echo_large_data`, `test_loopback_mutual_auth`) now
  run by default, opting into `DistidPolicy::Permissive{..}` for the
  OpenSSL-issued fixture (empty distid).

## [0.2.15] - 2026-09-30

### Fixed

- **Multi-CA CRL issuer lookup**: the CRL verification path in
  `gm-tls/src/gm.rs` (both client ~line 525 and server ~line 781)
  used `verify_crl(..., &trust[0].as_x509()?, ...)`, picking the
  **first** trust anchor to verify the CRL signature. In
  multi-CA deployments (GM mTLS federation, dual-trust-domain
  gateways, SPIFFE trust-store bundles) the trust anchor pool
  carries multiple CA certs concatenated in PEM, so any
  deployment whose CRL issuer happened not to be at index 0
  silently failed. The chain verifier already iterates trust
  anchors correctly (and falls through to the matching one);
  this gap was specific to the CRL signature path.
  - New private `find_crl_issuer(crl, &trust)` helper walks
    `trust` and returns the anchor whose subject DN matches the
    CRL's issuer DN (DER byte comparison, same approach as
    `check_revocations_with_policy` in gm-crypto).
  - When no anchor matches, returns
    `TlsError::CrlVerificationFailed("no trust anchor matches
    CRL issuer (trust pool size = N)")` — a clearer error than
    the misleading "CRL signature verification failed" the
    `&trust[0]` path produced.
  - 3 new integration tests in `tests/multi_ca_crl_repro.rs`:
    `crl_match_first_succeeds` (matching CA first — baseline),
    `crl_match_second_succeeds` (matching CA second — the bug
    scenario, now passes), and
    `crl_no_matching_anchor_clean_error` (CRL signed by an
    unknown CA — must fail with the new explicit message).

- **Multi-CA chain verification investigated, not changed**: the
  same issue report also claimed that multi-CA trust pools
  could produce `tonic::ConnectionReset` instead of a clean
  `CertificateVerificationFailed` error when the first CA did
  not match the server's issuer. Reproduced against
  gm-tls 0.2.14 / gm-crypto 0.3.8 and confirmed the chain
  verifier already iterates trust anchors and falls through
  correctly. No code change needed; the investigation is
  documented in the issue so future readers know the
  reproduction matrix in the original report was internally
  inconsistent. Two new regression tests in
  `tests/multi_ca_anchor_repro.rs` (gm-tls) and
  `tests/multi_ca_anchor_chain_verify.rs` (gm-crypto) pin
  the iteration behaviour in both directions.

- **CRL signature BIT STRING walker** (gm-crypto 0.3.9 companion
  fix): `find_bitstring_in_outer` in
  `gm-crypto/src/x509/verify.rs` jumped past the declared
  length of any BIT STRING candidate whose content didn't
  match the target. On any CRL whose TBS contained an OID of
  length 3 (every standard CRL — `commonName` 2.5.4.3 =
  `06 03 55 04 03`, `CRL Number` 2.5.29.20 = `06 03 55 1d 14`)
  the walker treated the `06 03 ...` byte sequence as a fake
  BIT STRING of length 85, jumped 87 bytes forward, and sailed
  past the real signature BIT STRING at the end of the DER.
  Result: every CRL signature verification with a real-world
  CRL failed with "CRL signature BIT STRING data not found in
  outer DER", which made the multi-CA CRL lookup fix above
  untestable. Fixed by falling back to byte-by-byte scanning
  (`pos += 1`) on a candidate mismatch instead of jumping
  past the candidate's declared length.

## [0.2.2] - 2026-09-18

### Fixed

- **SM2 signature / public-key OID byte sequences corrected
  to canonical DER** (1.2.156.10197.1.501 / 1.2.156.10197.1.301).
  The `der::SM2_SIG_OID` and `der::SM2_PK_OID` constants carried
  byte sequences that encoded a different OID (`1.2.26620389.*`)
  with a dangling continuation byte — a malformed OID per X.690.
  Fixed to the canonical GM/T 38636-2020 §6.4.6 encoding so the
  handshake emits `SignatureScheme: sm2withsm3` with a parsable
  AlgorithmIdentifier OID.

### Changed

- README / README.en.md: documentation accuracy pass.
  - API Stability section now honestly states the crate is `< 1.0` and
    carries **no SemVer compatibility promise**; replaces the prior
    "will not introduce breaking changes within v0.x" claim that was
    false under SemVer semantics.
  - Performance Characteristics section removes the unreproducible
    µs / ns latency table; readers are pointed at `cargo bench --bench
    crypto_bench` instead, with the file's coverage area listed.
  - Added `accept_gm_rust_with_client_cert` to the public API listing
    (was missing from the README even though it shipped in 0.2.x).
  - Version string synced to `v0.2.1` (Cargo.toml).

## [0.2.1] - 2026-09-07

### Changed

- **Dependency bump**: `gm-crypto` requirement relaxed from `0.2.0`
  to `0.3` (caret range). No public API change in this crate.
  Required because `gm-crypto 0.3.0` adds the
  `Sm2EcdhKeypair::private_key_bytes()` method, which downstream
  callers (notably `gm-tlcp 0.2.2`'s `tlcp-strict` mode) need.

## [0.2.0] - 2026-09-05

**Headline change**: TLCP (GB/T 38636-2020) has been **extracted out of
`gm-tls`** into the standalone `gm-tlcp` crate. This is a **BREAKING
CHANGE** for any consumer that used `gm_tls::tlcp::*` or
`GmTlsStream::with_version(_, TLCP_VERSION_1_0)`. Under SemVer 0.x,
breaking changes bump the minor position, hence `0.1.0` → `0.2.0`.

Consumers of TLCP must now depend on the `gm-tlcp` crate directly:
```toml
[dependencies]
gm-tls = "0.2"
gm-tlcp = "0.1"
```

### Removed

- **BREAKING: TLCP support extracted out of `gm-tls`** into the
  standalone `gm-tlcp` crate (commit `28fbca1`). The TLCP protocol
  stack (handshake, record layer, dual-cert handling, session
  resumption, alert protocol) is no longer part in this crate. Code
  removals:
  - `gm-tls/src/tlcp.rs` deleted (~1600 LOC of pre-extraction TLCP
    code).
  - `gm-tls/Cargo.toml`: dropped the (now-circular) `gm-tlcp`
    dependency.
  - `gm-tls/tests/tlcp_integration_tests.rs` (1592 lines, the only
    in-workspace file that still imported `gm_tls::tlcp::*` and the
    broken `gm_tls::gm::GmTlsStream` bridge) migrated to
    `gm-tlcp/tests/integration_tlcp.rs`.
  - `gm_tls::tlcp::*` re-export shim removed outright (no deprecation
    cycle — the entire TLCP path moved out under the same major
    version).
  - `GmTlsStream::with_version(_, TLCP_VERSION_1_0)` bridge removed.

  Two **latent** TLCP bugs were exposed by the migration and fixed in
  the same commit:
  1. `TlcpStream::poll_read` GCM decrypt path was building the AAD
     from `seq || header (5 bytes)` instead of of the symmetric
     `seq || header[0..3] || pt_len_bytes` that the encrypt side
     produces, AND was passing the explicit-nonce + body as a
     single `ct` to GCM (instead of the body alone, after stripping
     the 8-byte explicit nonce). Fixing the AAD and the split
     repairs in-memory `TlcpStream::new(... ECDHE_SM4_GCM_SM3)`
     round-trips that previously failed the GCM tag check.
  2. `connect_tlcp_with_context` / `accept_tlcp_with_context` (the
     simulated-helper paths the in-memory tests rely on) bypass
     the cert step, which now violates the post-PR5 state-machine
     invariant `derive_master_secret -> ServerCertsReceived |
     KeyExchange`. Both helpers install a placeholder cert pair
     so the invariant holds.

  **Note on inert surface**: two non-functional references to
  TLCP remain in `gm-tls/src/der.rs`:
  - `pub const VERSION_TLCP_1_0: [u8; 2] = [0x01, 0x01];`
  - `pub enum ProtocolVersion { ..., TLCP1_0 }`
  These are **inert type declarations** with no protocol code
  behind them. They are intentionally retained for protocol
  detection use cases (network monitoring, log analysis) that
  need to distinguish TLS 1.3 records from TLCP records without
  depending on the full TLCP stack. Removing them would be an
  additional breaking change for those users, with no functional
  benefit.

- **`bincode` dependency** (was flagged unmaintained, see
  [RUSTSEC-2025-0141](https://rustsec.org/advisories/RUSTSEC-2025-0141)).
  Replaced by [`postcard`](https://crates.io/crates/postcard) for
  in-process session-ticket serialization. No public API change;
  the swap is transparent to consumers.

### Changed

- **Cargo.toml `description`**: updated from
  `"GM/TLS (国密TLS) core library with SM2/SM3/SM4 support"` to
  `"TLS 1.3 core library with SM (国密) cipher suites — SM2/SM3/SM4,
  optional gRPC integration. TLCP (GB/T 38636-2020) lives in the
  standalone gm-tlcp crate."`. The old string implied TLCP was
  still in this crate.
- **Cargo.toml `keywords`**: updated from
  `["tls", "gmtls", "gm", "sm2", "cryptography"]` to
  `["tls13", "sm2", "sm3", "sm4", "cryptography"]`
  (5 entries, the crates.io maximum). The `"gmtls"` term was
  ambiguous post-split; `"tls"` alone was too generic; `"tls13"`
  and `"tls1.3"` were redundant (kept the more-searchable
  `"tls13"`).
- **Dependency requirement**: `gm-crypto` bumped from `0.1` → `0.2`
  in `gm-tls/Cargo.toml`. gm-crypto 0.2.0 is fully
  backwards-compatible per SemVer, so this is not a breaking
  change.

### Dependencies

- `gm-ca` and `gm-http-client` (workspace members that depend on
  this crate) have had their `gm-tls = "..."` version requirement
  bumped from `"0.1.0"` to `"0.2.0"` in their local Cargo.toml.
  No published version of `gm-ca` or `gm-http-client` is being
  released alongside this — only the workspace-local source is
  updated, so they will pick up gm-tls 0.2.0 on their next
  release.

### Test status (gm-tls 0.2.0)

- 14 lib unit tests pass
- 6 integration test files: 159 pass / 12 ignored (sqlite + property
  fixtures require running infrastructure)
- 5 doctests pass / 3 ignored
- Total: **175 pass / 0 fail / 15 ignored**
- `cargo +nightly clippy --all-targets`: clean (no warnings)
- `cargo build --release`: clean
- `cargo doc --no-deps`: clean

## [0.1.0] - 2026-04-14

### Added
- Initial release of gm-tls
- SM2/SM3/SM4 cryptographic primitives via gm-crypto
- GM/TLS handshake protocol implementation
- SM4-GCM record layer encryption/decryption
- Certificate chain validation (SM2 signatures)
- Finished message signing and verification
- mTLS (mutual TLS) support
- Async I/O support via Tokio
- Comprehensive test suite (141 tests)
- Fuzzing infrastructure
- Performance benchmarks
- Security assessment report
- GitHub Actions CI/CD

### Security
- Uses OS CSPRNG for key generation (OsRng)
- Constant-time signature verification
- GCM authentication before decryption

### Known Limitations
- `bincode` dependency is unmaintained (see RUSTSEC-2025-0141)
- No session resumption support
- No 0-RTT support
- Domain validation is case-insensitive only
[Unreleased]: https://github.com/GM-Engineers/gm/compare/main...HEAD
[0.2.17]: https://github.com/GM-Engineers/gm/compare/gm-tls-v0.2.16...gm-tls-v0.2.17
[0.2.1]: https://github.com/GM-Engineers/gm/compare/gm-tls-v0.2.0...gm-tls-v0.2.1
[0.2.0]: https://github.com/GM-Engineers/gm/releases/tag/gm-tls-v0.2.0
