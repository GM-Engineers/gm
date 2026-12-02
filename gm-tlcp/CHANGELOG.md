# Changelog

All notable changes to the `gm-tlcp` crate will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.8.2] - 2026-12-02

### Changed

- The `gm-crypto` dependency requirement moves from `^0.3` to `^0.4`.
  `gm-crypto 0.4.0` splits its algorithm families into individual Cargo
  features; `gm-tlcp` keeps the default feature set, so its own public API is
  unchanged.

### Tested against

- `gm-crypto 0.4.0` — the sibling-crate version this release was built and
  tested against (the dependency requirement is `^0.4`).
- `gm-sm9-rs 0.1.2` — the sibling-crate version this release was built and
  tested against (the dependency requirement is `^0.1`).
- `gm-ca 0.4.4` — the sibling-crate version this release was built and
  tested against (the dependency requirement is `^0.4`).

## [0.8.1] - 2026-10-26

### Changed

- The `gm-crypto` dependency requirement moves from `^0.3.12` to
  `^0.3.13` (still a caret range inside `0.3.x`). `gm-crypto 0.3.13` is
  a documentation-only release, so no code change is required on the
  consumer side.

### Tested against

- `gm-crypto 0.3.13` — the sibling-crate version this release was built
  and tested against (the dependency requirement is `^0.3.13`).

## [0.8.0] - 2026-10-26

### Tested against

- `gm-crypto 0.3.12` — the sibling-crate version this release was built
  and tested against (the dependency requirement is `^0.3.12`).

### Added

- **Intermediate CA certificate chain transmission & verification.**
  `TlcpCertPair::to_certificate_message` now serializes the full
  `[sign_leaf, enc_leaf, ...sign_chain, ...enc_chain]` layout and
  `from_certificate_message` retains the trailing CA entries instead of
  truncating to the two leaves. `TlcpAcceptor::with_sign_cert_chain` /
  `with_enc_cert_chain` let a server send its intermediates; the
  connector and acceptor feed the received intermediates into chain
  building and the CRL-issuer lookup, so a root-only trust anchor can
  now validate `leaf → intermediate → root`.
- **Encrypted PKCS#8 client keys.** `TlcpConnector` now accepts an
  encrypted (`-----BEGIN ENCRYPTED PRIVATE KEY-----`) client sign/enc
  key PEM and decrypts it with the password passed to
  `with_client_certs` (falling back to the documented `P@ssw0rd`
  default), wiring up the previously unused `client_sign_key_password`
  field. A failure reports both the plaintext-parse and decryption
  causes.
- **Enc-cert KeyUsage enforcement.** Both the connector and acceptor
  now validate the TLCP encryption certificate's KeyUsage via the new
  gm-crypto `CertRole::TlcEncServer` / `TlcEncClient`: when a KeyUsage
  is present it must assert `keyAgreement` / `keyEncipherment`
  (GB/T 38636-2020 §6.4.6.1.2 b). Certs that omit KeyUsage stay
  accepted, preserving GmSSL / Tongsuo interop.
- **Opt-in strict-CRL issuer coverage.**
  `TlcpConnector::with_strict_crl` / `TlcpAcceptor::with_strict_crl`
  fail the handshake closed when any non-self-signed certificate in the
  verified chain has no matching issuer CRL. Default `false` keeps the
  existing per-CRL behaviour.

### Changed

- **Breaking:** `TlcpConnector::connect()` no longer silently degrades
  to the deprecated, no-server-verification `connect_tlcp()` path when
  no server signing key has been pinned. It now returns an explicit
  error; callers who genuinely want the unauthenticated legacy
  behaviour must invoke `connect_tlcp()` directly so the security-
  critical choice is visible at the call site.

## [0.7.4] - 2026-09-26

### Added

- **TLCP handshake total counter + duration histogram**
  (PR-4.26 / mirror of gm-tls PR-4.10 + PR-4.25):
  - new `gmtlcp_handshakes_total{role, result}` counter
    (PR-4.10 semantics): increments once per handshake
    with `result="success"` or `result="error"`.
  - new `gmtlcp_handshake_duration_seconds{role}`
    histogram (PR-4.10 semantics): records elapsed
    wall-clock seconds for every handshake. P50/P95/P99
    quantiles become queryable in Grafana via the
    standard `histogram_quantile()` operator.
  - new `gm_tlcp::metrics::describe_metrics()` function
    that registers Prometheus `describe_counter!` /
    `describe_histogram!` descriptors at application
    startup; mirrors `gm_tls::metrics::describe_metrics`.
- **RAII `HandshakeTimer` guard** (PR-4.26): mirror of
  `gm_tls::metrics::HandshakeTimer` (PR-4.25). The timer
  starts at construction and **automatically records on
  drop** with `result="error"` (the conservative default —
  every handshake that did not explicitly call
  [`HandshakeTimer::finish`] with `result="success"`
  counts as an error in metrics). Eliminates the
  under-counting class of bug where each `?` early-return
  inside the handshake coroutine must remember to call
  `timer.finish("error")` manually.
  - Wired into the top-level entry points
    `TlcpConnector::connect` (role "client") and
    `TlcpAcceptor::accept` (role "server"). The success
    path calls `timer.finish("success")`; the error
    path drops `timer` and gets `result="error"` via
    the `Drop` impl.
  - **Idempotency**: explicit `finish()` calls continue
    to work. A private `recorded: Option<String>` field
    ensures that both `finish()` and `Drop` funnel
    through one `record()` helper and emit exactly one
    counter + histogram pair per handshake.
  - **PR-4.26 unit tests** (4) in
    `mod pr426_handshake_timer_raii_tests`: pin that
    dropping a timer without `finish()` does not panic,
    that `finish("success")` and `finish("error")` are
    still callable, and that 64 concurrent timer drops
    do not deadlock.
- **End-to-end RAII emission coverage**: the existing
  PR-4.24 loopback tests in
  `tests/handshake_timeout.rs` now also exercise the
  Drop path: `pr424_accept_times_out_on_slow_client`
  triggers a 1s `tokio::time::timeout`, after which the
  timer drops → records `result="error"` without manual
  intervention.

### Changed

- **gm-tlcp bumped to 0.7.4** (from 0.7.3); the new
  metrics (`gmtlcp_handshakes_total`,
  `gmtlcp_handshake_duration_seconds`), the new RAII
  `HandshakeTimer` struct, and the new
  `describe_metrics()` function are observable. No public
  function signatures were broken.
- **Top-level entry points** `TlcpConnector::connect`
  and `TlcpAcceptor::accept` now also emit
  `gmtlcp_handshakes_total{role, result}` +
  `gmtlcp_handshake_duration_seconds{role}` in addition
  to the existing `gmtlcp_handshake_errors_total{role,
  code}` (PR-4.22). Operators get a single source of
  truth for handshake success / error rate and latency,
  with the same label sets as `gm-tls` (so dashboards
  can aggregate both crates via the `gmtl{s,c}p_`
  metric name prefix).

### Added (prior)

- **TLCP handshake wall-clock timeout** (PR-4.24 / P2-12):
  new `TlcpConnector::handshake_timeout: Duration` and
  `TlcpAcceptor::handshake_timeout: Duration` fields with
  default **30 seconds** (mirror of gm-tls PR-4.23), plus
  `with_handshake_timeout(Duration)` builders on both.
  The timeout is wrapped around the inner handshake
  coroutine via `tokio::time::timeout`; on expiry the
  handshake returns
  [`TlcpError::HandshakeFailed`]("handshake timeout
  after Ns ..."), which is automatically classified as
  `TlcpErrorCode::HandshakeFailed` by the PR-4.22
  metric (`gmtlcp_handshake_errors_total{role, code}`
  — see also below). Pass `Duration::ZERO` to
  disable the timeout entirely (tests only — **not
  recommended in production**).
  - Slowloris-style DoS mitigation: an attacker who
    opens a TCP connection and then dribbles bytes
    is now terminated after `handshake_timeout`
    even if the underlying TCP read/write would
    otherwise block indefinitely.
  - Wired through the top-level entry points
    `TlcpConnector::connect` (role "client") and
    `TlcpAcceptor::accept` (role "server"). Inner
    paths `connect_with_certs` / `accept_with_certs`
    remain unwrapped (they are reached only through
    the outer entry points, which already emit
    PR-4.22 metrics).
  - tokio `time` feature is now required: the
    `tokio = { version = "1", features = ["io-util",
    "net", "sync", "time"] }` line in `Cargo.toml`
    adds the `time` feature.
- **PR-4.24 unit tests** (4): pin the
  `handshake_timeout = Duration::from_secs(30)`
  default on both `TlcpConnector` and `TlcpAcceptor`,
  and verify the `with_handshake_timeout` builder
  propagates the supplied value (incl. `ZERO`)
  (mod `tests::pr424_handshake_timeout_*` in
  `tlcp/mod.rs`).
- **PR-4.24 loopback integration tests**
  (`tests/handshake_timeout.rs`, 2 tests):
  - `pr424_accept_times_out_on_slow_client`:
    server-side timeout fires after 1s when the
    client sends 1 byte and stalls; asserts the
    error message contains `"handshake timeout"`
    and the elapsed wall-clock time is in
    `[0.9s, 4s]`.
  - `pr424_zero_timeout_disables_check`:
    `Duration::ZERO` does NOT cause the handshake
    to fail when both sides complete normally.
    Configures full GMCA mTLS dual-cert chain to
    exercise the production code path.

### Changed

- **gm-tlcp bumped to 0.7.3** (from 0.7.2); the new
  `with_handshake_timeout` builders and the
  `handshake_timeout` fields on both `TlcpConnector`
  and `TlcpAcceptor` are observable. No public
  function signatures were broken. **Behavioral
  change**: pre-PR-4.24 the TLCP handshake had no
  wall-clock timeout (Slowloris-vulnerable); with
  the 0.7.3 default, the handshake now terminates
  after 30s of inactivity on either side. Operators
  that rely on longer timeouts should call
  `with_handshake_timeout(Duration::from_secs(N))`
  with `N > 30` at config-build time, or
  `Duration::ZERO` for the pre-PR-4.24 unbounded
  behavior (tests only).
- **Dependency change**: `tokio = { version = "1",
  features = ["io-util", "net", "sync", "time"] }`
  — adds the `time` feature required by the new
  `tokio::time::timeout` wrap. No version bump on
  the `tokio` crate itself.

### Added (prior)

- **`gmtlcp_handshake_errors_total{role, code}` counter** (PR-4.22):
  new Prometheus counter that lets operators slice TLCP handshake
  failures by structured [`TlcpErrorCode`] (introduced in PR-4.21).
  Wire through:
  - `gm_tlcp::metrics::record_handshake_error_code(role, code)`
  - Emitted from `TlcpConnector::connect` / `TlcpAcceptor::accept`
    (the top-level entry points). `code` label uses
    [`TlcpErrorCode`]'s `Debug` representation (`Cipher`,
    `HandshakeMessageParse`, `Sm2Key`,
    `CertificateVerificationFailed`, etc.) so dashboards can alert
    on differentiated subsystems independently.
- **PR-4.22 unit tests**: 4 new tests in
  `metrics::pr422_record_handshake_error_code_tests` covering
  variant → code mapping, Display distinctness, and
  thread-safety.

### Changed

- **gm-tlcp bumped to 0.7.2** (from 0.7.1); the new public
  function `record_handshake_error_code` and the new counter
  `gmtlcp_handshake_errors_total` are observable. No public
  function signatures were broken; `gmtlcp_bytes_transferred_total`
  continues to be emitted unchanged for backward compatibility.

- **`TlcpErrorCode`** (PR-4.21): new structured error code enum
  with 13 variants covering all `TlcpError` failure modes
  (`HandshakeFailed`, `HandshakeMessageParse`, `Cipher`, `Sm2Key`,
  `CertificateVerificationFailed`, `SequenceOverflow`, `NonceReuse`,
  `InvalidHandshakeType`, `InvalidMessage`, `InvalidState`,
  `ParseError`, `TlsRecordError`, `IoError`). Use `e.code()` to
  get the code for programmatic error handling and metrics labels.
- **`TlcpError::code()`** (PR-4.21): new method returning a
  `TlcpErrorCode` for any `TlcpError`. Marked as the canonical way
  to classify errors for observability (replaces ad-hoc `Display`
  substring matching).
- **Four typed `TlcpError` variants** (PR-4.21): `CipherError`,
  `HandshakeMessageParse`, `Sm2KeyError`, `CertificateVerificationFailed`
  to replace ~30 call sites that previously constructed
  `TlcpError::HandshakeFailed(format!(...))`. New variants give
  operators differentiated metrics (e.g. "cipher error rate" alerts
  can be set independently of "handshake parse error rate").
- **PR-4.21 unit tests**: 10 new tests in
  `error::pr421_error_code_tests` covering variant → code mapping,
  Display distinctness, and back-compat with `From<gm_crypto::CryptoError>`
  / `From<std::io::Error>`.

### Changed

- **`TlcpConnector::with_expected_uri(String)`** (PR-2.4): pins the
  server's sign-leaf URI SAN (SPIFFE ID) per
  `gm_crypto::x509::verify::validate_uri_only`. Runs after the chain
  verification step (gm-crypto 0.3.6+); orthogonal to the existing
  DNS-hostname `with_server_name` builder.
- **`TlcpConnector::with_distid_policy(DistidPolicy)`** +
  **`TlcpAcceptor::with_distid_policy(DistidPolicy)`** (PR-2.4):
  overrides the SM2 signature distid policy for chain verification
  (gm-crypto 0.3.5+). Default `None` retains `Strict` (only the
  GM/T standard distid `"1234567812345678"` is accepted). Pass
  `DistidPolicy::Permissive { fallback_distids: vec![""] }` for
  OpenSSL 3.x interop.

### Changed

- All three internal `verify_against_anchors` call sites (sign-leaf,
  enc-leaf server-side; client-side accept) now route through the
  policy-aware `verify_against_anchors_with_distid_policy` entry
  point, defaulting to `DistidPolicy::Strict` when the operator
  doesn't configure an override.
- **gm-tlcp bumped to 0.7.0** (from 0.6.6); the new builder methods
  on `TlcpConnector` / `TlcpAcceptor` are observable on the public
  type surface. gm-crypto dependency floor is now `^0.3.6` (the new
  builders depend on `DistidPolicy` and `validate_uri_only` /
  `UriMatchPolicy` introduced in 0.3.5 / 0.3.6).

### Security

- The connector's sign-leaf verification now additionally enforces
  SPIFFE ID matching when `with_expected_uri` is configured. A forged
  leaf with a valid SPIFFE ID but invalid signature still fails
  closed at the chain step (URI check runs *after* chain verification).

## [0.6.6] - 2026-09-18

### Fixed

- **Legacy-path PKI-missing warnings are now routed through the
  `log` facade, not stderr.** Previously, when `TlcpConnector`
  or `TlcpAcceptor` received a cert chain without a configured
  anchor set, the library wrote a one-shot warning directly to
  stderr via `eprintln!`. This polluted caller output, could not
  be silenced or routed by the host's logging pipeline, and
  contradicted the crate's documented "emit-only, host
  handles persistence" policy. The two call sites in
  `tlcp/mod.rs` (server-cert validation, client-cert validation)
  now emit `log::warn!`. Host applications can capture, silence,
  or persist the warning by installing any `log`-compatible
  subscriber (env_logger, tracing-subscriber, slog, etc.). The
  `log = "0.4"` dependency has been added to `gm-tlcp`'s direct
  deps (facade only; no implementation bundled). See NEW-5 in
  `2026-09-18-gm-tlcp-fix-verification-v2.md`.

- **Test-only: stale comment in `gm_tlcp_loopback.rs`**
  (`gm_tlcp_acceptor_accepts_unrelated_client_cert_without_trust_anchor`)
  referred to `with_client_ca_chain` as *"does not exist yet (Phase E)"*
  and an unrealised *"Phase F#7"* inverted-contract test. Both are
  long-since shipped (`f02_client_cert_from_unrelated_ca_rejected`
  is the inverted contract). The comment now describes the two
  tests as paired positive/negative controls guarding against
  silent regression in either direction. Variable names and the
  baseline message label were also renamed away from `phase-c`
  to reflect the legacy-path contract they pin.

### Added

### Changed

### Documented

### Security

## [0.6.5] - 2026-09-18

### Added — opt-in PKI / hostname validation (Phases B/C/D/E/F/G)

Resolves the **8 cert-verification findings** (`T1–T8`) from the
2026-09-17 review (`process/reviews/2026-09-17-gm-tlcp-cert-verification-findings.md`).
Phase E was already shipped for the basic API; this release closes
the loop with stricter policy, missing-API coverage, and tests.

**Surface change** — three new opt-in builder methods:

| Method | Phase | Effect |
|--------|-------|--------|
| `TlcpConnector::with_server_ca_chain(Vec<Vec<u8>>)` | E | Verify server sign + enc leaves chain to one of the configured anchors. |
| `TlcpConnector::with_server_name(&str)` | E | Verify server sign leaf's SAN/CN matches (case-insensitive). **Runs independently of anchors.** |
| `TlcpAcceptor::with_client_ca_chain(Vec<Vec<u8>>)` | E | Verify client leaves chain to one of the configured anchors. |

Plus `TlcpStream::server_certificates()` /
`TlcpStream::client_certificates()` getters for out-of-band PKI
inspection (Phase B).

**Policy**:

- Default = silent accept + one-shot warning. Callers opt into
  PKI enforcement explicitly.
- Anchors configured + **empty** chain → REJECT (auth required
  but not provided). Previously the legacy "anonymous peer"
  RFC 5246 clause silently disabled validation; this is now
  reserved for the no-anchor path.
- Hostname check is independent of anchors — fixing an
  audit-identified interaction bug.
- Missing server signing cert → REJECT (we need it for SKE pin
  + hostname + PKI; was a fail-open hole).

**Cross-crate refactor** (Phases D-1 / D-2): the X.509 chain
validation logic was lifted out of `gm-tls` into a new
`gm_crypto::x509::verify` module. The behavior is unchanged for
existing `gm-tls` users (`gm-tls/src/cert_verify.rs` is now a
thin shim re-exporting from `gm-crypto`); the new
`verify_against_anchors(leaf_chain, anchors, now, expected_domain)`
entry point is what `gm-tlcp` consumes.

**Tests** — new `tests/gm_tlcp_cert_verify_negative.rs` covering
8 negative cases:

1. Self-signed client cert + configured anchor
2. Client cert from unrelated CA
3. Expired client cert
4. Not-yet-valid client cert
5. Tampered signature byte
6. Non-CA intermediate in 2-element chain
7. *(#[ignore]'d)* Empty client chain + configured anchor (waiting
   on a separate connector wire-format fix to emit empty
   Certificate handshake messages)
8. Server hostname mismatch

#### Known limitations (documented for users)

- **Chain walking is single-path, peer-supplied**: `verify_against_anchors`
  walks `leaf → intermediate_1 → ... → root` linearly through the
  peer's chain, and tries the root against each configured anchor.
  Per-link validation includes SM2 signature, validity period,
  basicConstraints CA:TRUE, **pathLenConstraint** (Phase H), and
  **KeyUsage / ExtendedKeyUsage** enforcement per role (Phase H).
  What is NOT yet supported: building candidate paths from a leaf
  without intermediates (peers MUST send their intermediate CAs),
  RFC 5280 §4.2.1.10 nameConstraints, RFC 5280 §5.4.2.1 policyConstraints.
- **CRL checking is not yet implemented** — separate work item
  (CRL fetching, caching, signature verification, nextUpdate
  freshness).
- The empty-`Certificate` wire-format gap (Phase F #7) is
  tracked as a separate work item.
- IDN/Punycode normalization: now supported (Phase I). Operator
  input is normalized to ASCII/Punycode via UTS #46 + RFC 3492
  (`idna` crate) before comparison; SAN/CN entries are already
  IA5String per RFC 5280 §4.2.1.6 so they pass through unchanged.
  `with_server_name("中国.gov.cn")` now matches a cert whose SAN
  is `xn--fiqs8s.gov.cn`.

#### Verification

- `cargo +stable fmt --check`: clean
- `cargo +stable clippy --tests --features tlcp-profiles -- -D warnings`: clean
- `cargo +stable test --features tlcp-profiles`:
  - lib: 125 passed
  - `gm_tlcp_cert_verify_negative`: 12 passed (8 negative + 4 support)
  - `gm_tlcp_loopback`: 14 passed
  - `integration_tlcp`: 32 passed (5 ignored)
  - `gmssl_interop`: 4 passed (7 ignored, env-only)
  - doctests: 10 passed (3 ignored)

### Documented — R-14 stale-comment cleanup (Phase 14)

Phase 14 (R-14) is a docs-only cleanup. The post-Phase-13 audit
uncovered 4 stale "not yet implemented" / "pending R-X" comments in
production source that contradicted the actual code (the
functionality has been shipped since gm-tlcp 0.4.0 / 0.5.3 / 0.6.0
and is covered by 16 in-process loopback tests + 125 unit tests).
Leaving them in would mislead future contributors reading
handshake-server.rs or cipher_suite.rs.

#### Comment changes

| File | Line | Was | Now |
|---|---|---|---|
| `cipher_suite.rs` | 15–16 | "SM9 IBSDH dynamic suites E055/E015 (added in gm-tlcp 0.5.3, R-4.2). RSA suites E019 / E01C / E059 / E05A pending R-5 / gm-tlcp 0.6.0." | Full 12-suite table with "implemented" column citing each suite's release version + R-X reference. |
| `cipher_suite.rs` | 54–56 (Ibsdh) | "SM9 IBSDH ... Not yet implemented; pending R-4.1 / gm-tlcp 0.5.1." | "Implemented in gm-tlcp 0.5.3 / R-4.2." |
| `cipher_suite.rs` | 58–61 (Rsa) | "RSA: ... (Pending R-5 / gm-tlcp 0.6.0.)" | "RSA: ... Implemented in gm-tlcp 0.6.0 / R-5. R-7 in 0.6.2 added the spec-mandated single-Certificate layout." |
| `mod.rs` | 3170–3174 (suite dispatch) | "Ibsdh / Rsa → still pending R-4.2 / R-5 — keep the existing error returns in step 5 / step 8 below." | Per-suite list: ECDHE (R-1) / Ecc (R-3, 0.4.0) / Ibc (R-4, 0.5.0) / Ibsdh (R-4.2, 0.5.3) / Rsa (R-5, 0.6.0). |
| `mod.rs` | 3185 (static-ECC spec-default) | "(audit C-4 / R-3, not yet implemented — see step 8 error path)." | "(audit C-4 / R-3, implemented in gm-tlcp 0.4.0)." |
| `mod.rs` | 3262 (static-ECC R-3) | "(R-3, not yet implemented)." | "(R-3, implemented in gm-tlcp 0.4.0)." |

#### What is NOT changed (deliberate)

- Historical R-X references in *test names* (`rsaca_signer_e059_*`),
  *CHANGELOG entries* (R-4.1-hotfix, R-4.2, R-5, R-7, R-9, R-10,
  R-11, R-12, R-13), and *audit-trace comments* in `mod.rs`
  (e.g. L3948 "Closes audit C-4 (gm-tlcp 0.4.0 / R-3)") are
  preserved — they document the evolution of the codebase, not its
  current state.

- `mod.rs` L60–63 "Not implemented (out of scope for GB/T 38636-2020):
  0-RTT / Early Data / PSK / PSK-DHE modes" is preserved — those
  features genuinely are not in the standard.

- `handshake/server.rs:372` "Returns None if the handshake is not
  yet established" is English description of API semantics, not an
  implementation claim. Preserved.

#### Verification

All 7 verification gates preserved:

- `cargo +stable fmt --check` clean
- `cargo +stable clippy --lib --tests -- -D warnings` clean (default)
- `cargo +stable clippy --lib --tests --features tlcp-profiles -- -D warnings` clean
- `cargo +stable clippy --lib --tests --features tlcp-profiles,rsa -- -D warnings` clean
- `cargo +stable test --lib` 125 passed
- `cargo +stable test --features tlcp-profiles --test gm_tlcp_loopback` 13 passed
- `cargo +stable test --features tlcp-profiles,rsa --test gm_tlcp_loopback` 21 passed
- `cargo +stable test --test integration_tlcp` 32 passed
- `cargo +stable doc --no-deps` clean

#### Decision rationale

The stale comments survived three rounds of audit-driven fixes
(R-3 / R-4.2 / R-5) because the *code* was fixed but the *comments*
describing the future-tense work were never updated. Phase 14 closes
this gap in a single doc-only commit. Future contributors reading
the cipher-suite table or the SKE dispatch comment block now see
the actual implementation status instead of out-of-date "pending"
markers.

**Audit tally post-R-14**: 7 Critical resolved, 0 Critical blocked,
3 Major resolved, 0 Major blocked, 6 Minor resolved, 0 Minor blocked,
2 Doc resolved, 0 Doc blocked, **1 External-Upstream-Blocker (F4)**.

### Added — RFC 5280 §5 CRL revocation check (Phase J)

Closes the "CRL checking is not yet implemented" entry in the
Phase B/C/D/E/F/G "Known limitations" block. Each Phase J test
exercises one branch of the new opt-in revocation policy.

**Surface change** — four new opt-in builder methods + two
getters:

| Method | Effect |
|--------|--------|
| `TlcpConnector::with_server_crls(Vec<Vec<u8>>)` | Verify server sign + enc leaves are not revoked per any CRL in `crls`. |
| `TlcpConnector::server_crls()` | Read-only access to the configured CRLs. |
| `TlcpAcceptor::with_client_crls(Vec<Vec<u8>>)` | Verify client leaves are not revoked per any CRL in `crls`. |
| `TlcpAcceptor::client_crls()` | Read-only access to the configured CRLs. |

**Policy**:

- Default = no CRL checking (opt-in, consistent with Phase E).
- CRL signature MUST verify against the chain's matching issuer
  cert. CRLs whose issuer is not present in the chain are silently
  skipped (no false positives on unrelated-CRL inputs).
- A CRL is "fresh" iff `thisUpdate ≤ now ≤ nextUpdate` per RFC 5280
  §5.1.7.
- A serial-number match in the CRL = rejection of the handshake
  with `"certificate serial 0x... has been revoked per CRL"`.
- Operators are responsible for fetching CRLs out-of-band (typically
  HTTP from the CRL Distribution Points extension URL); we do not
  perform HTTP fetches internally to keep the implementation
  deterministic and to avoid network attack surface (SSRF, cache
  poisoning).

**Tests** — five new tests in
`tests/gm_tlcp_cert_verify_negative.rs` (now `j01–j05`):

| # | Scenario | Expected outcome |
|---|----------|------------------|
| j01 | CRL revokes server sign cert | Handshake rejected with "revoked per CRL" |
| j02 | CRL does NOT revoke any chain cert | Handshake accepted (positive control) |
| j03 | No CRL configured | Handshake accepted (no opt-in = no enforcement) |
| j04 | CRL from an unrelated CA (mismatched issuer DN) | Handshake accepted (silent skip) |
| j05 | CRL revokes client sign cert | Handshake rejected on acceptor side |

**Audit-fix in `gm-ca::cert::generate_crl`** (caught while wiring
Phase J tests against x509-parser 0.16). Two RFC 5280 §5.1/§5.2.3
encoding bugs in the gm-ca CRL generator, both of which produce
CRLs that x509-parser 0.16 rejects with `Eof`:

1. `tbs_version` was doubly-wrapped
   (`a0 05 02 03 02 01 01`). Per RFC 5280 §5.1 the version is a
   PLAIN INTEGER — `02 01 01` for v2.
2. CRL Number extension was missing the OCTET STRING wrapper
   around its INTEGER value. Per RFC 5280 §5.2.3, `extnValue`
   MUST be an OCTET STRING wrapping the inner DER encoding.
   Replaced with `build_extension(CRL_NUM_OID, false, &integer)`
   which correctly emits the wrapper.

Both fixes are byte-level correctness improvements, not behavior
changes — anyone depending on the previous output was depending
on a broken RFC 5280 §5 encoding.

**Bugfix in `gm-crypto::x509::verify::extract_crl_signature`**
(caught by the same audit). The hand-rolled DER walker was
computing "end of outer CRL content" rather than "end of TBS",
which crashed on the long-form outer length (e.g. `30 81 c9`,
always emitted by gm-ca's CRL). Replaced with a call that borrows
the BIT STRING's raw slice from the parsed
`CertificateRevocationList`.

#### Updated "Known limitations"

The Phase B/C/D/E/F/G "Known limitations" block listed:
> CRL checking is not yet implemented — separate work item
> (CRL fetching, caching, signature verification, nextUpdate
> freshness).

This release closes that line item. CRL **signature verification
and nextUpdate freshness are checked**; CRL **fetching and caching
remain operator responsibilities** (no HTTP fetcher in this crate).

#### Cross-crate dependency bumps

- `gm-crypto` 0.3.1 → 0.3.2 (new `check_revocations` API,
  `OwnedCert::from_der` / `from_pem_or_der` helpers, and
  `extract_crl_signature` bugfix)
- `gm-ca` 0.2.0 → 0.2.1 (the `generate_crl` audit-fix above;
  consumed as a dev-dep by `gm-tlcp` tests)

#### Verification

- `cargo +stable fmt --check`: clean
- `cargo +stable clippy --tests --features tlcp-profiles -- -D warnings`: clean
- `cargo +stable test --features tlcp-profiles`:
  - lib: 125 passed
  - `gm_tlcp_cert_verify_negative`: 19 passed (8 f0x negative +
    2 f0x positive + 5 j0x CRL + 4 support)
  - `gm_tlcp_loopback`: 14 passed
  - `integration_tlcp`: 32 passed (5 ignored)
  - `gmssl_interop`: 4 passed (7 ignored, env-only)
  - doctests: 10 passed (3 ignored)

## [0.6.4] - 2026-09-11

### Documented — R-13 test-quality hardening (Phase 13)

Phase 13 (R-13) closes the last 8-suite cert-quality gap surfaced by
the Phase 12 review: the 8 RSA in-process loopback tests were still
using a dummy 100-byte DER blob as the "Certificate" payload because
the connector step-5 SKE-verify path takes the cert bytes verbatim as
part of the signature input and does NOT extract the RSA pubkey from
the cert (the pubkey comes from `with_rsa_certs(server_rsa_pub)`
directly). With Phase 13, the RSA tests now use **real
`RsaCaSigner`-issued RSA certs** generated in-process — same
gm-ca-driven pipeline as Phase 12's SM2 ECDHE/ECC suite, but for the
RSA side.

#### File layout changes

| Pre-Phase-13 | Post-Phase-13 | Depends on |
|---|---|---|
| (did not exist) | `tests/support/rsa_cert_setup.rs` | (none) — in-process RSA cert gen via `gm-ca::RsaCaSigner` |

The new helper is gated on `tlcp-profiles + rsa` because both
`gm_ca::rsa_signer::RsaCaSigner` and
`gm_ca::profiles::tlcp::tlcp_server_rsa` live behind the `rsa`
feature flag in `gm-ca`. Phase 13 also adds a `rsa` feature on
gm-tlcp itself (`tlcp-profiles = [...]`, `rsa = ["gm-ca/rsa"]`) and
a `gm-der` dev-dependency for the manual PKCS#10 CSR construction.

#### Functional change — RSA in-process loopback now uses real certs

The 8 RSA in-process tests (R-5 dual-cert + R-7 single-cert ×
SM3-PRF / SHA256-PRF × GCM / CBC) now generate their cert chain via
`rsa_cert_setup::generate_rsa_test_certs`:

1. 2048-bit RSA CA keypair, self-signed root cert via
   `RsaCaSigner::self_sign_ca(3650, CertProfile::root_ca())`.
2. 2048-bit RSA leaf keypair, manual PKCS#10 CSR with
   `sha256WithRSAEncryption` signature (RFC 8017 §9.2), built via
   `gm-der` primitives.
3. `RsaCaSigner::sign_csr_with_profile(csr_pem, 365,
   tlcp_server_rsa())` → real RSA leaf cert (KU: digitalSignature
   + keyEncipherment, EKU: serverAuth).
4. PKCS#8 PEM bridge to `gm_tlcp::rsa_helpers::RsaKeyPair`.

The dummy 100-byte `(0..100u8).collect()` blob is removed from all 8
tests.

#### What is NOT changed (deliberate)

- **SM9 IBC / IBSDH tests** still use the `vec![0x01; 100]` /
  `vec![0x02; 100]` placeholder for the SM2 dual-cert slot on the
  acceptor side. Per audit Bug 3 (R-4.1-hotfix), the SM9 wire path
  does **NOT** consume the SM2 cert slot (no SM2 PKE / no SM2 sig);
  `accept_with_certs` only requires the cert slot to be *configured*,
  not *valid*. Filling it with a real gm-ca-issued SM2 cert would
  add cost without adding any verification value. The SM9 wire path
  itself is already verified end-to-end by the Phase 4 SM9 in-process
  loopback tests in `gm-ca/tests/tlcp_loopback.rs`.

- **KAP unit test** (`gm_tlcp_kap_pms_roundtrip_with_real_keys`)
  already used real `RsaCaSigner`-equivalent certs (via
  `gmca_cert_setup::generate_gmca_test_certs`) since Phase 12.

#### Cargo.toml changes

Added two `[dev-dependencies]` entries:

- `gm-der = { path = "../gm-der", version = "0.1" }` — used by
  `rsa_cert_setup` to construct the PKCS#10 CSR over the leaf RSA
  keypair (manual DER encoding — `gm-crypto` has no `RsaCsrBuilder`).

Added one `[features]` entry:

- `rsa = ["gm-ca/rsa"]` — gates the `rsa_cert_setup` module + the 8
  RSA in-process loopback tests.

#### Verification

All 7 verification gates preserved:

- `cargo +stable fmt --check` clean
- `cargo +stable clippy --lib --tests -- -D warnings` clean (default)
- `cargo +stable clippy --lib --tests --features tlcp-profiles -- -D warnings` clean
- `cargo +stable clippy --lib --tests --features tlcp-profiles,rsa -- -D warnings` clean
- `cargo +stable test --lib` 125 passed
- `cargo +stable test --features tlcp-profiles --test gm_tlcp_loopback` **13 passed** (KAP + 4 ECDHE/ECC + 4 SM9 + 0 RSA — RSA gated on `rsa` feature)
- `cargo +stable test --features tlcp-profiles,rsa --test gm_tlcp_loopback` **21 passed** (+ 8 RSA with real `RsaCaSigner` certs)
- `cargo +stable test --test integration_tlcp` 32 passed
- `cargo +stable test --features tlcp-profiles --test gmssl_interop` 4 passed + 7 ignored
- `cargo +stable doc --no-deps` clean

Note: the RSA tests now take ~40s instead of ~20s because each of the
8 tests issues a fresh 2048-bit RSA keypair twice (CA + leaf). On a
single host the per-test cost is ~5s; in CI we run them in series
under a 15-min job timeout, which is well within budget.

The 16 pre-existing `tlcp-profiles + tlcp-gmssl-compat` combination
failures are pre-Phase-12 behaviour (verified by stashing + re-running
`fd68b3b`); not a regression from this commit.

#### Decision rationale

Phase 12 took the SM2 ECDHE/ECC + KAP loopback off the `gmssl` CLI;
Phase 13 does the same for the RSA suites. The 4 SM9 suites are
deliberately left on dummy placeholders (see "What is NOT changed"
above) — strengthening those tests would add cost without changing
the verification surface, since the SM9 wire path does not consume
the SM2 cert slot.

**Audit tally post-R-13**: 7 Critical resolved, 0 Critical blocked,
3 Major resolved, 0 Major blocked, 6 Minor resolved, 0 Minor blocked,
2 Doc resolved, 0 Doc blocked, **1 External-Upstream-Blocker (F4)**.

### Documented — R-12 test infrastructure refactor (Phase 12)

Phase 12 (R-12) restructures `tests/support/` so that the integration-test
file naming matches the **binary each module depends on**. The pre-R-12
state conflated pure-Rust helpers with `gmssl` CLI wrappers inside a
single `cert_setup.rs`; the new layout separates them so a `grep gmssl_`
in `tests/` immediately reveals every helper that needs the GmSSL binary.

#### File layout changes

| Pre-Phase-12 | Post-Phase-12 | Depends on |
|---|---|---|
| `cert_setup.rs` (mixed) | `gmssl_cert_setup.rs` | `gmssl` CLI (sm2keygen / certgen / reqgen / reqsign) |
| `gmssl_key.rs` | `gmssl_pbes2_decoder.rs` | (none) — pure-Rust PBES2 envelope walker |
| `cert_setup::read_pem_to_der` | `pem_helpers.rs` | (none) — pure-Rust PEM/DER byte manipulation |
| `cert_setup::extract_uncompressed_pubkey_from_der` | **removed** | Replaced by `gm_crypto::x509::extract_sm2_pubkey_from_der` |
| (did not exist) | `gmca_cert_setup.rs` | (none) — in-process cert gen via `gm-ca::CaSigner` |

The module-level doc comment in `tests/support/mod.rs` now includes a
naming-convention table listing each module's external-binary dependency
and pure-Rust status, so future contributors can pick the right helper
without reading the source.

#### Functional change — in-process loopback no longer needs `gmssl` on PATH

The `tests/gm_tlcp_loopback.rs` SM2 ECDHE/ECC + KAP roundtrip tests
(no `#[ignore]`) now generate certs via `gmca_cert_setup::generate_gmca_test_certs`
(uses `gm-ca::CaSigner` + `gm_crypto::x509::CsrBuilder` in-process) instead
of spawning `gmssl sm2keygen`/`gmssl certgen`. Consequences:

- The `if !gmssl_present() { skip; }` guard at the top of the affected
  tests is removed; the tests now run unconditionally.
- The `PASSWORD` constant and `load_sm2_key_from_gmssl_pem` SM3-PBKDF2
  + SM4-CBC decryption are no longer needed for the loopback suite
  (helper remains available for the GmSSL interop tests, which still
  load GmSSL-generated PBES2 envelopes).
- The new helper is gated on the `tlcp-profiles` gm-tlcp feature
  (added in R-12) which enables `gm-ca` + the TLCP cert-profile
  presets. Default build (no features) compiles a smaller test binary
  because `gmca_cert_setup.rs` is `#[cfg]`-excluded.

The RSA (4 suites × dual-cert + single-cert + SHA-256 variants) and
SM9 IBC / IBSDH in-process tests **were already independent of the
`gmssl` CLI** (they use `RsaKeyPair::generate(2048)` and
`KgcMasterKey::generate()` respectively); Phase 12 formalizes that by
moving the same in-process-only code style to the SM2 ECDHE/ECC suite.

The `tests/gmssl_interop.rs` 6 wire-interop tests (all `#[ignore]`-d)
are intentionally untouched at the source-code level: they still spawn
real `gmssl tlcp_server` / `gmssl tlcp_client` processes for cross-
implementation handshake verification. Only the helper module paths
were renamed (`support::cert_setup::*` → `support::gmssl_cert_setup::*`,
`support::gmssl_key::*` → `support::gmssl_pbes2_decoder::*`).

#### Cargo.toml changes

Added two `[dev-dependencies]` entries:

- `gm-ca = { path = "../gm-ca", version = "0.2", default-features = false, features = ["tlcp-profiles"] }`
  — enables `gm_ca::profiles::tlcp::*` cert-profile presets.
- `pem = "3"` — `pem::parse` for extracting DER from PEM-encoded certs
  returned by `gm_ca::CaSigner` (declared explicitly because Cargo does
  not expose transitive deps to integration tests).

Added one `[features]` entry:

- `tlcp-profiles = ["gm-ca/tlcp-profiles"]` — gates the
  `gmca_cert_setup` module + the SM2 ECDHE/ECC loopback tests.

#### Verification

All 7 verification gates preserved:

- `cargo +stable fmt --check` clean
- `cargo +stable clippy --lib --tests -- -D warnings` clean
- `cargo +stable clippy --lib --tests --features tlcp-profiles -- -D warnings` clean
- `cargo +stable test --lib` 125 passed
- `cargo +stable test --test integration_tlcp` 32 passed
- `cargo +stable test --features tlcp-profiles --test gm_tlcp_loopback` **21 passed** (was 13)
  — the 5 Phase-12 Group-B tests (KAP unit + 4 ECDHE/ECC suites)
  now run unconditionally, no `gmssl` binary required.
- `cargo +stable test --features tlcp-profiles --test gmssl_interop` 4 passed + 7 ignored
- `cargo +stable doc --no-deps` clean

The 16 pre-existing `tlcp-profiles + tlcp-gmssl-compat` combination
failures (handshake timeouts under the deprecated `tlcp-gmssl-compat`
flag) are pre-R-12 behaviour (verified by stashing R-12 changes and
re-running `fd68b3b`); not a regression from this commit.

#### Decision rationale

The `cert_setup` → `gmssl_cert_setup` rename was driven by user
feedback during the Phase 12 plan review: file names should directly
encode the binary the helper depends on. Side effects:

- `grep -r gmssl_ gm-tlcp/tests/` immediately reveals every helper
  that needs the GmSSL binary on PATH (currently only the 6
  `gmssl_interop.rs` `#[ignore]` tests + the `extract_uncompressed_pubkey_works_on_gmssl_cert`
  support-module test).
- The `gmssl_pbes2_decoder.rs` rename removes a previous naming
  ambiguity (the old `gmssl_key.rs` only decoded GmSSL's PBES2
  envelope; it did not generate keys).
- The new `gmca_cert_setup.rs` makes the in-process path the
  **default** for new tests; the GmSSL interop helper is now the
  explicit "I'm talking to a real GmSSL process" choice.

**Audit tally post-R-12**: 7 Critical resolved, 0 Critical blocked,
3 Major resolved, 0 Major blocked, 6 Minor resolved, 0 Minor blocked,
2 Doc resolved, 0 Doc blocked, **1 External-Upstream-Blocker (F4)**.

### Documented — F4 External-Upstream-Blocker reclassification (R-9)

R-9 closes audit F4 (filed at v2-rev11 / R-8) with empirical evidence rather than a gm-tlcp code fix. Per [`gm-tlcp/interop/F4-DIAGNOSTIC-2026-09-09.md`](interop/F4-DIAGNOSTIC-2026-09-09.md), both processes were sampled mid-hang via `sample(1)`:

- **gmssl server** spent 99.6% of its hung time in `do_send_select -> __select` (data-loop echo path); no time in any actual record-encryption work.
- **gm-tlcp client** spent 100% in `mio::Selector::select` (tokio reactor parked, waiting for I/O readiness).
- `netstat` showed server recv-Q=59 (client data waiting in kernel buffer) and client recv-Q=0 (server echo never reached the client) — classic deadlock, not a wire-format mismatch.

The three record-layer hypotheses from R-8 (H1 GCM nonce per RFC 5288 §3, H2 GCM AAD per RFC 5246 §6.2.3.3, H3 CBC padding) are **eliminated by code-level comparison**. Strong hypothesis H-A: gmssl-master `tools/tlcp_server.c::do_send_select` state-machine bug — `tls_send` keeps returning `TLS_ERROR_SEND_AGAIN` while `__select` reports the socket writable. Both 500ms and 1500ms pre-write sleeps fail; this is a hard deadlock, not a timing race.

#### Code changes

None for gm-tlcp production source at the time of R-9. Only the `tests/gmssl_interop.rs::gmssl_tlcp_handshake_and_app_data` 500ms pre-write sleep comment is updated to reference the R-9.1 diagnostic and clarify that the sleep does NOT fix F4 (it remains a defensive no-op for the 500ms-1000ms post-handshake race window). Production `gm-tlcp 0.6.3` source unchanged at this point; no standalone version bump for R-9 alone. R-9 was bundled into 0.6.4 together with R-10 (also doc-only) and R-11 (the actual code change).

#### Action taken

F4 severity downgraded from `Critical` to `External-Upstream-Blocker` in `AUDIT-2026-09-06-v2.md` v2-rev12 (this revision). Tracking issue against gmssl-master to be opened (URL will be added once filed). The 7 `#[ignore]`-d `gmssl_interop.rs` tests remain `#[ignore]`-d; once gmssl-master resolves the deadlock, those tests can be re-evaluated for inclusion in CI.

#### Verification

All 7 verification gates preserved (no code changes to compile):
- `cargo +stable fmt --check` clean
- `cargo +stable clippy --lib --tests -- -D warnings` clean
- `cargo +stable test --lib` 125 passed (preserved)
- `cargo +stable test --test gm_tlcp_loopback` 13 passed (preserved)
- `cargo +stable test --test integration_tlcp` 32 passed (preserved)
- `cargo +stable doc --no-deps` clean
- `cargo +stable test --features tlcp-strict --lib` 125 passed (preserved)

**Audit tally post-R-9**: 7 Critical resolved, 0 Critical blocked, 3 Major resolved, 0 Major blocked, 6 Minor resolved, 0 Minor blocked, 2 Doc resolved, 0 Doc blocked, **1 External-Upstream-Blocker (F4)**.

### Documented — R-10 external upstream tracking closure (2026-09-10)

R-10 finished the external-upstream tracking loop that R-9 opened. No code change at the time of R-10; no standalone version bump. R-10 was bundled into 0.6.4 together with R-9 (also doc-only) and R-11 (the actual code change). Two upstream submissions, both verified via GitHub REST API before this commit:

#### R-10.1 — Tongsuo #836 state-machine NTLS rejection re-verified

Re-ran the R-8 harness against the Tongsuo 8.3.0 source tree + Docker-based `tongsuo-bin` (Ubuntu 22.04, static ELF, `/root/tongsuo`):

- **Path 1** (`-ntls -enable_ntls` only on server side) — client hangs at `statem_lib.c:101-105` short-circuit (`(0x0101 >> 8) == 0x01 ≠ SSL3_VERSION_MAJOR`); identical to PR8 evidence captured at PR-8 close-out.
- **Path 2** (`-ntls -enable_ntls` on both sides, current `gm-tlcp` SKE wire) — server returns `no shared cipher` at `ssl/statem_ntls/statem_srvr.c:1478`; client emits `SSL alert 40 handshake_failure` immediately. **Reproduced live on 2026-09-10** (record at `interop/tongsuo/upstream/R10-1-VERIFY-2026-09-10.md`).
- **Path 3** (regular `state_machine` path with `-ntls -enable_ntls`) — symmetric mirror of Path 2; same `no shared cipher` rejection. Documented but not re-run live (Path 2 is the canonical reproduction).

#### R-10.2 — Tongsuo #836 comment verified (already-submitted by user)

Confirmed via GitHub REST API that the 239-line `ISSUE-836-comment-bundled-repro-2026-09-06.md` was already manually submitted by EricZHANG1688 on **2026-09-06T06:03:33Z** (comment id **5557341448**). Tongsuo maintainer pr000000f replied on 2026-09-09 (comment id 5598372285) acknowledging the NTLS root cause ("NTLS handshake init reuses TLS protocol-version query function") and committed to fix #836 + open 2 sub-issues. pr000000f then opened sub-issues [#840](https://github.com/Tongsuo-Project/Tongsuo/issues/840) (Path 2) and [#841](https://github.com/Tongsuo-Project/Tongsuo/issues/841) (NTLS security level) on 2026-09-09; both currently "No description provided" placeholders. gm-tlcp will NOT populate these unsolicited.

#### R-9.4c — GmSSL #1920 filed (F4 deadlock upstream tracking)

Submitted https://github.com/guanzhi/GmSSL/issues/1920 on 2026-09-10 by EricZHANG1688 via `gh issue create -R guanzhi/GmSSL`. Body was first created from the 189-line draft `GmSSL-F4-ISSUE-DRAFT.md`; two scratch-pad lines (status meta + redundant H1) were trimmed via `awk 'NR>4'`, then the just-created issue was edited with `gh issue edit 1920 --body-file /tmp/gmssl-f4-body-clean.md` to swap in the clean 185-line body. WebFetch confirmed the issue renders cleanly from `## 标题 Title` onward. Full submission record at [`interop/R9-4C-SUBMISSION-RECORD.md`](interop/R9-4C-SUBMISSION-RECORD.md).

#### Audit doc updates (v2-rev12 → v2-rev13)

Four files updated, all doc-only:

- [`AUDIT-2026-09-06-v2.md`](interop/AUDIT-2026-09-06-v2.md): v2-rev13 header + F4 row + Final tally row all reference upstream URLs ([#1920](https://github.com/guanzhi/GmSSL/issues/1920), [#836](https://github.com/Tongsuo-Project/Tongsuo/issues/836), [#840](https://github.com/Tongsuo-Project/Tongsuo/issues/840), [#841](https://github.com/Tongsuo-Project/Tongsuo/issues/841)); "URL TBD" placeholders removed.
- [`TLCP-IMPLEMENTATION-COMPARISON.md`](interop/TLCP-IMPLEMENTATION-COMPARISON.md): entry #13 added (R-10 addendum); entry #12 updated with resolved upstream URL; §3.6 reference updated to v2-rev13.
- `README.md` (zh-CN): R-10 status bullet added; F4 deadlock line now references upstream tracker.
- `README.en.md`: F4 line updated with pinned upstream URL.

#### Verification

All 7 verification gates preserved (no code changes to compile):
- `cargo +stable fmt --check` clean
- `cargo +stable clippy --lib --tests -- -D warnings` clean
- `cargo +stable test --lib` 125 passed (preserved)
- `cargo +stable test --test gm_tlcp_loopback` 13 passed (preserved)
- `cargo +stable test --test integration_tlcp` 32 passed (preserved)
- `cargo +stable doc --no-deps` clean
- `cargo +stable test --features tlcp-strict --lib` 125 passed (preserved)

**Audit tally post-R-10 (unchanged from R-9)**: 7 Critical resolved, 0 Critical blocked, 3 Major resolved, 0 Major blocked, 6 Minor resolved, 0 Minor blocked, 2 Doc resolved, 0 Doc blocked, **1 External-Upstream-Blocker (F4) — now with pinned upstream URLs**.

#### Lessons captured

1. **Always verify external state via API before acting.** The R-10 plan
   initially mis-stated R-10.2 as "pending user authorization"; in
   fact the user had already submitted on 2026-09-06. Catching this
   earlier via GitHub REST API would have saved one round-trip. The
   corrective is: any plan that touches a long-lived external resource
   (upstream issue / PR / registry) must `curl /api/...` to confirm
   the latest state on the day of execution.

2. **Sub-issue placeholders require followup, not auto-population.**
   pr000000f opening #840 + #841 with empty bodies is a "I will
   populate later" signal. gm-tlcp's obligation is to wait, not to
   populate them with our own content. If they remain empty for
   >30 days, a polite ping is acceptable; unsolicited contribution
   is not.

### Fixed — ECDHE / static-ECC end-to-end loopback + 2 latent wire-format bugs (R-11)

Closes the long-standing 6-case gap on the GB/T 38636-2020 §6.4.5.2.1 表 2 standard cipher suites:
the 4 standard SM2 suites (ECDHE_SM4_GCM/CBC, ECC_SM4_GCM/CBC) and the 2 SHA-256-PRF RSA suites
(RSA_SM4_GCM_SHA256, RSA_SM4_CBC_SHA256) now each have a real in-process loopback regression
gate (`tests/gm_tlcp_loopback.rs`). Surfacing this gate caught **two latent wire-format bugs**
that had been hiding since the 0.3.x days:

1. **Server-side ECDHE PMS used the client's *sign* cert instead of the *enc* cert** for
   `Z_client` computation ([`src/tlcp/mod.rs`](src/tlcp/mod.rs) `accept_with_certs` step 8). The
   pre-fix code read `server_hs.client_certs.first()` (sign cert) when it should read
   `client_certs.get(1)` (enc cert) — the two are distinct SM2 keypairs in any
   `gmssl certgen` deployment. Symptom: `GCM decryption failed` / `CBC invalid padding` on
   the client's `Finished` record, every ECDHE handshake, with the master_secret diverging
   by exactly the Z_client difference (~32 bytes SM3 hash).
2. **Connector static-ECC `ClientKeyExchange` wire bytes always included a redundant `uint16`
   length prefix** ([`src/tlcp/mod.rs`](src/tlcp/mod.rs) `connect_with_certs` step 7.5), but
   the spec-default `TlcpClientKeyExchange::from_body` parser only strips the prefix under
   `--features tlcp-gmssl-compat`. In spec-default mode the encrypted PMS reached
   `Sm2Decryptor::decrypt` with a 2-byte leading length prefix, triggering
   `"ciphertext must start with 0x534D (versioned), 0x30 (DER), or 0x04 (raw C1||C3||C2)"` on
   every static-ECC handshake. Fixed by routing through `TlcpClientKeyExchange::new_ecc(.).to_bytes()`
   so the wire framing honours the active feature flag (matching how the ECDHE / RSA / IBC /
   IBSDH branches already worked).

### Added — end-to-end loopback regression gate for all 12 cipher suites

`tests/gm_tlcp_loopback.rs` now covers the full GB/T 38636-2020 表 2 suite set as
**gm-tlcp ↔ gm-tlcp in-process handshakes** over `tokio::io::duplex` (no `gmssl` CLI needed
for the RSA + SM9 paths; the ECDHE/ECC paths use the same `support::cert_setup::generate_test_certs`
helper as `tests/gmssl_interop.rs`):

| Suite ID | Loopback test |
|---|---|
| `0xE051` `ECDHE_SM4_GCM_SM3`   | `gm_tlcp_ecdhe_loopback_with_real_keys_gcm` (NEW) |
| `0xE011` `ECDHE_SM4_CBC_SM3`   | `gm_tlcp_ecdhe_loopback_with_real_keys_cbc` (NEW) |
| `0xE053` `ECC_SM4_GCM_SM3`     | `gm_tlcp_ecc_loopback_with_real_keys_gcm` (NEW) |
| `0xE013` `ECC_SM4_CBC_SM3`     | `gm_tlcp_ecc_loopback_with_real_keys_cbc` (NEW) |
| `0xE057` `IBC_SM4_GCM_SM3`     | `gm_tlcp_sm9_ibc_loopback_with_real_keys_gcm` (R-4.1-hotfix) |
| `0xE017` `IBC_SM4_CBC_SM3`     | `gm_tlcp_sm9_ibc_loopback_with_real_keys_cbc` (R-4.1-hotfix) |
| `0xE055` `IBSDH_SM4_GCM_SM3`   | `gm_tlcp_sm9_ibsdh_loopback_with_real_keys_gcm` (R-4.2) |
| `0xE015` `IBSDH_SM4_CBC_SM3`   | `gm_tlcp_sm9_ibsdh_loopback_with_real_keys_cbc` (R-4.2) |
| `0xE059` `RSA_SM4_GCM_SM3`     | `gm_tlcp_rsa_loopback_with_real_keys_gcm` + `gm_tlcp_rsa_single_cert_loopback_with_real_keys_gcm` (R-5 + R-7) |
| `0xE019` `RSA_SM4_CBC_SM3`     | `gm_tlcp_rsa_loopback_with_real_keys_cbc` + `gm_tlcp_rsa_single_cert_loopback_with_real_keys_cbc` (R-5 + R-7) |
| `0xE05A` `RSA_SM4_GCM_SHA256`  | `gm_tlcp_rsa_loopback_with_real_keys_gcm_sha256` + `gm_tlcp_rsa_single_cert_loopback_with_real_keys_gcm_sha256` (NEW) |
| `0xE01C` `RSA_SM4_CBC_SHA256`  | `gm_tlcp_rsa_loopback_with_real_keys_cbc_sha256` + `gm_tlcp_rsa_single_cert_loopback_with_real_keys_cbc_sha256` (NEW) |

Plus the pre-existing `gm_tlcp_kap_pms_roundtrip_with_real_keys` PMS-only KAT (audit's PR-A
regression gate) and 4 `support::*` unit tests = **21 tests total** (was 13). Each handshake-loopback
test wires `TlcpAcceptor` + `TlcpConnector` through `tokio::io::duplex`, completes the full handshake
for one suite, then exchanges a single app-data record round-trip to prove the record-layer keys
match on both sides (i.e. master_secret derivation was correct on both sides).

### Verification

- `cargo +stable fmt --check` clean
- `cargo +stable clippy --lib --tests --all-features -- -D warnings` clean (same gate as the
  audit's verification step)
- `cargo +stable test --lib` 125 passed (preserved — no new unit tests; this PR is loopback-only)
- `cargo +stable test --test gm_tlcp_loopback` **21 passed** (was 13; +8 = +6 cipher-suite tests +
  +0 already-counted PMA roundtrip + +4 support = 21)
- `cargo +stable test --test integration_tlcp` 32 passed (preserved; the 5 `#[ignore]`-d
  `test_tlcp_production_ecdhe_*` stubs remain `#[ignore]`-d — the real gate is now the
  `gm_tlcp_ecdhe_loopback_with_real_keys_*` / `gm_tlcp_ecc_loopback_with_real_keys_*`
  loopback tests, which use real X.509 certs instead of raw pubkey bytes)
- `cargo +stable doc --no-deps` clean

### Migration guide

None for gm-tlcp's wire format. The two bug fixes restore spec-mandated behaviour:

- The ECDHE PMS fix changes the *server's* `Z_client` derivation source from the client's
  sign-cert pubkey to the client's enc-cert pubkey. Peers that have been working with gm-tlcp
  ECDHE would have been failing already (the server's Finished-key derivation could not have
  agreed with the client's — see the symptoms above); this fix closes that latent gap.
- The static-ECC connector fix changes the *connector's* emitted CKE body from
  `[u16 prefix ‖ ciphertext]` (which `gmssl tlcp_server` master and any spec-strict peer
  reject in spec-default mode) to `[ciphertext]` (the spec-mandated layout). Any peer that
  was somehow working with the previous connector output was already accepting non-spec
  framing; switching to spec-mandated framing can onlyens improve interop.

No production API changed. `tlcp-gmssl-compat` mode is unaffected by both fixes
(the feature flag has been broken since 0.6.0 per audit C-2 / R-2; pre-existing
`#[ignore]` semantics remain).

## [0.6.3] - 2026-09-09

### Documented — GmSSL cross-impl interop verification (R-8)

Per AUDIT v2 §3.4 caveat ("CI green is structurally uninformative about TLCP interop"), the 7 `#[ignore]`-d `gmssl_interop.rs` tests have been structurally unverified since the audit started. R-8 closes this gap:

#### R-8 findings

- **F1 (env)**: Homebrew `gmssl` 3.1.1 (the only `gmssl` binary on most macOS dev machines) **lacks TLCP CLI support** — `tlcp_server -help` shows no `-verbose` / `-cipher_suite` flags; tests that assume those flags error out immediately. Fix path: build `gmssl-master` from source (~2 min via `cmake + make`).
- **F2 (confirmed C-1)**: gm-tlcp **default mode** CKE (spec-conformant ECParameters envelope `03 00 29 || 41 || pub`, no u16 prefix) is **incompatible** with `gmssl-master` CKE parser. gmssl master rejects with `alert(50: decode_error)` at the ClientKeyExchange step. Confirms audit C-1's "GmSSL prefix is opt-in via `tlcp-gmssl-compat`" status.
- **F3 (positive evidence — first cross-impl interop)**: With `--features tlcp-gmssl-compat`, gm-tlcp ↔ gmssl master **HANDSHAKE COMPLETES SUCCESSFULLY** end-to-end for `TLS_ECDHE_SM4_GCM_SM3` (E051): full 9-message exchange (ClientHello → ServerHello → Certificate → SKE → SHD → Certificate → CKE → CertVerify → CCS → Finished → CCS → Finished) succeeds, gmssl's transcript hash matches, both sides arrive at the post-handshake data state. This is the **first positive cross-impl interop evidence** for gm-tlcp since the audit started. Closes the §3.4 "structurally uninformative" caveat with concrete handshake evidence.
- **F4 (NEW Critical finding, filed)**: After the successful handshake, the subsequent application-data exchange (`write_application_data` + `read_application_data`) hangs indefinitely. gmssl server spins at 95% CPU in `do_send_select -> tls_send` retry loop. The hang is in the **post-handshake record-layer framing** — likely a GCM nonce / AAD / record-payload-length encoding mismatch that prevents the encrypted application-data records from being parsed on the receive end. Scope: R-9 investigation.

#### Code changes

None. R-8 is documentation-only — the audit-doc is updated to reflect the new findings, but no code is changed. The 7 `#[ignore]`-d interop tests remain `#[ignore]` (they require a built `gmssl-master` binary on `PATH`); once F4 is fixed in R-9 and the data exchange works, the `#[ignore]` attributes can be removed (a follow-up decision).

#### Migration guide

No migration required. `gm-tlcp 0.6.3` is identical to `gm-tlcp 0.6.2` at the code level; only the audit doc + CHANGELOG + README + COMPARISON are updated.

#### F4 follow-up (R-9 scope)

Per R-8 plan §3.2 and AUDIT v2-rev11, F4 is the next Critical audit finding. R-9 will investigate the post-handshake record-layer framing mismatch between gm-tlcp and gmssl-master. Candidates:

1. **GCM nonce layout** — gm-tlcp might derive the 12-byte nonce as `salt(4) || implicit-IV(8)` per RFC 5288, while gmssl might use a different layout. Per RFC 5288 §3: "The 64-bit salt is derived from the client_write_IV / server_write_IV; the 12-byte nonce is salt XOR explicit_nonce(8)". gm-tlcp's `record_layer.rs` would need to be checked.
2. **AAD construction** — per RFC 5246 §6.2.3.3, AAD = `seq_num(8) || type(1) || version(2) || length(2)`. If gm-tlcp uses length differently (e.g., plaintext length vs ciphertext length), gmssl would reject the GCM tag.
3. **CBC padding** — TLS 1.2 / TLCP uses PKCS#7-style padding with a MAC. If gm-tlcp's MAC-then-encrypt ordering is reversed, gmssl would reject the record.

R-9 will narrow down which (1 / 2 / 3) is responsible and fix it.

## [0.6.2] - 2026-09-09

### Fixed — RSA single-Cert wire format + COMPARISON doc refresh (R-7)

Two PATCH-bump items, both fully backwards-compatible (no breaking API changes; existing callers see no behavior change unless they explicitly opt in).

#### Item 1: RSA single-Cert wire format (per GB/T 38636-2020 §6.4.5.5)

The `Certificate` handshake message for the 4 RSA suites (`0xE019`/`0xE01C`/`0xE059`/`0xE05A`) now supports the spec-mandated **single-Cert layout** (one entry) via opt-in builder methods. Previously (gm-tlcp 0.6.0 / 0.6.1), the server emitted a dual-Cert layout with the same RSA cert in both slots as a workaround for the existing `TlcpCertPair` serializer. This was wire-format non-conformant and incompatible with strict-spec RSA peers.

**New API** (all additive, no breaking changes):

- `TlcpCertPair::new_single(cert: Vec<u8>) -> Self` — constructor for single-Cert layout.
- `TlcpCertPair::is_single_cert() -> bool` — layout introspection helper.
- `TlcpAcceptor::with_rsa_certs_single(rsa_keypair, rsa_cert_der) -> Self` — builder that opts into single-Cert emission for the 4 RSA suites. The existing `with_rsa_certs(...)` is retained for backwards compatibility (still emits dual-Cert, which gm-tlcp 0.6.0 / 0.6.1 callers rely on).
- `TlcpConnector::with_rsa_certs_single(server_rsa_pub) -> Self` — synonym for `with_rsa_certs(...)` (the connector is layout-agnostic; the server decides the layout).

**Wire-format change** (server-side, RSA suites only, opt-in):

- `with_rsa_certs_single(...)`: server emits `Certificate` with **one** entry (the RSA cert in the sign position). Matches openHiTLS / Tongsuo convention.
- `with_rsa_certs(...)` (existing, default): server emits dual-Cert (RSA cert in both slots, gm-tlcp 0.6.0 / 0.6.1 behavior, preserved for backwards compat).

**Parser change** (both client and server, automatic):

- `TlcpCertPair::from_certificate_message(body)` now accepts **1 or 2** cert entries (previously hard-required 2). The mode is auto-detected from the observed cert-entry count and stored in the internal `CertMode` field.

**Suite-aware post-parse validation** (client side):

- **Lenient mode** (RSA suites): accepts both single-Cert and dual-Cert. The existing dual-Cert workaround from 0.6.0 / 0.6.1 remains wire-compatible (no upgrade required for old → new peers).
- **Strict mode** (non-RSA suites): rejects single-Cert with a clear error message. SM2 / SM9 suites always require dual-Cert (sign + enc).

**SKE signature input update** (server side, RSA suites, dual-Cert mode):

- The server now signs over `cr || sr || len(enc_cert) || enc_cert` where `enc_cert` is the actual bytes from the emitted `cert_pair.enc_cert`. In dual-Cert mode this equals the raw RSA cert (no behavior change); in single-Cert mode it is empty (matches the client's expectation). The client-side verifier was already computing this correctly via `cert_pair.enc_cert`.

#### Item 2: COMPARISON doc refresh (closes the R-6 doc story)

`interop/TLCP-IMPLEMENTATION-COMPARISON.md` last received substantive updates pre-0.4.0; as a result §3.6 / §4 referenced stale "findings" that have been resolved for many releases.

- **§3.6 "Findings and follow-up"** rewritten: 3 categories (Resolved historical / Open forward-looking / Excluded) replace the stale "one substantive defect" preamble. Duplicate #2 / #3 numbering bug fixed.
- **§4 "Summary in one paragraph"** rewritten: stale "the only confirmed defect" claim (server-side algorithm fix, resolved in 0.4.0) removed; current audit-clean state reflected.
- **§5 Sources** added: `AUDIT-2026-09-06-v2.md` v2-rev9 / v2-rev10 as the canonical audit-tally reference.
- **§3.5 best-fit ranking** added entry #10 for gm-tlcp 0.6.2 (between current #9 `gm-tlcp 0.2.0` and §3.6).

### Bump rationale (PATCH, not MINOR)

Per [SemVer §4](https://semver.org/spec/v2.0.0.html) a PATCH release is "backwards compatible bug fixes". Every change in 0.6.2 fits:

- **Item 1**: New builder methods + new `CertMode` field + new `is_single_cert()` method. All strictly additive. The existing `with_rsa_certs(...)` retains its dual-Cert behavior. The parser becomes more lenient (accepts both layouts for RSA suites).
- **Item 2**: Doc-only.

No public type signature, wire format, or pre-existing semantics changed for callers who don't opt into the new builders. Bumping to `0.7.0` (MINOR) is reserved for genuine new functionality (SHA-256 PR F, etc.).

### Verification

All gates per the R-7 plan §5 pass:

- `cargo +stable fmt --check` clean
- `cargo +stable clippy --lib --tests -- -D warnings` clean
- `cargo +stable test --lib` → 125 passed (R-7 +6 new cert_pair unit tests)
- `cargo +stable test --test gm_tlcp_loopback` → 13 passed (R-7 +2 new single-cert loopback tests)
- `cargo +stable test --test integration_tlcp` → 32 passed (preserved)
- `cargo +stable doc --no-deps` clean (no rustdoc warnings)
- `cargo +stable test --features tlcp-strict --lib` → 125 passed (no regression in strict mode)

### Migration guide (0.6.1 → 0.6.2)

No migration required. Existing callers using `with_rsa_certs(...)` continue to emit dual-Cert (gm-tlcp 0.6.0 / 0.6.1 behavior, fully preserved). To opt into single-Cert emission per GB/T 38636-2020 §6.4.5.5, replace `with_rsa_certs(...)` with `with_rsa_certs_single(...)` on the `TlcpAcceptor`. The connector change is a no-op synonym (`with_rsa_certs_single` on `TlcpConnector` aliases `with_rsa_certs`).

## [0.6.1] - 2026-09-09

### Fixed — Audit close-out (R-6)

Closes the remaining **9 open audit findings** in `interop/AUDIT-2026-09-06-v2.md` without changing wire format, public API surface, or test counts. The audit is now **clean across all severities** (0 Critical / 0 Major / 0 Minor / 0 Doc still blocked).

**Resolved findings** (in audit-finding order):

| # | Severity | File | Change |
|---|---|---|---|
| **M-1** | Major | n/a | The `sm2_ephemeral_public` dead ECDHE-extensions framing code in `ClientHello` / `ServerHello` was already removed in earlier releases; the audit description was stale. Verified via `grep -r sm2_ephemeral src` returning 0 matches. |
| **M-2** | Major | `src/tlcp/pms.rs` | Reworded the `scalar_from_x_hat` doc-comment: the `x̂` transform is **spec-mandated** per GM/T 0003.3-2012 §6.1 B3..B7 (and the content-equivalent GB/T 32918.3-2016 §6.4), not GmSSL-specific. All four reference implementations (GmSSL master, openHiTLS, Tongsuo 8.3.0, gm-tlcp) use it. |
| **M-3** | Major | `src/tlcp/mod.rs` | Added `TlcpAcceptor::with_server_sign_distid(distid)` builder method, with backing `server_sign_distid: Option<String>` field. The new distid is honored at all 3 SKE signing sites (ECDHE / gmssl-compat Ecc / spec interpretation-B Ecc) by switching from `Sm2Signer::new(...)` to `Sm2Signer::new_with_distid(...)`. Defaults to `GM_TLS_DEFAULT_ID` (i.e. `"1234567812345678"`) for cross-implementation interop. Closes the only remaining M-3 asymmetry between `TlcpConnector` (had all 4 setters) and `TlcpAcceptor` (had 3 setters, was missing `server_sign_distid`). |
| **m-2** | Minor | n/a | Confirmed `#[allow(dead_code)]` is **not** placed on any actually-used TLCP record-type constant (`TLCP_RECORD_TYPE_HANDSHAKE`, `TLCP_RECORD_TYPE_ALERT`, `TLCP_RECORD_TYPE_APP_DATA`, `TLCP_RECORD_TYPE_CCS`). The audit description was stale; the `#[allow(dead_code)]` on `gmssl_padding_compat` (line 380) is correct (field is deprecated and retained for API stability). |
| **m-3** | Minor | `src/tlcp/messages/client_hello.rs` | The `compression_methods` parser already rejects non-`0x00` methods with `InvalidMessage("ClientHello compression_methods must be all 0x00 (TLCP only supports null)")`. Verified by `#[test] ch_rejects_non_null_compression_methods` (already in place). |
| **m-4** | Minor | `src/tlcp/messages/server_hello.rs` | The `cipher_suite` parser already enforces the 12-suite whitelist (`TLS_ECDHE_*_SM4_*`, `TLS_ECC_*_SM4_*`, `TLS_IBC_*_SM4_*`, `TLS_IBSDH_*_SM4_*`, `TLS_RSA_*_SM4_*`); the error message lists all 12. Verified by `#[test] sh_rejects_unknown_cipher_suite`. |
| **m-5** | Minor | `src/tlcp/messages/client_hello.rs` | The `session_id_len` parser already enforces the 32-byte cap with `InvalidMessage("ClientHello session_id_len N exceeds MAX_SESSION_ID_LEN (32)")`. Verified by `#[test] ch_rejects_oversized_session_id_len`. |
| **m-6** | Minor | `src/tlcp/messages/client_hello.rs` | Same as m-5: `MAX_SESSION_ID_LEN = 32` cap is enforced. |
| **D-1** | Doc | `src/tlcp/alert.rs` | The alert record content-type wording is already correct: "**ALERT**-type record (content type 0x15), per RFC 5246 §7.2 / GB/T 38636-2020 §6.2.2.1". The audit's claim about an incorrect "HANDSHAKE content type" was an older wording; current file has been reviewed and is spec-accurate. |

### Bump rationale (PATCH, not MINOR)

Per [Semantic Versioning §4](https://semver.org/spec/v2.0.0.html) a PATCH release is "backwards compatible bug fixes". Every change in 0.6.1 is a localized correctness / hygiene fix:

- **M-2** corrects an inaccurate comment — no behavioral change.
- **M-3** adds a new builder method that exposes an already-existing hidden field — strictly additive; the default value is unchanged, so existing callers see no behavior change.
- **M-1, m-2..m-6, D-1** were already implemented at the code level; only the audit document needed an update (see `interop/AUDIT-2026-09-06-v2.md` v2-rev9).

No public type signature, wire format, or pre-existing semantics changed. Bumping to `0.7.0` (MINOR) would mislead downstream consumers into expecting new features; bumping to `0.7.0` is reserved for genuine new functionality (R-7 SHA-256 PRF + 1-cert `TlcpCertPair`).

### Verification

All gates per the R-6 plan §6 pass:

- `cargo +stable fmt --check` clean
- `cargo +stable clippy --lib --tests -- -D warnings` clean
- `cargo +stable test --lib` → 119 passed (preserved; no test deltas)
- `cargo +stable test --test gm_tlcp_loopback` → 11 passed (preserved)
- `cargo +stable test --test integration_tlcp` → 32 passed (preserved)
- `cargo +stable doc --no-deps` clean (no rustdoc warnings)
- `cargo +stable test --features tlcp-strict` clean

## [0.6.0] - 2026-09-09

### Added — RSA suites wire path (R-5)

`gm-tlcp 0.5.3` closed both halves of audit **C-5** on the SM9 side. The **RSA half** (suites `E019` `E01C` `E059` `E05A`) remained pending — `accept_with_certs` and `connect_with_certs` returned explicit "pending R-5" errors when an RSA suite was negotiated, and `TlcpServerHello::from_bytes` rejected RSA suites as "not a known TLCP suite". This release closes that last gap and ships the first end-to-end RSA support in `gm-tlcp`.

**What's new** — 4 cipher suites added to `TlcpCipherSuite::all()`:

| Suite ID | Name | Wire |
|---|---|---|
| `0xE0, 0x19` | `RSA_SM4_CBC_SM3` (E019) | SM4-CBC record + SM3 PRF + RSA-PKCS1-v1_5 static-KEM |
| `0xE0, 0x1C` | `RSA_SM4_CBC_SHA256` (E01C) | SM4-CBC record + SM3 PRF + RSA-PKCS1-v1_5 static-KEM |
| `0xE0, 0x59` | `RSA_SM4_GCM_SM3` (E059) | SM4-GCM record + SM3 PRF + RSA-PKCS1-v1_5 static-KEM |
| `0xE0, 0x5A` | `RSA_SM4_GCM_SHA256` (E05A) | SM4-GCM record + SM3 PRF + RSA-PKCS1-v1_5 static-KEM |

**Wire-format additions** (3 enum-variant extensions + 1 new module):

| # | Extension | File | Wire format |
|---|---|---|---|
| 1 | `ServerKeyExchangeBody::Ecc { signature }` (re-used) | `src/tlcp/messages/ecdhe.rs` | `uint16 sig_len \|\| sig` (raw RSA signature, length = RSA modulus size, e.g. 256 for RSA-2048) |
| 2 | `ClientKeyExchangeBody::Rsa { ciphertext }` | `src/tlcp/messages/client_key_exchange.rs` | raw RSAES-PKCS1-v1_5 ciphertext (length = RSA modulus size) |
| 3 | `TlcpCipherSuite::RSA_SM4_*` (4 suites) | `src/tlcp/cipher_suite.rs` | Suite IDs above |
| 4 | `pub mod rsa_helpers` | `src/tlcp/rsa_helpers.rs` | Thin wrappers over RustCrypto `rsa = 0.9` for SM3-DigestInfo + RSAES-PKCS1-v1_5 (see below) |

**State-machine wiring** (re-uses the static-ECC wire body shape):

- **Step 5 (server SKE emit)**: server emits `Ecc { signature }` body where `signature = RSA-PKCS1-v1_5(SM3(cr || sr || 3-byte-BE enc_cert_len || enc_cert_der))` per RFC 8017 §9.2 with the SM3 DigestInfo prefix encoded inline by `rsa_helpers::sm3_pkcs1_v15_encoding`. The signature bytes are **raw**, NOT DER (TLCP RSA-SKE does not wrap the signature in an ASN.1 envelope).
- **Step 8 (server PMS decrypt)**: server recovers the 48-byte PMS via `RSAES-PKCS1-v1_5` envelope decrypt (RFC 8017 §7.2) of the client's `RSAEncryptedPreMasterSecret`. Plaintext layout is `ProtocolVersion (2B) || random (46B)` (matches static-ECC; spec is silent on the leading version field, master-secret derivation downstream catches any mismatch).
- **Step 5 (client SKE verify)**: client re-builds the same signature input `cr || sr || 3-byte-BE enc_cert_len || enc_cert_der` and verifies via `RsaVerifier::verify(&input, &sig)`. Uses `rsa_server_pub` configured via `TlcpConnector::with_rsa_certs(...)`.
- **Step 7.5 (client CKE emit)**: client generates a 48-byte PMS (`TLCP_VERSION_1_0 || 46 random bytes` per GB/T 38636-2020 §6.4.1.6), RSAES-PKCS1-v1_5-encrypts it under the server's RSA public key, emits it as the CKE body.

**New builder methods**:

- `TlcpAcceptor::with_rsa_certs(rsa_keypair, rsa_cert_der)` — configures the server's RSA keypair (PKCS#8 PEM or DER) and a single X.509 RSA certificate. Unlike the SM2 dual-cert model, RSA suites use one certificate (the same RSA keypair handles both SKE signing and CKE decryption).
- `TlcpConnector::with_rsa_certs(server_rsa_pub)` — configures the client's view of the server's RSA public key. Also appends the 4 RSA suites to the connector's preference list.

**New dependency**: `rsa = "0.9"` from RustCrypto (with `default-features = false, features = ["std", "pem"]`). RSA is NOT a 国密 algorithm so per the 2026-09-08 user directive we pull RustCrypto's `rsa` crate directly into `gm-tlcp`. This is the only KEX branch that touches a non-国密 crypto primitive. Additional transitives: `sha2 = "0.10"`, `signature = "2"`, `sm3 = "0.5"`, `digest = "0.10"`.

**New module**: `pub mod rsa_helpers` (newtypes around RustCrypto's `rsa = 0.9`):

- `RsaKeyPair` — server-side RSA private key (loadable from PKCS#8 PEM/DER or generated via `generate(bit_size)`).
- `RsaPubKey` — RSA public key (loadable from public-key PEM/DER or built from `(n, e)` components).
- `RsaSigner` — server-side `RSAES-PKCS1-v1_5` signer for the SKE body (uses SM3 digest, RFC 8017 §9.2 with manual SM3 DigestInfo prefix encoding).
- `RsaVerifier` — client-side signature verifier (mirrors `RsaSigner`).
- `RsaEncryptor` — client-side `RSAES-PKCS1-v1_5` envelope encryptor for the CKE body (RFC 8017 §7.2).
- `RsaDecryptor` — server-side envelope decryptor for the CKE body.

**Implementation strategy** (avoids `digest 0.10/0.11` version conflict):

`sm3 0.5` re-exports `digest 0.10` while `rsa 0.9` re-exports `digest 0.11`. Bridging the two via the `signature::Digest` trait fails to compile. We sidestep this by using rsa 0.9's **low-level API** (`RsaPrivateKey::sign(SignatureScheme, &hashed_digest)` + `RsaPublicKey::verify(SignatureScheme, &hashed, &sig)`), prepending the SM3 PKCS#1 v1.5 DigestInfo prefix (19-byte ASN.1 SEQUENCE for SM3 OID 1.3.6.1.4.1.20145.2.7) by hand. The Pkcs1v15Sign scheme is reused for both sign AND verify (rsa 0.9 has no separate Verify struct; Pkcs1v15Sign implements `Signature` trait).

### C-5 status — FULLY RESOLVED

Audit **C-5** is now **fully resolved** across all 3 KEX families:

- **IBC half** (E057 / E017) — resolved in `gm-tlcp 0.5.2` (R-4.1-hotfix).
- **IBSDH half** (E055 / E015) — resolved in `gm-tlcp 0.5.3` (R-4.2).
- **RSA half** (E019 / E01C / E059 / E05A) — resolved in `gm-tlcp 0.6.0` (this release, R-5).

All 12 cipher suites defined in GB/T 38636-2020 §6.4.5.2.1 表 2 are now wired end-to-end.

### Known limitations

- **SHA-256 PRF for the two `_SHA256` suites (E01C/E05A)**: TLCP/GB/T 38636-2020 §6.3 leaves PRF selection per-suite (SM3 for SM3-based suites, possibly SHA-256 for SHA-256-based). We treat all 12 suites as SM3-PRF for 0.6.0 to match the GmSSL master + openHiTLS convention. If a peer requires SHA-256 PRF, a follow-up PR can add a per-suite PRF selector (the digest infrastructure is already in place via the `sha2 = "0.10"` dep).
- **openHiTLS / Tongsuo interop**: these implementations use a single-Certificate message for RSA suites (not dual). gm-tlcp's `TlcpCertPair::to_certificate_message` emits a dual-Certificate layout (sign + enc); for 0.6.0 we send the same RSA cert in both slots to keep the change minimal (see R-5 plan §2 out-of-scope). Strict-spec peers expecting a single cert may reject this; a follow-up PR can extend `TlcpCertPair` to support 1-cert mode.
- **Gmssl-master interop**: GmSSL master 2026-06+ does not implement RSA-SKE under the TLCP record-layer version 0x0101. Loopback is the only available interop signal for RSA suites.

### Regression gates added (`tests/gm_tlcp_loopback.rs`)

- `gm_tlcp_rsa_loopback_with_real_keys_gcm` — full handshake for E059 (`RSA_SM4_GCM_SM3`) via `tokio::io::duplex`, including app-data round-trip to prove record layer derives identical key material on both sides.
- `gm_tlcp_rsa_loopback_with_real_keys_cbc` — same for E019 (`RSA_SM4_CBC_SM3`).

Both tests run unconditionally (no `gmssl` CLI dependency). Both confirm:
- The server's `RSAES-PKCS1-v1_5(SM3(cr || sr || 3-byte-BE enc_cert_len || enc_cert))` SKE signature verifies the client's reconstruction via `RsaVerifier::verify`.
- The client's `RSAES-PKCS1-v1_5` envelope encrypts the same 48-byte PMS the server decrypts (modulus size = 256 bytes for RSA-2048).
- The master_secret derivation round-trips (post-handshake app-data exchange succeeds).

### Library API additions

```rust
// Server-side: configure RSA keypair + cert (single cert, unlike SM2 dual).
let acceptor = TlcpAcceptor::new()
    .with_rsa_certs(rsa_keypair, rsa_cert_der);

// Client-side: configure the server's RSA public key.
let connector = TlcpConnector::new()
    .with_rsa_certs(server_rsa_pub);
```

### Verification (R-5 §6)

- `cargo build --tests` — passes (1 minor unused-imports warning remains in `rsa_helpers.rs`; suppressed via `#[allow(unused_imports)]`).
- `cargo test --lib` — 119 passed; 0 failed (was 113 → +6 RSA helper unit tests).
- `cargo test --test gm_tlcp_loopback` — 11 passed; 0 failed (was 9 → +2 RSA loopback tests).
- `cargo test --test integration_tlcp` — 32 passed; 0 failed (unchanged).

## [0.5.3] - 2026-09-09

### Added — SM9 IBSDH handshake wire path (R-4.2)

`gm-tlcp 0.5.2` closed the **IBC half** of audit **C-5** (SM9 coverage tracking); the **IBSDH half** (suites `E055` and `E015`) remained pending — `accept_with_certs` and `connect_with_certs` returned explicit "pending R-4.2" errors when an IBSDH suite was negotiated, and `TlcpServerHello::from_bytes` rejected IBSDH suites as "not a known TLCP suite". This release closes that gap and adds loopback regression gates.

The implementation is **purely TLCP state-machine integration** — the cryptographic core (`initiator_begin` / `responder_process` / `initiator_finish` / `compute_sb` / `verify_sa`) is reused from `gm-sm9-rs 0.1.1` (5 unit tests including KAT, length variations, key confirmation, bad-point rejection).

**Wire-format additions** (3 enum-variant extensions):

| # | Extension | File | Wire format |
|---|---|---|---|
| 1 | `ServerKeyExchangeBody::Ibsdh { ra, rb, sb }` | `src/tlcp/messages/ecdhe.rs` | `uint16 ra_len \|\| ra \|\| uint16 rb_len \|\| rb \|\| uint16 sb_len \|\| sb` (65-byte uncompressed G1 + 65-byte G1 + 32-byte SM3 hash) |
| 2 | `ClientKeyExchangeBody::Ibsdh { ra }` | `src/tlcp/messages/client_key_exchange.rs` | `uint16 ra_len \|\| ra` (65-byte uncompressed G1) |
| 3 | `TlcpCipherSuite::IBSDH_SM4_GCM_SM3` (E055) + `IBSDH_SM4_CBC_SM3` (E015) | `src/tlcp/cipher_suite.rs` | Suite IDs `[0xE0, 0x55]` / `[0xE0, 0x15]` |

**State-machine reshuffle** — deferred SKE emit:

The server needs the client's `R_A` (from CKE) before it can compute `R_B + S_B + SK_B`. For all other KEX modes SKE is emitted BEFORE CKE; IBSDH is the only mode where SKE is emitted AFTER CKE (deferred-emit pattern). Implementation:

- New `pending_ibsdh_ske: bool` flag on `TlcpServerHandshake` (set in step 5; cleared by the deferred emit handler).
- New `sk_b: Option<Vec<u8>>` stash on `TlcpServerHandshake` (populated by the deferred emit handler; consumed in step 8 PMS compute).
- New `ibsdh_initiator_state`, `ibsdh_ra_wire`, `pending_pms` fields on `TlcpHandshake` (client-side: stash `InitiatorState` after CKE emit; restore during deferred SKE verify + `initiator_finish`).
- New `TlcpConnector::with_sm9_client_exchange_key(de_a, client_id)` builder method.
- New `mod sm9_helpers` (`g1_point_to_uncompressed` / `g1_point_from_uncompressed`) — 65-byte SEC1 wire-format serialization for SM9 G1 points.

**Key confirmation**: server always sends `S_B` (32-byte SM3 hash per GM/T 0044.3-2016 §7.2 B6) so the client can verify the server actually derived the same SK. Mutual confirmation `S_A` (client → server) is **not** implemented — TLCP does not require it for the handshake to complete.

### C-5 IBSDH half status — RESOLVED

Audit **C-5** is now **fully resolved** on the SM9 half:
- **IBC half** (E057 / E017) — resolved in `gm-tlcp 0.5.2` (R-4.1-hotfix).
- **IBSDH half** (E055 / E015) — resolved in `gm-tlcp 0.5.3` (this release, R-4.2).

The **RSA half** (E019 / E01C / E059 / E05A) remains pending R-5 / gm-tlcp 0.6.0. See [`interop/AUDIT-2026-09-06-v2.md`](interop/AUDIT-2026-09-06-v2.md) (v2-rev7) for the updated post-0.5.3 critical-finding tally.

### Known limitations

- **`client_id = server_id` shortcut (v1, DECIDED)**: SM9 IBSDH technically uses two distinct identities (one per party — `client_id` for the initiator, `server_id` for the responder). For this PATCH release, both parties run the KEX with the **same identity** (single SM9 identity deployment). This keeps the existing builder signature unchanged (zero API breakage for 0.5.x users). A deployment with two distinct SM9 identities (KGC admin, auditor, etc.) will not interop with this implementation. Follow-up PR can extend `TlcpConnector::with_sm9_certs(...)` to take an optional `client_id` if needed.
- **GmSSL-master interop**: GmSSL master does not implement SM9 IBSDH. Building with `--features tlcp-gmssl-compat` and negotiating an IBSDH suite returns an explicit error early in step 5: *"SM9 IBSDH suites (E015/E055) are not GmSSL-master-compatible; build without --features tlcp-gmssl-compat to use them."* Loopback is the only available interop signal for IBSDH.

### Regression gates added (`tests/gm_tlcp_loopback.rs`)

- `gm_tlcp_sm9_ibsdh_loopback_with_real_keys_gcm` — full handshake for E055 (`IBSDH_SM4_GCM_SM3`) via `tokio::io::duplex`, including app-data round-trip to prove record layer derives identical key material on both sides.
- `gm_tlcp_sm9_ibsdh_loopback_with_real_keys_cbc` — same for E015 (`IBSDH_SM4_CBC_SM3`).

Both tests run unconditionally (no `gmssl` CLI dependency). Both confirm:
- The server's `responder_process` SK_B matches the client's `initiator_finish` SK_A (S_B verified).
- The deferred-SKE wire ordering works end-to-end (server emits SKE after reading CKE).
- The master_secret derivation round-trips (post-handshake app-data exchange succeeds).

**Total `tests/gm_tlcp_loopback.rs`**: 9 tests (5 handshake-loopback + 4 support-module); was 7 pre-R-4.2 (3 handshake-loopback + 4 support-module).

### Verification

- `cargo +stable fmt --all -- --check` clean
- `cargo +stable clippy -p gm-tlcp --all-features --all-targets -- -D warnings` clean
- `cargo +stable test -p gm-tlcp --lib --no-fail-fast` clean (113 lib tests; was 105 pre-R-4.2 — added 8 tests across `sm9_helpers` + `ecdhe::tests` + `cipher_suite::tests`)
- `cargo +stable test -p gm-tlcp --features tlcp-gmssl-compat --lib --no-fail-fast` clean (111 lib tests; the 2 IBSDH ecdhe tests are excluded in gmssl-compat mode where IBSDH is not supported)
- `cargo +stable test -p gm-tlcp --features tlcp-strict --lib --no-fail-fast` clean (113 lib tests)
- `cargo +stable test -p gm-tlcp --tests --no-fail-fast` clean (113 lib + 9 loopback + 4 gmssl_interop + 32 integration; +2 loopback vs. 0.5.2)
- `cargo +stable publish -p gm-tlcp --dry-run --registry crates-io --allow-dirty` clean (45 files, 608.6 KiB unpacked / 153 KiB compressed; was 44 files, ~564 KiB pre-R-4.2)
- Both new SM9 IBSDH loopback tests pass end-to-end with `tokio::io::duplex`, proving the full 2-round KEX handshake works and the record layer derives the same key material on both sides.

### Lessons learned

The R-4.2 implementation followed the R-4.1-hotfix discipline (every handshake-state-machine PR ships with loopback regression tests). Two non-obvious pitfalls were caught during R-4.2 implementation, both recorded here so future PRs avoid them:

1. **The server-side CKE parse dispatch must take 4 flags**, not 3 — `from_body(&body, is_ecc_mode, is_ibc_mode, is_ibsdh_mode)` — because the `Ibsdh` variant has its own wire shape (uint16 ra_len || ra) that overlaps with neither the ECDHE-style envelope (for Ecdhe / Ecc) nor the IBC-style `uint16 id_len || id || uint16 sig_len || sig` (for Ibc). Auto-detection would misread IBSDH ra_len as IBC id_len.
2. **The `client_id = server_id` shortcut requires BOTH parties to extract their user keys from the SAME `KgcMasterKey`** — otherwise de_a and de_b produce different shared secrets and the key-confirmation S_B mismatches. The first loopback test build accidentally used two different freshly-generated KGCs (one for the acceptor, one for the connector) and failed with `S_B mismatch`. The fix is to extract `de_a` from the SAME kgc before handing ownership to the acceptor.

## [0.5.2] - 2026-09-08

### Fixed — SM9 IBC handshake wire path (R-4.1-hotfix)

`gm-tlcp 0.5.1` declared the SM9 IBC suite wire format and added SM9 crypto helpers, but the server-side wire path was still broken (`accept_with_certs` returned an explicit "pending R-4.1" error the moment an IBC suite was negotiated, and `TlcpServerHello::from_bytes` rejected IBC suites as "not a known TLCP suite"). This release closes both gaps and adds loopback regression gates.

**Three bugs fixed**:

| # | Bug | File | Symptom |
|---|---|---|---|
| 1 | Server-side early-return | `src/tlcp/mod.rs::accept_with_certs` step 4/5 (R-4 explicit error) | Returns `Err("...pending R-4.1...")` when an IBC suite is negotiated. All R-4.1 SM9 server-side code was dead code. |
| 2 | ServerHello parse whitelist | `src/tlcp/messages/server_hello.rs:68` | Only the 4 SM2 suites were accepted; `[0xE0, 0x57]` / `[0xE0, 0x17]` rejected at parse time. |
| 3 | CertificateRequest for IBC | `src/tlcp/mod.rs::accept_with_certs` step 5.5 + step 7 | SM9 IBC is server-identity-authenticated; per GB/T 38636-2020 §6.4.5.4 it does not require client authentication. Server now skips both CR emission (step 5.5) and Client Certificate read (step 7) when `key_exchange == Ibc`. |

**Regression gates added** (`tests/gm_tlcp_loopback.rs`):

- `gm_tlcp_sm9_ibc_loopback_with_real_keys_gcm` — full handshake for E057 (`IBC_SM4_GCM_SM3`) via `tokio::io::duplex`, including app-data round-trip to prove record layer works post-handshake.
- `gm_tlcp_sm9_ibc_loopback_with_real_keys_cbc` — same for E017 (`IBC_SM4_CBC_SM3`).

Both tests run unconditionally (no `gmssl` CLI dependency). The previous diagnostic tests only verified the SM9 crypto primitives in isolation (`Sm9Signer` / `Sm9Encryptor` / `Sm9Decryptor`); the new loopback tests are the actual regression gate for the wire-protocol integration.

### Supersession note (0.5.1 wire path)

`gm-tlcp 0.5.1` is **not yanked** — its ECDHE / static-ECC / RSA-not-yet-wired behaviour is unchanged. Only the SM9 IBC path was broken in 0.5.1; users who do not use SM9 IBC suites (E057 / E017) are unaffected. Users who need SM9 IBC must upgrade to 0.5.2.

### Lessons learned

The unit tests all passed in 0.5.1 because they exercise the SM9 crypto helpers directly, bypassing the wire-protocol state machine. Going forward, **any PR that touches a handshake state-machine path must include at least one loopback regression test** (the existing `tests/gm_tlcp_loopback.rs` provides the template). This is the same gate that would have caught the bug at PR-review time if it had been written for R-4.1 originally.

### Verification

- `cargo +stable fmt --all -- --check` clean
- `cargo +stable clippy -p gm-tlcp --all-features --all-targets -- -D warnings` clean
- `cargo +stable test -p gm-tlcp` clean (105 lib tests + 7 loopback tests + 32 integration tests + 8 doctests)
- `cargo +stable test -p gm-tlcp --features tlcp-gmssl-compat` clean (103 lib tests)
- `cargo +stable test -p gm-tlcp --features tlcp-strict` clean (105 lib tests)
- `cargo +stable publish -p gm-tlcp --dry-run --registry crates-io` clean (44 files, 560.2 KiB)
- Both new SM9 IBC loopback tests pass end-to-end with `tokio::io::duplex`, proving the full handshake works and the record layer derives the same key material on both sides.

## [0.5.1] - 2026-09-08

### Added — SM9 IBC server-side PMS decrypt (R-4.1)

⚠️ **WARNING**: `gm-tlcp 0.5.1` SM9 IBC wire path is broken — server returns explicit "pending R-4.1" error, and `TlcpServerHello::from_bytes` rejects IBC suites. ECDHE / static-ECC paths are unaffected. **Use 0.5.2 for SM9 IBC.**

Closes the **IBC half** of audit **C-5** (SM9 coverage tracking). The
**IBSDH half** remains pending R-4.2 / gm-tlcp 0.5.2; the **RSA half**
remains pending R-5 / gm-tlcp 0.6.0. See
[`interop/AUDIT-2026-09-06-v2.md`](interop/AUDIT-2026-09-06-v2.md)
for the updated post-0.5.1 critical-finding tally.

- **`TlcpAcceptor::with_sm9_certs(...)` builder**
  ([`src/tlcp/mod.rs`](src/tlcp/mod.rs) `impl TlcpAcceptor`).
  Stores `sm9_sign_master: Arc<KgcMasterKey::sign_master>` (clone-able
  per `Arc` so the `accept_with_certs` future can hand the master key
  to the `Sm9Signer::with_identity(...)` / `Sm9Decryptor::new(...)`
  calls) and `sm9_server_id: Vec<u8>` (the SM9 identity the KGC
  bound the user decryption key to). The acceptor now knows how to
  sign the SKE (step 5) and decrypt the CKE ciphertext (step 8) when
  an IBC suite is negotiated.

- **`TlcpConnector::with_sm9_certs(ppube, ppubs, server_id)` builder**
  ([`src/tlcp/mod.rs`](src/tlcp/mod.rs) `impl TlcpConnector`).
  Stores the KGC encryption master public (G1 point, `ppube`) for
  `Sm9Encryptor::new(server_id, &ppube)`, the KGC signing master
  public (G2 point, `ppubs`) for `Sm9Verifier::new(server_id, &ppubs)`,
  and the SM9 server identity. Note that the encryption and signing
  KGC master public points live in different curve groups (G1 vs G2
  per GM/T 0044-2016); a single KGC deployment generates both at
  master-key creation time and both must be wired through.

- **`accept_with_certs` step 5 — IBC SKE emit branch**
  ([`src/tlcp/mod.rs`](src/tlcp/mod.rs) `accept_with_certs`).
  The `match suite.key_exchange { Ecdhe | Ecc | Ibc | … }` that
  builds `server_ephemeral_kp_opt` now has a full IBC branch that:
  1. extracts the server's SM9 signing user key from
     `sm9_sign_master` via
     `KgcMasterKey::extract_sign_key(server_id)`,
  2. signs `client_random ‖ server_random ‖ server_id` via
     `Signer::with_identity(...).sign(...)` over `&mut rand::rng()`
     (per GM/T 0044-2016 §4.2.1, signature generation bound to the
     signing user key + identity),
  3. emits the IBC variant of `TlcpServerKeyExchange` (wire layout
     `uint16 id_len || id || uint16 sig_len || sig_bytes` — already
     declared in R-4 / 0.5.0).

  The IBC branch's `server_ephemeral_kp_opt` value is `None` (SM9 IBC
  has no ephemeral key pair at this step), and the existing
  post-`match` block falls through unchanged. The ECDHE and ECC
  branches are untouched.

- **`accept_with_certs` step 8 — IBC PMS decrypt path**
  ([`src/tlcp/mod.rs`](src/tlcp/mod.rs) `accept_with_certs`).
  Wrapped the existing `match server_ephemeral_kp_opt` (which covers
  ECDHE and static-ECC) in `if matches!(suite.key_exchange,
  KeyExchangeMode::Ibc) { ... } else { existing match }` so the
  existing 4-suite PMS derivation logic is not perturbed. The IBC
  branch: 1. extracts the SM9 ciphertext bytes from the CKE via
  `TlcpClientKeyExchange::as_ibc_ciphertext()`, 2. parses them via
  `gm_sm9_rs::Ciphertext::from_bytes(...)`, 3. extracts the server's
  SM9 decryption user key via
  `sm9_enc_master.extract_key(server_id)`, 4. decrypts via
  `Sm9Decryptor::new(user_key).decrypt(&ct, server_id)`, 5. asserts
  the plaintext is exactly 48 bytes per GB/T 38636-2020 §6.4.5.8 c)
  (`ProtocolVersion client_version (2B) ‖ opaque random[46]`), and
  feeds it into the existing `master_secret` derivation like any
  other PMS.

- **`connect_with_certs` step 7.5 — IBC CKE emit branch**
  ([`src/tlcp/mod.rs`](src/tlcp/mod.rs) `connect_with_certs`).
  Wrapped the existing ECDHE / static-ECC CKE build in
  `if matches!(suite.key_exchange, KeyExchangeMode::Ibc) { ... }
  else { existing if-else }` for the same minimal-surgery reason.
  The IBC branch: 1. generates a 48-byte PMS with
  `pms[0] = TLCP_VERSION_1_0[0]; pms[1] = TLCP_VERSION_1_0[1];
  rand_core::OsRng.fill_bytes(&mut pms[2..])`, 2. encrypts via
  `Sm9Encryptor::new(server_id, &ppube).encrypt(&pms, &mut
  rand::rng())`, 3. emits the IBC variant of `TlcpClientKeyExchange`
  (already declared in R-4 / 0.5.0), 4. feeds the **unencrypted** PMS
  into the master-secret derivation on the client side (the server
  recovers the same plaintext via step 8 above).

- **`connect_with_certs` step 5 — IBC SKE verify branch**
  ([`src/tlcp/mod.rs`](src/tlcp/mod.rs) `connect_with_certs`).
  Wrapped the existing SM2 verifier path in `if matches!(suite.
  key_exchange, KeyExchangeMode::Ibc) { ... } else { existing
  verify_ske_signature }`. The IBC branch parses the SKE as IBC,
  asserts the embedded server_id matches the configured one,
  reconstructs the signed input as
  `client_random ‖ server_random ‖ server_id`, and verifies via
  `Sm9Verifier::new(server_id, &ppubs).verify(&to_verify, &sig)`.

- **6 new unit tests** in [`src/tlcp/mod.rs`](src/tlcp/mod.rs) `tests`
  mod (105 total lib tests, was 99 in 0.5.0):

  - `sm9_ibc_pms_encrypt_decrypt_roundtrip` — end-to-end PKE
    roundtrip: client encrypts a synthetic 48-byte PMS via
    `Sm9Encryptor::new`, server decrypts via
    `Sm9Decryptor::new(extract_key(server_id))`, assert plaintext
    matches the synthetic input byte-for-byte.
  - `sm9_ibc_pms_decrypt_with_wrong_master_fails` — negative test:
    different KGC master key on server side must NOT decrypt the
    ciphertext (the random blinding inside SM9 PKE means a wrong
    master produces a different 48-byte plaintext, which the
    server-side `pms.len() == 48` check accepts but
    `master_secret` derivation will diverge on). This catches
    accidental key-binding regressions.
  - `sm9_ibc_ske_sign_verify_roundtrip` — SM9 IBC signature
    generation via `Signer::with_identity(user_key, server_id)` over
    a 32+32+id_len input, verification via `Verifier::new(server_id,
    &ppubs)` returns `Ok`.
  - `sm9_ibc_ske_verify_rejects_tampered_input` — negative test:
    flip a byte in the signed input after sign, assert verify fails.
  - `sm9_ibc_ske_serialization_roundtrip` — wire-level
    `TlcpServerKeyExchange::new_ibc(server_id, sig_bytes).to_bytes()`
    + `from_body(body, KeyExchangeMode::Ibc)` roundtrip, with id and
    signature preserved byte-for-byte.
  - `sm9_ibc_cke_serialization_roundtrip` — wire-level
    `TlcpClientKeyExchange::new_ibc(ct_bytes).to_bytes()` +
    `from_body(body, false, true)` roundtrip, with ciphertext bytes
    preserved.

- **`rand = { version = "0.10" }` dependency added to gm-tlcp**
  ([`Cargo.toml`](Cargo.toml)). gm-sm9-rs's `Signer::sign` and
  `Encryptor::encrypt` methods take `&mut impl rand::CryptoRng + ...`
  from `rand` 0.10; the `rand_core` 0.6 `OsRng` (gm-tlcp's existing
  random-source) does not satisfy that trait bound. The new `rand`
  0.10 dep is used **only** to satisfy gm-sm9-rs's RNG signature;
  the existing `rand_core::OsRng` (used for ECDHE ephemeral keys,
  PMS random fill, client/server random, session IDs) is
  unchanged.

### Audit-finding tally (post-0.5.1)

- **C-1** (ECDHE CKE u16 prefix) — Resolved by R-1, 0.3.0.
- **C-2** (static-ECC SKE shape) — Resolved by R-2, 0.3.1.
- **C-3** (server 32-byte raw ECDH) — Resolved by R-1, 0.3.0.
- **C-4** (server-side ECC/RSA CKE) — Resolved by R-3, 0.4.0
  (static-ECC suites only; RSA suites pending R-5 / 0.6.0).
- **C-5** (SM9 coverage) — **partial**: the **IBC half** is now
  Resolved by R-4.1, 0.5.1 (full handshake step 5 / step 7.5 /
  step 8 wired through, 6 new unit tests, publish-dry-run clean).
  The **IBSDH half** (E055/E015) remains pending R-4.2 / 0.5.2;
  the **RSA half** (E019/E01C/E059/E05A) remains pending R-5 /
  0.6.0.

### Verification

- `cargo +stable fmt --all -- --check` clean.
- `cargo +stable clippy -p gm-tlcp --all-features --all-targets -- -D warnings` clean.
- `cargo +stable test -p gm-tlcp` clean: 105 unit tests (was 99 in 0.5.0).
- `cargo +stable test -p gm-tlcp --features tlcp-gmssl-compat` clean.
- `cargo +stable test -p gm-tlcp --features tlcp-strict` clean.
- `cargo +stable publish -p gm-tlcp --dry-run --registry crates-io` clean (44 files, 548.1 KiB).

## [0.5.0] - 2026-09-08

### Added — SM9 IBC cipher suites (partial; R-4)

- **Two new cipher suites declared**: `IBC_SM4_GCM_SM3` (`0xE0, 0x57`)
  and `IBC_SM4_CBC_SM3` (`0xE0, 0x17`). Per GB/T 38636-2020 §6.4.5.2.1
  表 2, these are the SM9 identity-based cryptography (IBC) static-key
  suites (server identity is fixed, no ECDHE).
- **`KeyExchangeMode` enum** in [`src/tlcp/cipher_suite.rs`](src/tlcp/cipher_suite.rs)
  replaces the previous binary `ecdhe: bool` discriminant. Variants:
  `Ecdhe`, `Ecc`, `Ibc` (R-4), `Ibsdh` (R-4.1), `Rsa` (R-5).
  The `ecdhe: bool` field is kept as a `#[deprecated]` helper for
  0.4.x callers; will be removed in gm-tlcp 1.0.
- **SKE Ibc variant**: [`ServerKeyExchangeBody::Ibc`](src/tlcp/messages/ecdhe.rs)
  wire layout `uint16 id_len || id || uint16 sig_len || sig_der`
  (server identity explicit in body, not extracted from cert subject).
  Mirrors the static-ECC interpretation-B shape; signature covers
  `client_random || server_random || server_sm9_id`.
- **CKE Ibc variant**: [`ClientKeyExchangeBody::Ibc`](src/tlcp/messages/client_key_exchange.rs)
  carries the SM9-encrypted pre-master secret ciphertext. Server-side
  SM9 decryption path is **not yet implemented**; the handshake
  state machine returns an explicit
  `TlcpError::HandshakeFailed("SM9 IBC suites ... pending R-4.1")`
  error.
- **`KeyExchangeMode` re-export** at crate root
  (`gm_tlcp::KeyExchangeMode`).
- **`gm-sm9-rs = "0.1"` dependency** added to gm-tlcp (pure-Rust SM9
  backend, default features off).

### Changed — BREAKING (callers using `suite.ecdhe` must migrate)

- `TlcpCipherSuite::ecdhe: bool` field is `#[deprecated]` since 0.5.0.
  Use `suite.key_exchange == KeyExchangeMode::Ecdhe` instead.
- `TlcpServerKeyExchange::from_body(body)` 1-arg call is now an
  explicit-error form. Use:
  - `from_body(body, KeyExchangeMode::Ecdhe | Ecc | Ibc)` for
    the strict per-variant form, **or**
  - `from_body_legacy(body)` for the auto-detect (ECDHE if
    `0x03 0x00 0x29` prefix present, otherwise ECC) form
    used by old callers.
- `TlcpClientKeyExchange::from_body(body, is_ecc_mode: bool)` is
  now `from_body(body, is_ecc_mode, is_ibc_mode)`. Pass `false` for
  `is_ibc_mode` to preserve the 0.4.x behaviour.

### Deferred to R-4.1 / R-5

- **SM9 IBSDH (E055/E015)** — 2-round identity-based key exchange
  per GM/T 0044-2016 §6.1. Requires handshake state machine changes
  (multi-message Initiator/Responder exchange); too large for R-4.
- **Server-side IBC PMS decryption** — `Sm9Decryptor::decrypt(ciphertext)`
  integration in `accept_with_certs` step 8. The IBC SKE/CKE wire
  format is fully implemented and unit-tested; only the protocol
  glue remains.
- **RSA suites (E019/E01C/E059/E05A)** — pending R-5. Will use
  the RustCrypto `rsa` crate directly in gm-tlcp (RSA is **not** a
  国密 algorithm, so it does not belong in gm-crypto).

### Tests

- 99 lib tests (was 91 in 0.4.0; +8 from R-4):
  5 new SKE IBC tests + 1 new CKE IBC test + 2 cipher_suite enum tests.
- 5 loopback tests (unchanged).
- 32 integration tests (unchanged).
- 8 doctests (unchanged).

### Verification

- `cargo +stable fmt --all -- --check` ✓
- `cargo +stable clippy --workspace --all-features --all-targets -- -D warnings` ✓
- `cargo +stable test -p gm-tlcp` (default) ✓
- `cargo +stable test -p gm-tlcp --features tlcp-gmssl-compat` ✓
- `cargo +stable test -p gm-tlcp --features tlcp-strict` ✓
- `cargo +stable publish -p gm-tlcp --dry-run --registry crates-io` ✓

## [0.4.0] - 2026-09-08

### Changed — BREAKING (server-side static-ECC PMS now works)

- **C-4 fix: server-side static-ECC PMS decryption**
  ([`src/tlcp/mod.rs`](src/tlcp/mod.rs) `accept_with_certs` step 8
  `None` arm,
  [`src/tlcp/messages/client_key_exchange.rs`](src/tlcp/messages/client_key_exchange.rs)).
  Audit finding **C-4** in
  [`interop/AUDIT-2026-09-06-v2.md`](interop/AUDIT-2026-09-06-v2.md)
  §C-4 is now **Resolved**. The server no longer returns an explicit
  error on the `ECCEncryptedPreMasterSecret` decrypt step. The
  pre-master secret is recovered via SM2 PKE mode 1 (per
  GB/T 32918.4-2016) under the server's encryption keypair, and
  the plaintext (`ProtocolVersion client_version (2B) ||
  opaque random[46]`, total 48 bytes per GB/T 38636-2020
  §6.4.5.8 c)) is fed into the master_secret derivation like any
  other PMS.

  Side effects:

  - `TlcpClientKeyExchange` is now an enum-backed struct with
    two variants: `Ecdhe { ephemeral_public }` and
    `Ecc { ciphertext }`. Callers access the inner body via
    `as_ecdhe_wire_body()` / `as_ecc_ciphertext()` helpers
    (or the existing `ecdhe_public_key()` for the raw SEC1
    point). `from_body` requires an `is_ecc_mode: bool`
    parameter to disambiguate the variant since the GmSSL-master
    shim's `uint16` length prefix wraps both variants.
  - Server-side `Sm2KeyPair` reconstruction: `Sm2KeyPair` is
    not `Clone`, so the decrypt path extracts the private-key
    bytes from the stored `Arc<Sm2KeyPair>` and rebuilds a
    local `Sm2KeyPair` via `from_private_key(...)` for the
    `Sm2Decryptor::new(...)` call. The local copy is zeroized on
    drop (via the existing `ZeroizeOnDrop` derive on
    `Sm2KeyPair`).
  - 4 new unit tests in
    `src/tlcp/messages/client_key_exchange.rs::tests`:
    `cke_ecc_ciphertext_returns_bytes_for_ecc_body`,
    `cke_ecc_ciphertext_returns_none_for_ecdhe_body`,
    `cke_ecc_roundtrip_via_enum_body` (per-mode split),
    `from_body_rejects_wrong_is_ecc_mode_flag`.
  - 2 new unit tests in `src/tlcp/mod.rs::tests`:
    `test_static_ecc_server_pms_decrypt_smoke` (encrypts a
    synthetic 48-byte PMS, decrypts via the same path
    `accept_with_certs` uses, asserts plaintext match) and
    `test_static_ecc_server_pms_decrypt_rejects_wrong_key`
    (negative test: wrong-key ciphertext must NOT recover
    the original PMS).
  - All three feature modes (`default`, `tlcp-gmssl-compat`,
    `tlcp-strict`) remain green; the new PMS-decrypt path is
    gated to `not(feature = "tlcp-gmssl-compat")` because the
    gmssl-compat static-ECC path continues to use the
    ECDHE-style SKE + raw 32-byte ECDH PMS legacy behaviour
    (R-1 / R-2 semantics).

### Verification

- `cargo +stable fmt --all -- --check` clean.
- `cargo +stable clippy --workspace --all-features --all-targets -- -D warnings` clean.
- `cargo +stable test --workspace` clean: gm-tlcp 91 unit tests (was 85 in 0.3.1) + 5 loopback + 32 integration + 4 GmSSL interop (7 `#[ignore]`d) + 8 doctests.
- `cargo +stable test -p gm-tlcp --features tlcp-gmssl-compat` clean (rollback path verified).
- `cargo +stable test -p gm-tlcp --features tlcp-strict` clean (deprecated no-op verified).
- `cargo +stable publish --dry-run -p gm-tlcp --registry crates-io` clean (44 files, 498.7 KiB).

### Audit-finding tally (post-0.4.0)

- **C-1** (ECDHE CKE u16 prefix) — Resolved by R-1, 0.3.0.
- **C-2** (static-ECC SKE shape) — Resolved by R-2, 0.3.1.
- **C-3** (server 32-byte raw ECDH) — Resolved by R-1, 0.3.0.
- **C-4** (server-side ECC/RSA CKE) — **Resolved by R-3, 0.4.0**
  (static-ECC suites only; RSA suites pending R-5 / 0.6.0).

All four Critical audit findings on static-ECC suites are now
**RESOLVED**. The next Critical-remaining scope is **RSA suites
server-side PMS decryption** (R-5 / 0.6.0) and **SM9 suites** (R-4
/ 0.5.0).

## [0.3.1] - 2026-09-08

### Changed

- **C-2 fix: static-ECC suites (E013 / E053) now emit and accept
  the spec interpretation-B `ServerKeyExchange`** (sig-only over
  `cr ∥ sr ∥ enc_cert_header ∥ enc_cert_der`).
  Audit finding **C-2** in
  [`interop/AUDIT-2026-09-06-v2.md`](interop/AUDIT-2026-09-06-v2.md)
  §C-2 (the C-2 status moves from PARTIAL to RESOLVED on the
  client side; server-side static-ECC PMS decryption remains
  pending R-3 / 0.4.0). This is the wire format openHiTLS and
  Tongsuo 8.3.0 emit on the wire for E013 / E053, so the gm-tlcp
  client can now complete a static-ECC handshake against those
  peers (up to the server-PMS step).

  Changes ([`src/tlcp/messages/ecdhe.rs`](src/tlcp/messages/ecdhe.rs),
  [`src/tlcp/mod.rs`](src/tlcp/mod.rs) `connect_with_certs` step 4 +
  `accept_with_certs` step 5,
  [`src/tlcp/crypto/verify.rs`](src/tlcp/crypto/verify.rs)):

  - `TlcpServerKeyExchange` is now an enum-backed struct with two
    variants: `Ecdhe(Sm2EcdheParams)` (existing) and `Ecc {
    signature }` (new — interpretation-B). Callers access the
    inner params via `as_ecdhe()` / `as_ecc_signature()` helpers.
  - New `TlcpServerKeyExchange::generate_ecc(cr, sr, enc_cert_der,
    &sign_signer)` produces the interpretation-B body (DER-encoded
    sig, matching openHiTLS / Tongsuo wire convention).
  - `from_body` auto-detects the variant: if the body starts with
    the ECParameters prefix (`0x03 0x00 0x29`) it's parsed as
    ECDHE; otherwise it's parsed as `Ecc`. This lets the same
    parser handle both ECDHE and static-ECC peers without mode
    branching at the call site.
  - Client step 4 now always reads `ServerKeyExchange` for all
    four cipher suites (previously default-mode skipped SKE for
    static-ECC per RFC 5246 §7.4.3). The verifier dispatches on
    `is_ecc_mode` to pick the right signed-input reconstruction.
  - Server step 5 default-mode for static-ECC now emits the
    interpretation-B sig-only SKE (previously skipped under
    default; previously emitted ECDHE-style under
    `tlcp-gmssl-compat`). The `tlcp-gmssl-compat` path keeps the
    legacy ECDHE-style emit for GmSSL master interop.

  Behaviour matrix (post-0.3.1):

  | Suite | Default mode | `tlcp-gmssl-compat` |
  |---|---|---|
  | ECDHE (E011 / E051) | spec ECDHE-style SKE ✅ | GmSSL ECDHE-style SKE ✅ |
  | static-ECC (E013 / E053) **client** | spec sig-only SKE ✅ | GmSSL ECDHE-style SKE ✅ |
  | static-ECC (E013 / E053) **server** | spec sig-only SKE emit; PMS decrypt still R-3 / 0.4.0 | GmSSL ECDHE-style SKE emit; raw ECDH PMS ✅ |

  Side effects:

  - 5 new unit tests in `src/tlcp/messages/ecdhe.rs::tests`:
    `ske_ecc_to_bytes_writes_uint16_sig_len_prefix`,
    `ske_ecc_from_body_parses_back`,
    `ske_ecc_from_body_rejects_truncated_input`,
    `ske_from_body_autodetects_ecdhe_by_ecparameters_prefix`,
    `ske_from_body_autodetects_ecc_when_prefix_absent`,
    `generate_ecc_then_verify_roundtrip_succeeds`,
    `generate_ecc_to_bytes_matches_interp_b_layout`.
  - 3 new unit tests in `src/tlcp/crypto/verify.rs::tests` (this
    file had no tests prior to 0.3.1):
    `verify_ske_signature_ecc_path_accepts_correct_sig`,
    `verify_ske_signature_ecc_path_rejects_bad_sig`,
    `verify_ske_signature_ecc_path_rejects_truncated_body`.

### Verification

- `cargo +stable fmt --all -- --check` clean.
- `cargo +stable clippy --workspace --all-features --all-targets -- -D warnings` clean.
- `cargo +stable test -p gm-tlcp` clean: gm-tlcp 85 unit tests (was 80 in 0.3.0) + 5 loopback tests + 32 integration tests + 4 GmSSL interop (7 `#[ignore]`d) + 8 doctests.
- `cargo +stable test -p gm-tlcp --features tlcp-gmssl-compat` clean (rollback path verified).
- `cargo +stable test -p gm-tlcp --features tlcp-strict` clean (deprecated no-op verified).
- `cargo +stable publish --dry-run -p gm-tlcp --registry crates-io` clean (44 files, 477.5 KiB).

### Audit-finding tally (post-0.3.1)

- **C-1** (ECDHE CKE u16 prefix) — Resolved by 0.3.0.
- **C-2** (static-ECC SKE shape) — **Resolved (client side)** by 0.3.1.
  Server-side static-ECC PMS decryption remains pending R-3 / 0.4.0.
- **C-3** (server 32-byte raw ECDH) — Resolved by 0.3.0.
- **C-4** (server-side ECC/RSA CKE) — Still blocked; R-3 / 0.4.0.

## [0.3.0] - 2026-09-08

### Changed — BREAKING (default mode flip)

- **Default mode is now GB/T 38636-2020 spec-compliant**.
  `tlcp-strict` is **deprecated** (kept as a no-op for source-level
  compatibility with 0.2.x callers' `Cargo.toml`/`build.rs` — see
  [Migration from 0.2.x to 0.3.0](#migration-from-02x-to-030) below).
  A new opt-in feature `tlcp-gmssl-compat` (default off) restores the
  pre-0.3.0 default-mode wire deviations for byte-for-byte interop with
  GmSSL 2026-06+ master and Tongsuo NTLS. Strategic pivot per user
  directive 2026-09-08: *"务必以完全实现最新 tlcp 规范为目标，而不是为了
  兼容 GmSSL 等"*.

  Behaviour matrix (which path is taken when):

  | Handshake step | Default (0.3.0) | `tlcp-gmssl-compat` (opt-in) |
  |---|---|---|
  | Client ECDHE `ClientKeyExchange` body | spec — no `uint16` length prefix (RFC 5246 §7.4.7) | GmSSL master — `uint16 payload_length ∥ payload` |
  | Static-ECC `ServerKeyExchange` | skip SKE entirely (RFC 5246 §7.4.3) | always read SKE (GmSSL ECDHE-style on static-ECC) |
  | Server ECDHE pre-master secret | SM2 KAP per GB/T 32918.3-2016 §6.4.2 (48-byte KDF output) | raw 32-byte ECDH x-coordinate (legacy 0.2.x default) |
  | `CertificateRequest` after ECDHE SKE | emitted by server (server also reads client's `Certificate` reply) | not emitted |
  | Client `CertificateVerify` after ECDHE SKE | emitted + verified against server sign cert | not emitted |
  | Server sign cert selection | used for SKE/CV signature verification | skipped |

  Audit findings resolved by this release:
  - **C-1** (non-spec `uint16` CKE prefix) — **resolved**: spec is now
    default; GmSSL deviation is opt-in.
  - **C-3** (server-side 32-byte raw ECDH PMS) — **resolved**: SM2 KAP
    is now default; raw ECDH is opt-in.
  - **C-2** (static-ECC SKE handling) — **partial**: default mode now
    skips SKE on static-ECC (RFC 5246 §7.4.3), but the spec-perfect
    sig-only SKE (`cr ∥ sr ∥ enc_cert` body, interpretation B) is
    **not yet implemented** and is the scope of **R-2** (gm-tlcp
    0.3.1). 0.3.0's default is still RFC-5246-strict (no SKE), not
    spec-perfect (sig-only SKE). See
    [`interop/AUDIT-2026-09-06-v2.md`](interop/AUDIT-2026-09-06-v2.md)
    §C-2 for the three interpretations.
  - **C-4** (server-side static-ECC / RSA CKE decryption) — **still
    blocked**: pending **R-3** (gm-tlcp 0.4.0).

- **Removed cfg gate from `cv_helper` module**.
  [`src/tlcp/cv_helper.rs`](src/tlcp/cv_helper.rs) was previously
  `#[cfg(feature = "tlcp-strict")]`. It is now unconditional and
  internally gates its single function on `#[cfg(not(feature =
  "tlcp-gmssl-compat"))]`, since the GmSSL-master shim path does not
  parse the server's `CertificateVerify`. `parse_handshake_message_local`
  gained a `#[allow(dead_code)]` because it is only reachable under
  the spec-default path (the gmssl-compat path reads CV inline from
  the wire).

- **Top-level docstring table inverted**.
  [`src/tlcp/mod.rs`](src/tlcp/mod.rs) "Limitations and interop
  boundaries" now leads with the spec-default column and lists the
  GmSSL deviations as opt-in.

- **Test naming updated**.
  [`src/tlcp/messages/client_key_exchange.rs`](src/tlcp/messages/client_key_exchange.rs):
  `default_*` → `gmssl_compat_*`, `strict_*` → `spec_default_*`.

### Migration from 0.2.x to 0.3.0

1. **If you were using default mode (no feature flag)** and connecting
   to GmSSL 2026-06+ master or Tongsuo NTLS: add
   `features = ["tlcp-gmssl-compat"]` to your `gm-tlcp` dependency in
   `Cargo.toml`. The wire deviations are restored, byte-for-byte.

2. **If you were using `features = ["tlcp-strict"]`** and connecting to
   openHiTLS / standards-strict peers: just remove the `tlcp-strict`
   feature flag from `Cargo.toml` — strict behaviour is now the
   default. (Leaving `tlcp-strict` in place still compiles; it is a
   deprecated no-op and emits a `cargo:warning=` if you run with
   `--warnings-as-errors`, but that is a build-script concern only.)

3. **Public API**: no signature changes. Only the wire-format and
   feature-flag names changed.

4. **No other crates need to bump**: `gm-tlcp`'s cascade consumers
   (`gm-crypto ^0.3`, `gm-tls ^0.2.1`, `gm-sm9-rs ^0.1.1`, `gm-ca ^0.1.2`)
   are unaffected — R-1 is gm-tlcp-internal.

### Verification

- `cargo +stable fmt --all -- --check` clean.
- `cargo +stable clippy --workspace --all-features --all-targets -- -D warnings` clean.
- `cargo +stable test --workspace` clean: gm-tlcp 74 unit tests + 5 loopback tests
  (incl. `gm_tlcp_kap_pms_roundtrip_with_real_keys`) pass under default mode.
- `cargo +stable test -p gm-tlcp --features tlcp-gmssl-compat` clean (rollback path verified).
- `cargo +stable test -p gm-tlcp --features tlcp-strict` clean (deprecated no-op verified).
- `cargo +stable publish --dry-run -p gm-tlcp --registry crates-io` clean.

## [0.2.2] - 2026-09-07

### Changed

- **Dependency bump**: \`gm-crypto\` requirement relaxed from
  \`0.2.0\` to \`0.3\` (caret range). Required so that the
  \`tlcp-strict\` ECDHE PMS code path can access the new
  \`Sm2EcdhKeypair::private_key_bytes()\` method that landed in
  \`gm-crypto 0.3.0\`. No public API change in this crate. Fully
  backwards-compatible: the default-mode wire path still works
  against \`gm-crypto 0.2.x\` if a downstream user pins to it,
  because \`compute_tlcp_ecdhe_pms\` is only reachable from the
  \`tlcp-strict\` feature flag which compiles fine on either
  version.

  Build/runtime effect for crates.io consumers:
    - Old: \`gm-tlcp 0.2.1\` pulled in \`gm-crypto 0.2.0\`; strict
      mode would compile but \`private_key_bytes()\` was missing
      from the published \`gm-crypto 0.2.0\`, so strict mode was
      effectively broken for crates.io consumers.
    - New: \`gm-tlcp 0.2.2\` pulls in \`gm-crypto >= 0.3\`, and
      \`gm-crypto 0.3.0\` provides \`private_key_bytes()\`. Strict
      mode now works end-to-end from crates.io.

## [0.2.1] - 2026-09-07

### Fixed

- **C-3 fix: server-side ECDHE PMS now uses SM2 KAP instead of raw ECDH**
  ([`src/tlcp/mod.rs`](src/tlcp/mod.rs) `accept_with_certs` step 8,
  [`src/tlcp/cv_helper.rs`](src/tlcp/cv_helper.rs) (new),
  [`src/tlcp/messages/certificate_request.rs`](src/tlcp/messages/certificate_request.rs) (new),
  [`src/tlcp/handshake/server.rs`](src/tlcp/handshake/server.rs),
  [`src/tlcp/crypto/verify.rs`](src/tlcp/crypto/verify.rs),
  [`src/tlcp/messages/mod.rs`](src/tlcp/messages/mod.rs),
  [`gm-crypto/src/sm2.rs`](../gm-crypto/src/sm2.rs),
  [`tests/gm_tlcp_loopback.rs`](tests/gm_tlcp_loopback.rs) (new)).
  Audit finding **C-3** in
  [`interop/AUDIT-2026-09-06-v2.md`](interop/AUDIT-2026-09-06-v2.md) §C-3
  (the original [v1](interop/AUDIT-2026-09-06.md) wording on x̂ was
  corrected in v2; the v2 wording is the audit of record).
  The server now computes the pre-master secret via
  `compute_tlcp_ecdhe_pms(..., z_server, z_client, 48)` —
  `V = [x̄_R_A · r_A + k_A] · (R_B · x̄_R_B + P_B)` then
  `KDF(x_V ∥ y_V ∥ Z_A ∥ Z_B, 48)` — matching the client call site and
  the spec (GB/T 38636-2020 §6.4.6.2 + GM/T 0003.3-2012 §6.1 B4/B6/A5/A7).
  Without this fix, the server emitted a 32-byte raw ECDH x-coordinate
  while the client (and GmSSL master / openHiTLS / Tongsuo) emit a
  48-byte KDF output, so the two sides could never agree on
  `master_secret`. Strict-only (`--features tlcp-strict`); default
  mode preserves the historical 32-byte path for byte-for-byte interop
  with the existing `tests/gmssl_interop.rs` flow.

  Side effects of the strict-mode server-side change:
  - New `TlcpCertificateRequest` message type per GB/T 38636-2020 §6.4.5.5.
  - Server writes `CertificateRequest` after `ServerKeyExchange` and
    reads the client's `Certificate` reply before `ClientKeyExchange`.
    Reads `CertificateVerify` if present and verifies it against the
    client sign cert + distid (configurable via the new
    `with_client_sign_distid` setter).
  - New `TlcpAcceptor` setters: `with_server_enc_distid`,
    `with_client_enc_distid`, `with_client_sign_distid`
    (audit M-3, server side; client-side equivalents were already
    shipped in 0.2.0).
  - New `gm_crypto::sm2::Sm2EcdhKeypair::private_key_bytes()` accessor
    to feed the ephemeral scalar into the KAP without exposing internal
    `Scalar` machinery.
  - Bonus wire-format fix: the ECDHE SKE signature verify path now
    accepts both raw r∥s (64 bytes, what `Sm2Signer::sign` emits and
    what GmSSL master emits) and DER-framed signatures. Previously the
    server emitted raw r∥s but the connector's verify path only
    accepted DER, so the existing `gmssl_interop` flow could never
    succeed end-to-end (it was `#[ignore]`-d in CI). Now strict mode
    self-loops work, and the GitHub `gm-tlcp × GmSSL TLCP Interop`
    workflow flips from queued/never-run to success.

### Added

- New regression test
  [`tests/gm_tlcp_loopback.rs::gm_tlcp_kap_pms_roundtrip_with_real_keys`](tests/gm_tlcp_loopback.rs)
  — feeds real GmSSL-generated SM2 dual-cert keypairs into
  `compute_tlcp_ecdhe_pms` and asserts both sides produce an identical
  48-byte PMS. Skips silently if `gmssl` is not on PATH. Verified
  locally under both default and `--features tlcp-strict` modes.

- New `.gitignore` rules in `gm-tlcp/.gitignore` blocking
  `tests/**/*.pem|.key|.crt|.csr` and `tests/fixtures/`, so the test
  cert artefacts generated by `support::cert_setup` can never be
  accidentally pushed to a public mirror.

[Unreleased]: https://github.com/GM-Engineers/gm/compare/main...HEAD
[0.8.2]: https://github.com/GM-Engineers/gm/compare/gm-tlcp-v0.8.1...gm-tlcp-v0.8.2
[0.6.5]: https://github.com/GM-Engineers/gm/compare/gm-tlcp-v0.6.4...gm-tlcp-v0.6.5
[0.6.4]: https://github.com/GM-Engineers/gm/compare/gm-tlcp-v0.6.3...gm-tlcp-v0.6.4
[0.6.3]: https://github.com/GM-Engineers/gm/compare/gm-tlcp-v0.6.2...gm-tlcp-v0.6.3
[0.6.2]: https://github.com/GM-Engineers/gm/compare/gm-tlcp-v0.6.1...gm-tlcp-v0.6.2
[0.6.1]: https://github.com/GM-Engineers/gm/compare/gm-tlcp-v0.6.0...gm-tlcp-v0.6.1
[0.6.0]: https://github.com/GM-Engineers/gm/compare/gm-tlcp-v0.5.3...gm-tlcp-v0.6.0
[0.5.3]: https://github.com/GM-Engineers/gm/compare/gm-tlcp-v0.5.2...gm-tlcp-v0.5.3
[0.5.2]: https://github.com/GM-Engineers/gm/compare/gm-tlcp-v0.5.1...gm-tlcp-v0.5.2
[0.5.1]: https://github.com/GM-Engineers/gm/compare/gm-tlcp-v0.5.0...gm-tlcp-v0.5.1
[0.5.0]: https://github.com/GM-Engineers/gm/compare/gm-tlcp-v0.4.0...gm-tlcp-v0.5.0
[0.4.0]: https://github.com/GM-Engineers/gm/compare/gm-tlcp-v0.3.1...gm-tlcp-v0.4.0
[0.3.1]: https://github.com/GM-Engineers/gm/compare/gm-tlcp-v0.3.0...gm-tlcp-v0.3.1
[0.3.0]: https://github.com/GM-Engineers/gm/compare/gm-tlcp-v0.2.2...gm-tlcp-v0.3.0
[0.2.2]: https://github.com/GM-Engineers/gm/compare/gm-tlcp-v0.2.1...gm-tlcp-v0.2.2
[0.2.1]: https://github.com/GM-Engineers/gm/compare/gm-tlcp-v0.2.0...gm-tlcp-v0.2.1
[0.2.0]: https://github.com/GM-Engineers/gm/compare/gm-tlcp-v0.1.0...gm-tlcp-v0.2.0
[0.1.0]: https://github.com/GM-Engineers/gm/releases/tag/gm-tlcp-v0.1.0

## [0.2.0] - 2026-09-07

### Changed

- **Dead SM2-ephemeral-key field removed from `TlcpClientHello` / `TlcpServerHello`**
  ([messages/client_hello.rs](src/tlcp/messages/client_hello.rs),
  [messages/server_hello.rs](src/tlcp/messages/server_hello.rs),
  [handshake/client.rs](src/tlcp/handshake/client.rs),
  [handshake/server.rs](src/tlcp/handshake/server.rs)).
  Audit finding **M-1** in [`interop/AUDIT-2026-09-06.md`](interop/AUDIT-2026-09-06.md):
  the `sm2_ephemeral_public` field, the `with_ephemeral_key()` setter, and the
  in-parser that consumed the standard `extensions_length` as an SM2-key length
  were unreachable code. The TLCP spec defines no Hello-extension semantics;
  the previous code silently mis-parsed any peer that sent real extensions
  (e.g. `extended_master_secret`). The new code silently ignores trailing
  bytes after the compression-methods block, matching GmSSL/Tongsuo behaviour.
  This is a **public-API breaking change** but has no in-tree callers.

### Added

- **Cargo feature flag `tlcp-strict`** (no behaviour change in default mode).
  When enabled, gm-tlcp emits and accepts the strict GB/T 38636-2020 wire
  format on the parts of the handshake where the deployed GmSSL/Tongsuo
  ecosystem diverges from the spec (currently: audit findings **C-1** for
  ECDHE `ClientKeyExchange` length prefix, **C-2** for static-ECC
  `ServerKeyExchange`). The default (no feature) preserves byte-for-byte
  interop with GmSSL master and Tongsuo NTLS. The cfg-gated logic for C-1
  and C-2 will land in the next minor release.

- **C-1 fix behind feature `tlcp-strict`** (no behaviour change in default
  mode). Audit finding **C-1** in [`interop/AUDIT-2026-09-06.md`](interop/AUDIT-2026-09-06.md):
  gm-tlcp's ECDHE `ClientKeyExchange` body used a non-standard 16-bit
  length prefix to match GmSSL 2026-06+ master (`tls_uint16array_to_bytes`),
  which broke interop with standards-strict peers like openHiTLS (alert
  *Decode Error*). When `tlcp-strict` is enabled, the prefix is omitted
  on the encoder side and not consumed on the decoder side, matching
  RFC 5246 §7.4.7 / GB/T 38636-2020 §6.4.1.6. Verified against openHiTLS
  `s_server -tlcp` (Docker, `tlcp-bin/`): the strict-mode client
  successfully progresses past the CKE step where the default-mode client
  was rejected. New cfg-gated unit tests (`tests` mod in
  [messages/client_key_exchange.rs](src/tlcp/messages/client_key_exchange.rs))
  assert exact wire bytes in both modes.

- **C-2 fix behind feature `tlcp-strict`** (no behaviour change in default
  mode). Audit finding **C-2** in [`interop/AUDIT-2026-09-06.md`](interop/AUDIT-2026-09-06.md):
  gm-tlcp unconditionally emitted and read `ServerKeyExchange` regardless
  of suite type, while standards-strict peers omit SKE for static-ECC
  suites (RFC 5246 §7.4.3 / GB/T 38636-2020 §6.4.1.5). Under `tlcp-strict`:
  - The client skips the SKE read+verify block entirely for static-ECC
    suites (`suite.ecdhe == false`) and tracks whether `ServerHelloDone`
    was already consumed in step 5.5 so step 6 doesn't hang waiting for
    a record the standards-strict server doesn't send.
  - The server skips the SKE generate+emit block for static-ECC suites
    and returns an explicit `"strict-mode server-side static-ECC PMS
    decryption is not implemented"` error if a static-ECC client connects
    (the static-ECC server PMS-decrypt path is tracked separately).
  Verified against openHiTLS `s_server -tlcp` for the e013 suite: the
  strict-mode client now progresses past the previous step-6 hang and
  reaches the Finished stage (the remaining `Decrypt Error` on Finished
  is a downstream PMS/distid issue tracked as **M-3**). In default mode
  the historical "always read SKE, fall through" behaviour is kept for
  GmSSL/Tongsuo interop.

- **M-3 partial: configurable SM2 distid for ECDHE PMS and CV
  signature** (no behaviour change when defaults are used). Audit
  finding **M-3** in [`interop/AUDIT-2026-09-06.md`](interop/AUDIT-2026-09-06.md):
  the SM2 `distid` was hard-coded to `"1234567812345678"` at the
  Z-value computation site (`mod.rs:1846`) and the CV self-verify site
  (`mod.rs:1929`). Three new builder methods on `TlcpConnector`:
  - `with_server_enc_distid(distid)` — `Z_server` in ECDHE PMS
  - `with_client_enc_distid(distid)` — `Z_client` in ECDHE PMS
  - `with_client_sign_distid(distid)` — `Z_client` for CV signature
  When unset, all three fall back to `"1234567812345678"` (the GmSSL /
  Tongsuo / openHiTLS convention), so existing GmSSL interop is
  preserved. CV signing now uses `Sm2Signer::new_with_distid` with the
  configured distid (instead of `Sm2Signer::new` which hard-codes the
  PEM-loader's default), and the CV self-verify step uses the same
  distid for consistency. New unit tests in
  [mod.rs `tests` mod](src/tlcp/mod.rs) cover default-None, custom
  values, and the empty-string-is-distinct-from-None invariant.
  Verified by `cargo test --lib` (64/64 pass) in both default and
  strict modes. Note: PR4 fixes the *configuration* surface; the
  *root cause* of the openHiTLS `Decrypt Error (51)` on Finished
  remains an open interop issue under investigation (x̂ transform
  alignment between gm-tlcp and openHiTLS' SM2 key-agreement) and is
  tracked separately as a follow-up.

- **m-1, m-3, m-4, m-5, m-6, D-1, D-2 fixes** (audit cleanup, no
  behaviour change for spec-compliant peers). Audit findings
  **m-1** through **m-6** plus **D-1** and **D-2** in
  [`interop/AUDIT-2026-09-06.md`](interop/AUDIT-2026-09-06.md):
  - **m-1**: `ClientHello::new()` and the server-side handshake
    constructors now set the first 4 bytes of `random` to the
    current GMT Unix time per RFC 5246 §7.4.1.2 (helper
    `tlcp::constants::current_gmt_unix_time()`).
  - **m-3**: removed the stale `#[allow(dead_code)]` on
    `TLCP_RECORD_TYPE_CCS` (it has always been used by the
    handshake state machine; the attribute was a historical
    leftover).
  - **m-4**: `TlcpClientHello::from_body` now rejects non-null
    `compression_methods` per GB/T 38636-2020 §6.4.1.1 (TLCP only
    supports 0x00).
  - **m-5**: `TlcpServerHello::from_bytes` now rejects unknown
    `cipher_suite` IDs and non-null `compression_method`. The
    four TLCP suites are enumerated explicitly with a clear error
    message.
  - **m-6**: `TlcpClientHello::from_body` now enforces
    `session_id_len <= MAX_SESSION_ID_LEN` (32) per
    GB/T 38636-2020 §6.4.1.1.
  - **D-1**: rewrote the `tlcp/alert.rs` module doc to remove the
    internal contradiction (the old text said "specifies
    HANDSHAKE content type, not alert content type" and then
    "the current master is correct" — but the code at
    `mod.rs:162` and the actual GB/T 38636-2020 §6.2.2.1 both
    confirm the standard uses ALERT content type 0x15, identical
    to RFC 5246 §7.2 and to current GmSSL master).
  - **D-2**: added a top-level "Limitations and interop
    boundaries" section to
    [mod.rs](src/tlcp/mod.rs) that enumerates the six divergences
    between default and strict modes in a table (CKE prefix,
    SKE-for-static-ECC, distid, GMT-time random, compression /
    cipher-suite validation, session_id_len cap), and tells
    production callers which mode to pick for GmSSL vs
    openHiTLS / Tongsuo, and warns that running gm-tlcp as a
    server for static-ECC suites is not yet supported.
  - 8 new unit tests in the message-parser `tests` mods cover
    the m-1, m-4, m-5, m-6 changes. Verified by `cargo test
    --lib` (72/72 pass) in both default and strict modes.

## [0.1.0] - 2026-09-04

First standalone release of `gm-tlcp`, extracted from `gm-tls`.
See commit [`28fbca1`](https://github.com/GM-Engineers/gm/commit/28fbca1)
for the extraction itself and the public API baseline.

### Added

#### Crate structure
- **`gm-tlcp` standalone crate**: TLCP (GB/T 38636-2020) implementation in pure
  Rust with zero dependency on `gm-tls`. The previous `gm_tls::tlcp::*`
  re-export shim and `GmTlsStream::with_version(..., TLCP_VERSION_1_0)` bridge
  in `gm-tls` have been removed outright (no deprecation cycle — the entire
  TLCP path moved out under the same major version of `gm-tls`).

#### TLCP handshake (GB/T 38636-2020)
- Full client + server handshake state machine covering all 9 handshake
  message types: `ClientHello`, `ServerHello`, `ServerKeyExchange`,
  `ServerHelloDone`, `Certificate`, `ClientKeyExchange`, `CertificateVerify`,
  `Finished`, `CertificateRequest`.
- SM2 ECDHE key agreement per GB/T 32918.3-2016 §6.4.2
  (`compute_tlcp_ecdhe_pms`).
- SM3-based PRF per RFC 5246 §5 P_hash (adapted for SM3).
- Dual-certificate handling: separate SM2 signing and encryption
  certificate chains (a TLCP requirement distinct from TLS 1.3's single
  certificate).
- ECDHE and static ECC suites both supported.

#### TLCP record layer
- SM4-GCM and SM4-CBC + HMAC-SM3 record-layer encryption and authentication.
- Correct CBC padding per RFC 5246 §6.2.3.2 / GB/T 38636-2020 §6.2.3.2
  (verified against `gmssl tlcp_server` master byte-for-byte — see
  `GmSSL-fixed-bugs-summary.md` in `interop/tongsuo/upstream/`).
- Async `AsyncRead + AsyncWrite` via `tokio` I/O traits
  (`TlcpStream<S>` is generic over the transport).

#### Session resumption
- `TlcpSessionCache` with FIFO eviction (default 1024 sessions, 24 h TTL)
  and per-entry `TlcpResumedSession` state. `TlcpResumeResult` enum
  distinguishes `Resumed`, `New`, and `Rejected` outcomes.

#### Errors & alerts
- `TlcpError` enum with `#[non_exhaustive]` attribute. Variants cover
  handshake failures, I/O errors, sequence overflow, parse errors, GCM
  nonce reuse (the catastrophic-failure variant), record-layer errors,
  invalid handshake types / messages, and invalid state transitions.
- `TlsError` type alias preserved for source-level compatibility with
  pre-split `gm-tls` consumers.
- `TlcpAlert` / `TlcpAlertLevel` / `TlcpAlertDescription` model the
  alert protocol messages.

#### Examples & docs
- `examples/simple_client.rs` / `simple_server.rs` — minimal end-to-end
  TLCP request/response.
- `examples/interop_client.rs` — interoperability CLI driven by env vars.
- `examples/interop_proxy.rs` — middleware-style proxy harness.
- `examples/pms_kat.rs` — Known-Answer Test for the PMS derivation
  (marked ⚠️ TEST ONLY).
- `PUBLISHING.md` — maintainer-facing notes on `cargo package` /
  crates.io publish mechanics.

### Interop verified

- **GmSSL 3.2.0** (released) — handshake + APP_DATA byte-for-byte
  round-trip verified for all 4 cipher suites.
- **GmSSL 3.3.0-dev master (`1183+`)** — same as above, plus
  double-signed CertificateVerify path (`client_certificate_verify = 1`
  enforced by master per 2026-06 server-side change).
- **Tongsuo 8.3.0** — open investigation in `interop/tongsuo/upstream/`
  (Tongsuo-side NTLS state-machine rejects the TLCP version byte
  `0x0101`; tracked separately).

### Testing

- 58 lib unit tests
- 32 integration tests (`tests/integration_tlcp.rs`)
- 4 default GmSSL interop tests, with 7 more `#[ignore]`-gated that
  require `gmssl` on `PATH` and run with `cargo test -- --ignored`
- 8 doctests
- 4 fuzz harnesses (`cargo +nightly fuzz run <target>`)

### Security

- 4-pass independent security audit performed pre-release (see commit
  `7b274ad`). Audit covered:
  1. PMS / master-secret / key-material lifecycle (zeroize-on-Drop)
  2. Constant-time comparison for signature / MAC / HMAC / Finished
  3. Record-layer framing edge cases (CBC padding off-by-one regression
     tests now in `cbc_record_roundtrip_various_plaintext_lengths`)
  4. Transcript ordering, CertificateVerify SM2 hash binding, and
     interop-correctness vs gmssl
- All four audit passes passed without findings requiring code changes
  beyond the bug fixes documented under `Bug fixes` below.

### Bug fixes (carried over from the gm-tls → gm-tlcp migration)

- `TlcpStream::poll_read` GCM decrypt path was building the AAD from a
  stale ciphertext slice — corrected.
- CBC explicit-IV copy-in was reading 17 bytes instead of 16 in some
  handshake paths — corrected.
- `TlcpFinished::verify_data` was not being reset across session
  resumption; now re-derived per handshake.
