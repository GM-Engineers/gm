# Changelog

All notable changes to the `gm-ca` crate will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.4] - 2026-12-02

### Changed

- The `gm-crypto` dependency requirement moves from `^0.3` to `^0.4`.
  `gm-crypto 0.4.0` splits its algorithm families into individual Cargo
  features; `gm-ca` keeps the default feature set, so its own public API is
  unchanged.

### Tested against

- `gm-crypto 0.4.0` — the sibling-crate version this release was built and
  tested against (the dependency requirement is `^0.4`).
- `gm-tls 0.2.17` — the sibling-crate version this release was built and
  tested against (the dependency requirement is `^0.2.2`).

### Removed

- The `prost-types` dependency was removed. Nothing in the crate referenced
  it, so it is no longer part of `gm-ca`'s published dependency closure.

### Fixed

- **Stale SPKI assertion in `tests/tlcp_loopback_sm2.rs`.** The test
  `sm2_issued_sign_cert_has_sm2_spki_and_sm3withsm2_sig` still expected the
  *implicit* SM2 form in the SPKI `AlgorithmIdentifier` (the sm2 OID used
  directly as the algorithm OID). `cert.rs` has emitted the RFC 5480 §2.1.1
  named-curve form — `SEQUENCE { id-ecPublicKey (1.2.840.10045.2.1),
  sm2p256v1 (1.2.156.10197.1.301) }` — since the DER-compliance work, and
  `cert.rs::regression_spki_uses_id_ec_public_key_with_sm2_curve` asserts
  exactly that. The two assertions contradicted each other, so the test
  failed whenever it was actually run. It now asserts the named-curve
  algorithm OID *and* the named-curve parameters OID, which keeps the
  original intent (catching an accidental SPKI / signature OID swap).
  The test lives behind `#![cfg(feature = "tlcp-profiles")]`, so the CI step
  for `gm-ca` now enables that feature — previously the binary was skipped
  entirely and the stale assertion was never reached.

- **X.509 / CRL `signatureValue` DER wrap (RFC 5480 §3, GM/T 0015-2012 §6).**
  gm-ca 0.4.2 wrapped the raw 64-byte SM2 signature (`r||s`)
  returned by [`Sm2Signer::sign`](gm_crypto::sm2::Sm2Signer::sign)
  directly in the BIT STRING `signatureValue` field, omitting the
  DER `ECDSA-Sig-Value = SEQUENCE { INTEGER r, INTEGER s }`
  wrapper that RFC 5480 §3 and GM/T 0015-2012 §6 require. Every
  strict DER consumer rejects the resulting cert:
  - `gmssl certparse`: `read certificate failure` at
    `x509_tbs_cert_from_der:1052`.
  - `x509-cert` 0.3: `Error { kind: Value { tag: Tag(0x02: INTEGER) } }`.
  - OpenSSL 3.6: parses but downstream ECDSA signature verification
    fails because the BIT STRING body is not a valid ECDSA-Sig-Value.
  - `x509-parser` 0.16 (the only one gm-ca tests round-tripped
    through) silently accepts the malformed encoding because it
    does not interpret the BIT STRING contents — hence the bug
    went undetected.

  Fix: new `wrap_sm2_signature_for_x509(signature: &[u8]) -> Vec<u8>`
  helper wraps the raw 64 bytes via
  [`gm_crypto::sm2::sm2_signature_raw_to_der`](gm_crypto::sm2::sm2_signature_raw_to_der)
  before the BIT STRING emission. All four SM2 call sites in
  `cert.rs` — root self-sign (`self_sign_ca`), CSR signing
  (`sign_csr_with_profile_and_seconds`), renewal
  (`renew_certificate_with_profile_and_seconds`), and CRL
  generation (`generate_crl`) — now route their signature through
  this helper. CRLs gain the fix for free (they use the same
  `signatureValue` layout per RFC 5280 §5.1.1).

  Note for downstream callers: gm-crypto already exposed the
  `sm2_signature_raw_to_der` function for X.509/CMS use; gm-tlcp
  has used it since 0.5.0 in its handshake signature verifier
  (`src/tlcp/crypto/verify.rs`, `src/tlcp/messages/ecdhe.rs`,
  `src/tlcp/mod.rs`). gm-ca simply had not adopted it.

### Fixed (cont.)

- **AuthorityKeyIdentifier IMPLICIT tagging (RFC 5280 §4.2.1.1).**
  gm-ca 0.4.2 wrapped the `keyIdentifier` bytes as
  `[0] EXPLICIT OCTET STRING`, producing
  `A0 <len> 04 <len> <bytes>`. The RFC default is IMPLICIT —
  `A0 <len> <bytes>` — which is also what every major TLS
  stack (GmSSL, OpenSSL, BoringSSL, Rustls) emits and what
  RFC 5280 §A.1 examples show. The EXPLICIT form is valid
  DER but causes `x509-cert` 0.3 to fail with
  `Error { kind: Value { tag: Tag(0x02: INTEGER) } }`
  (it expects the `[0]` payload to start directly with
  OCTET STRING content, not an inner TLV).

  Fix: `build_authority_key_id_from_hash` in `cert.rs`
  now emits the IMPLICIT form by hand
  (`0xA0` tag + length + raw bytes, no `der_octet_string`
  wrapper around the key-id bytes).

### Fixed (cont.)

- **SPKI named-curve encoding (RFC 5480 §2.1.1).**
  gm-ca 0.4.2 emitted the SubjectPublicKeyInfo
  AlgorithmIdentifier as
  `SEQUENCE { OID(sm2 = 1.2.156.10197.1.301), NULL }` —
  the implicit SM2 form permitted by GM/T 0003.4-2012.
  OpenSSL 3.6's `X509_PUBKEY_get0` reports
  `error:03000072:digital envelope routines:X509_PUBKEY_get0:decode error`
  and cannot load the public key, and GmSSL's `x509_tbs_cert_from_der`
  rejects the cert before any application-level processing.

  Fix: `sm2_spki_alg_id()` now emits the RFC 5480 named-curve form
  `SEQUENCE { OID(id-ecPublicKey = 1.2.840.10045.2.1), OID(sm2p256v1 = 1.2.156.10197.1.301) }`.
  This matches what `gmssl certgen` itself emits (verified
  against a self-signed reference cert) and what every
  standard X.509 stack expects.

### Fixed (cont.)

- **X.509 `Version` INTEGER value (RFC 5280 §4.1.2.1).**
  gm-ca 0.4.2 wrote the version field as INTEGER 3 (decimal).
  X.509 `Version ::= INTEGER { v1(0), v2(1), v3(2) }` is
  0-based — v3 must encode as INTEGER 2. OpenSSL 3.6's
  `x509 -text` reported `Version: Unknown (3)` for every
  gm-ca cert, and GmSSL's `x509_tbs_cert_from_der` rejected
  the cert at line 1052 because no version was matched.

  Fix: `build_tbs_certificate` in `cert.rs` now passes
  `&[0x02]` (decimal 2) to `der_integer_positive` for the
  version field. The CRL builder at `generate_crl`
  already used `&[1]` (CRL v2 = 1, also 0-based) and is
  untouched.

### Regression coverage

- Four new `#[cfg(test)]` regression tests in `cert::tests`:
  `regression_signature_is_der_ecdsa_sig_value` (asserts the
  BIT STRING body starts with SEQUENCE tag 0x30 and contains
  INTEGER r / INTEGER s in the DER ECDSA-Sig-Value shape),
  `regression_authority_key_identifier_uses_implicit_tagging`
  (asserts the AKI extension's content uses `[0] IMPLICIT`,
  not `[0] EXPLICIT`, by checking no inner `04` OCTET STRING
  tag is present inside the `[0]` wrapper),
  `regression_version_is_v3_integer_2` (asserts
  `X509Certificate::version() == X509Version::V3`), and
  `regression_spki_uses_id_ec_public_key_with_sm2_curve`
  (asserts the SPKI AlgorithmIdentifier is `1.2.840.10045.2.1`
  via x509-parser's OID API). These tests would have caught
  the four bugs above had they existed at 0.4.2 publication.

## [0.4.3] - 2026-09-26

### Summary

DER compliance patch. Four wire-format bugs in cert.rs and
the CRL path — collectively the reason gm-ca 0.4.2 certs
were rejected by every standard X.509 stack outside of
gm-ca's own tests (which round-trip through the very lenient
`x509-parser` 0.16). One external developer cross-validation
caught all four in sequence; this release restores
interoperability with GmSSL 3.1.1, OpenSSL 3.6, and
`x509-cert` 0.3.

The bugs fixed are wire-format only — no public API change,
no SemVer-breaking change to the gRPC surface, no SQL schema
change. All 32 pre-existing lib tests + 11 integration tests
in gm-ca, and all 190 tests in gm-tlcp / gm-tls that consume
gm-ca certs, continue to pass with no fixture changes.

### Notes for downstream consumers

gm-ca 0.4.2 certs already issued and in the wild will remain
parseable by lenient parsers (`x509-parser` 0.16) but are
**not retroactively fixed** — reissue from the same CSR
to obtain a 0.4.3-compliant cert if strict interop with
GmSSL / OpenSSL / `x509-cert` is required. The CA private
key is unchanged across versions, so reissuance does not
require CA re-provisioning.

- **Structured `CaErrorCode` enum** (PR-4.27 / mirror of
  gm-tls PR-4.18 + gm-tlcp PR-4.21): new
  `gm_ca::error::CaErrorCode` enum with 7 variants:
  `InvalidArgument`, `InvalidCsr`, `SigningFailed`,
  `CertificateNotFound`, `InvalidCertificate`,
  `DatabaseError`, `InternalError`. Acquire the code
  via [`CaError::code()`](crate::error::CaError::code).
  `#[non_exhaustive]` for forward compatibility.
- **Structured error-code metrics** (PR-4.27 / mirror
  of gm-tls PR-4.22): new
  `gm_ca::metrics::record_error_code(code: CaErrorCode)`
  emits `gmca_errors_total{code="<CaErrorCode Debug>"}`
  with the canonical `code` label (matches the
  `gmtls_handshake_errors_total{role, code}` and
  `gmtlcp_handshake_errors_total{role, code}` label
  shape so dashboards can use a unified query pattern
  across the three crates).
- **PR-4.27 unit tests** (4) in
  `mod pr427_record_error_code_tests`:
  - `record_error_code_accepts_all_variants` —
    every `CaErrorCode` is reachable.
  - `all_ca_error_variants_have_a_code` — every
    `CaError` variant maps to exactly one
    `CaErrorCode` (1-to-1, no overlap, no missing case);
    `Debug` representations are all distinct (required
    for bounded Prometheus label cardinality).
  - `legacy_record_error_still_callable` — the
    deprecated `record_error(&str)` API continues to
    emit `gmca_errors_total{type="..."}` for one release
    cycle so existing dashboards do not break.
  - `record_error_code_is_thread_safe` — 8 threads × 7
    variants concurrent exercise (no panics, no races).

### Changed

- **gm-ca bumped to 0.4.2** (from 0.4.1). The new
  `record_error_code` API and the `CaErrorCode` enum
  are observable. No public function signatures were
  broken (the legacy `record_error(&str)` API is
  retained and deprecated — see below).
- **`record_error(&str)` API deprecated**: continues
  to emit `gmca_errors_total{type="..."}` (legacy
  string label) but emits a `#[deprecated(since =
  "0.4.2")]` compile-time warning. New call-sites
  should use `record_error_code(CaErrorCode::Xxx)`
  for compile-time-checked label values. The legacy
  `type` label will be removed in gmca 0.5.0 — at that
  point callers still passing strings will get a
  build break, prompting them to migrate.
- **All 9 call-sites in `service.rs` migrated** from
  string-based `metrics::record_error("xxx")` to
  structured `metrics::record_error_code(CaErrorCode::Xxx)`.
  Mapping (pre-PR-4.27 string → `CaErrorCode`):
  - `"invalid_profile_json"` → `InvalidArgument`
    (2 sites: `SignCertificate`, `RenewCertificate`)
  - `"csr_parse_failed"` → `InvalidCsr`
    (1 site: `SignCertificate`)
  - `"sign_failed"` → `SigningFailed`
    (1 site: `SignCertificate`)
  - `"renew_revoked_cert"` → `InternalError`
    (1 site: `RenewCertificate`)
  - `"renew_failed"` → `InternalError`
    (1 site: `RenewCertificate`)
  - `"db_insert_failed"` → `DatabaseError`
    (2 sites: `SignCertificate`, `RenewCertificate`)
  - `"revoke_failed"` → `DatabaseError`
    (1 site: `RevokeCertificate`)
- **`describe_ca_metrics` updated**: the
  `gmca_errors_total` description now documents the
  PR-4.27 dual-label contract (both `code` and `type`
  are emitted during the migration window).

### Changed (prior)

- **Rate limiter is now per-caller (peer IP) instead of global**
  (PR-4.12 / P2-7): pre-PR-4.12 the CA service used a single
  `Arc<Mutex<TokenBucket>>` shared across all callers, meaning
  one misbehaving client could exhaust tokens and lock out
  every legitimate client. PR-4.12 replaces it with a
  `PerCallerLimiter` (`HashMap<IpAddr, TokenBucket>`):
  each distinct client IP gets its own bucket; one client's
  exhaustion no longer blocks other clients. Idle entries
  are reaped after 10 minutes (configurable via
  `CaServiceImpl::with_rate_limit_idle_ttl`). New counter
  `gmca_rate_limited_total{caller_ip}` enables per-caller
  alerts. The `Request<T>` shim falls back to a placeholder
  IP (`0.0.0.0`) when `remote_addr()` is `None` (unix
  sockets, in-process tests). Five new unit tests in
  `pr412_per_caller_rate_limit_tests` cover the limiter
  contract. Bumps gm-ca to 0.4.1 (patch; public API
  signatures unchanged — `with_rate_limit(capacity,
  refill_period)` now applies per-caller instead of
  globally).

### Added

- **Configurable mTLS (PR-4.2 / P1-1)**. New env var
  `GRPC_TLS_REQUIRE_CLIENT_AUTH` enables client-certificate
  authentication on the gRPC listener (mTLS + Bearer Token
  dual-factor). Accepted values: `1` / `true` / `yes` / `on`
  (case-insensitive) enable mTLS; everything else (including
  unset, empty string, `0`, `garbage`) disables it. Default
  `false` preserves pre-PR-4.2 behavior. Client cert chain
  validation reuses `gm_tls::TlsConfig::with_require_client_auth`,
  which internally calls `verify_cert_chain_sm2_chain`.

- **`gm-ca-server` binary**: new `parse_bool_env` helper (file
  scope) for the above. 9 new unit tests cover the env-var
  parsing semantics exhaustively.

- **gm-ca 0.4.0**: version bump (minor; new opt-in public env var).

- **`gm-crypto` / `gm-tlcp` dev-deps**: cascade-bump gm-ca
  constraint from `^0.3` to `^0.4` to follow the workspace.

### Added (PR-3.1)

- **`SignCertificateRequest` / `RenewCertificateRequest` (proto v0.3.0, PR-3.1)** gain two additive fields for SPIRE Workload API support:
  - `validity_seconds` (int64, field 3): sub-day TTL. When > 0,
    takes precedence over the legacy `validity_days` field. Range
    `1..=31_536_000` (1s .. 365d). SPIRE SVID rotation typically
    issues 1h~24h SVIDs — structurally incompatible with the
    pre-3.0 integer-day granularity.
  - `profile_json` (string, field 4): JSON-encoded `CertProfile`
    (see `gm_ca::cert_profile::CertProfile` for the schema). Empty
    string = fall back to `CertProfile::default()` (v0.1.x /
    v0.2.x wire format). Used by SPIRE Server to pass URI SANs
    (`spiffe://trust.domain/ns/.../sa/...`) + the appropriate
    KU/EKU layout per SVID type.
- **`CaSigner::sign_csr_with_profile_and_seconds` /
  `RsaCaSigner::sign_csr_with_profile_and_seconds` /
  `CaSigner::renew_certificate_with_profile_and_seconds`** — direct
  signer entry points accepting `validity_seconds: i64`. The pre-3.0
  `_with_profile` methods are preserved as thin wrappers that
  convert days to seconds.
- **`CertProfile` (and nested `KeyUsageBits`, `ExtendedKeyUsage`,
  `GeneralName`) gains `serde::Serialize` / `Deserialize`** —
  required for the new `profile_json` gRPC field. JSON
  representation uses snake_case field names; the SAN enum is
  internally tagged (`{"type":"uri","value":"..."}`).
- **`tests/sign_certificate_v3.rs`** (PR-3.1, new file, 11 tests)
  exercises backward compatibility (pre-v0.3.0 clients using only
  `validity_days`), sub-day TTL (1h / 5min SVID scenarios),
  profile_json URI SAN passthrough (verifying the SPIFFE-ID URI
  appears in the issued cert's SAN extension), precedence
  (seconds beats days), and validation (invalid JSON / out-of-range
  seconds).

### Changed

- **`CertProfile` carries `#[serde(default)]`** at the struct level
  (and `KeyUsageBits` likewise), so callers can pass partial JSON
  profiles; missing fields default to `false` / `Default::default()`.
- **gm-ca bumped to 0.3.0** (from 0.2.2): proto wire-format addition
  (additive, backward-compatible) + new public API methods
  (`sign_csr_with_profile_and_seconds` et al.) + new dependencies
  (`serde`, `serde_json`) constitute a minor-version bump per SemVer.
  Downstream dev-deps `gm-crypto` (`^0.2` → `^0.3`) and `gm-tlcp`
  (`^0.2` → `^0.3`) track accordingly.

### Fixed

- **`notBefore` is now back-dated by 5 minutes when issuing a new
  certificate**, so freshly-issued certs do not trigger
  `"certificate has expired or is not yet valid"` on a verifier
  whose clock is modestly behind the CA's. The back-date is
  applied via a new `now_utc_for_x509()` helper (constant
  `NOT_BEFORE_CLOCK_SKEW_TOLERANCE = 300 s`). Combined with
  `utctime()`'s sub-second truncation, this also stabilises
  back-to-back sign-then-verify test loops near the second
  boundary. See R2 in
  `2026-09-18-gm-tlcp-fix-verification-v2.md` and
  RFC 5280 §4.1.2.5.

## [0.2.2] - 2026-09-18

### Fixed

- **SM2 signature / public-key / CRL Number OID byte sequences
  corrected to canonical DER.** The constants
  `SM2_SIG_OID` (1.2.156.10197.1.501 / sm3WithSM2),
  `SM2_PK_OID` (1.2.156.10197.1.301), and `CRL_NUM_OID`
  (1.2.156.10197.1.106) carried byte sequences whose base-128
  sub-component encoding for the `156` and `10197` arcs was
  non-canonical. The bytes produced a numeric OID of
  `1.2.26620389.106.*.*` (private arc) plus a dangling
  continuation byte at the end, which made the OID invalid
  per X.690. As a result, openssl rejected every certificate
  gm-ca emitted with "BAD OBJECT" / "unsupported". The bytes
  are now the canonical GM/T 38636-2020 §6.4.6 encoding
  (`2A 81 1C CF 55 01 ...`), and openssl parses gm-ca-issued
  certs as `Signature Algorithm: SM2-with-SM3` /
  `Public Key Algorithm: sm2`. A regression test
  (`cert::tests::sm2_oid_byte_sequences_match_gm_t_standard`)
  decodes the bytes back to the documented OID strings and
  fails if any future change drifts away from the standard.

- **KeyUsage extension now carries the proper BIT STRING TLV**
  (the wire form required by x509-parser 0.16 + RFC 5280
  §4.2.1.3). `KeyUsageBits::to_der_bytes()` returns the BIT
  STRING content (unused-bits prefix + payload); the caller
  in `build_extensions` now wraps it with the BIT STRING
  tag + length before passing it to `build_extension`.
  Without this wrapper x509-parser's KU parser returns
  `ParseError`, which previously caused every KU/EKU role
  assertion in `verify_cert_role` to silently no-op. The
  RSA signer unit tests were also updated from raw-byte
  position assertions (`ku.value[1] == 0x06`) to parsed
  `KeyUsage` checks so the tests stay valid against any
  future BIT STRING header layout change.

## [0.2.1] - 2026-09-18

### Added

- **`CaSigner::key_pair()`** — read-only getter for the CA's
  underlying `Sm2KeyPair`. Provided as a convenience for test
  fixtures that need to sign custom-encoded artifacts (e.g. CRLs
  that bypass the built-in `generate_crl` path). Production code
  should NOT depend on this getter — use `sign_csr_with_profile`
  or `generate_crl` instead.

### Changed

- **`CaSigner::generate_crl`** now produces CRLs that conform to
  RFC 5280 §5.1 / §5.2.3 (see "Fixed" below). The encoded bytes
  change; dependents producing invalid CRLs would benefit, while
  anyone hardcoding the prior (broken) bytes would break.

### Fixed

- **`CaSigner::generate_crl`: `tbs_version` was doubly-wrapped**
  (was `a0 05 02 03 02 01 01`). Per RFC 5280 §5.1 the version
  field in TBSCertList is a PLAIN INTEGER — `02 01 01` for v2.
- **`CaSigner::generate_crl`: CRL Number extension missing OCTET
  STRING wrapper.** The extension value is now emitted via
  `build_extension(CRL_NUM_OID, false, &integer)`, which wraps
  the INTEGER in the OCTET STRING `extnValue` required by RFC
  5280 §5.2.3. Both bugs caused the produced CRL to be rejected
  by `x509-parser` 0.16 with `Eof`, and would have been rejected
  by any RFC-strict CRL reader.

## [0.2.0] - 2026-09-11

### Breaking Changes

- **`CaSigner::sign_csr` removed.** Use
  `CaSigner::sign_csr_with_profile(csr, days, &profile)`. The default
  `CertProfile::default()` (or `CertProfile::server_end_entity()`)
  reproduces the v0.1.x wire-format extension set
  (`digitalSignature | keyEncipherment`, `serverAuth | clientAuth`,
  SKI, SAN, plus a new explicit `BasicConstraints CA:FALSE`).
- **`CaSigner::renew_certificate` removed.** Use
  `CaSigner::renew_certificate_with_profile(cert_pem, days, &profile)`.

### Added

- **`CertProfile`** (in `gm_ca::cert_profile`) — declarative spec for
  the extension set + flags a cert should carry. Presets:
  `CertProfile::default`, `server_end_entity`, `client_end_entity`,
  `intermediate_ca`, `root_ca`.
- **`CaSigner::self_sign_ca(days, &profile)`** — self-sign the CA
  certificate (the trust anchor for chains `sign_csr_with_profile`
  issues). Default profile `CertProfile::root_ca()` produces a
  `keyCertSign | cRLSign` + `BasicConstraints CA:TRUE` root with
  matching SKI / AKI per RFC 7093 Method 1.
- **AuthorityKeyIdentifier extension** emitted by default on every
  certificate — `keyIdentifier = SM3(CA pubkey)[:20]` per RFC 7093
  §2 Method 1. Required by GmSSL master for TLCP chain walks.
- **BasicConstraints emitted by default** — `CA:FALSE` for end-entity
  certs, `CA:TRUE` (with optional `pathLenConstraint`) for CA certs.
- **`RsaCaSigner` (feature `rsa`, Phase 4)** — X.509 CA signer backed
  by an RSA private key, mirror of `CaSigner` for the SM2 path.
  Produces certs with `rsaEncryption` (1.2.840.113549.1.1.1) SPKI and
  `sha256WithRSAEncryption` (1.2.840.113549.1.1.11) signatures — the
  surface expected by general-purpose X.509 verifiers (GmSSL master,
  openHiTLS, OpenSSL) for the TLCP RSA suites
  ([GB/T 38636-2020] §6.4.5.2.1 表 2 — E019/E01C/E059/E05A). SKI/AKI
  key-ids use SHA-1 per RFC 7093 §2 Method 1 (interop with global PKI;
  SM3 is reserved for SM2 certs). Methods: `self_sign_ca`,
  `sign_csr_with_profile` (CSR must use `rsaEncryption`; SM2-signed
  CSRs are rejected up front), `renew_certificate_with_profile`,
  `from_pkcs8_pem`. RSA CSRs are signature-verified with
  sha256WithRSAEncryption before issuing.
- **`rsa` Cargo feature** (off by default, Phase 4) — enables
  `RsaCaSigner` and pulls `rsa = "0.9"` + `sha2 = "0.10"` +
  `sha1 = "0.10"` (versions synced with gm-tlcp 0.6.x). Default build
  stays strictly SM2 + 国密; the SM2 path is the canonical CA signer.
- **`tlcp-profiles` Cargo feature** (off by default, Phase 5) —
  enables the `gm_ca::profiles::tlcp` submodule exposing 6 TLCP
  end-entity `CertProfile` preset constructors matching the KU/EKU
  layout [GB/T 38636-2020] §6.4.6 / GmSSL master / openHiTLS expect:

  | Preset | KU bits | EKU | Algorithm |
  |---|---|---|---|
  | `tlcp_server_sign_ecc` | digitalSignature \| keyAgreement | serverAuth | SM2 |
  | `tlcp_server_enc_ecc` | keyEncipherment \| keyAgreement \| dataEncipherment | (none — GmSSL convention) | SM2 |
  | `tlcp_client_sign_ecc` | digitalSignature \| keyAgreement | clientAuth | SM2 |
  | `tlcp_client_enc_ecc` (Phase 9) | keyEncipherment \| keyAgreement \| dataEncipherment | clientAuth | SM2 |
  | `tlcp_server_rsa` (gated `rsa`) | digitalSignature \| keyEncipherment | serverAuth | RSA |
  | `tlcp_client_rsa` (gated `rsa`) | digitalSignature \| keyEncipherment | clientAuth | RSA |

  The enc cert preset (`tlcp_server_enc_ecc`) deliberately has **no
  EKU** because GB/T 38636 §6.4.6.1.2 b) marks EKU as optional and
  GmSSL/openHiTLS both emit none — matching that keeps TLCP enc certs
  GmSSL-chain-walkable. The client-side enc preset
  (`tlcp_client_enc_ecc`, Phase 9) does carry `clientAuth` EKU because
  §6.4.6.2.2 b) marks it as "应包括" (should include) for the client
  side, contrasting with the server's "可包括" (may include). Presets
  leave `sans` empty so callers push their own `GeneralName::DnsName` /
  `IpAddress` entries before passing the profile to
  `CaSigner`/`RsaCaSigner`.
- **`tests/tlcp_loopback.rs` (Phase 6a / Phase 4g close-out)** —
  5 in-process loopback tests proving `RsaCaSigner`-issued X.509
  certs round-trip through gm-tlcp's 4 RSA cipher suites
  ([GB/T 38636-2020] §6.4.5.2.1 表 2 — E019/E01C/E059/E05A) plus a
  wire-format introspection test (rsaEncryption SPKI +
  sha256WithRSAEncryption outer signature). Replaces the dummy 100-byte
  DER blob `gm-tlcp`'s own loopback tests use with a real RSA cert
  signed via `RsaCaSigner::sign_csr_with_profile` and
  `with_rsa_certs_single` (R-7 / GB/T §6.4.5.5 single-Cert emission).
  File is gated behind `#[cfg(feature = "rsa")]` so default builds
  stay SM2-only and slim; `cargo test --features rsa` runs them
  (≈40s wall-clock, RSA-2048 keygen dominates). Dev-dep
  `gm-tlcp = { version = "0.6", default-features = false }` added
  under `[dev-dependencies]`.
- **`tests/tlcp_loopback_sm2.rs` (Phase 6b close-out)** — 5 in-process
  loopback tests proving `CaSigner` (SM2) + the Phase 5
  `tlcp_server_sign_ecc` / `tlcp_server_enc_ecc` profile presets
  produce dual certs (sign + enc) wire-compatible with gm-tlcp's 4
  ECC TLCP cipher suites ([GB/T 38636-2020] §6.4.5.2.1 表 2 —
  E051/E011/E053/E013) plus a wire-format introspection test (SM2
  SPKI OID + sm3WithSM2 outer signature OID). Mirrors Phase 6a's RSA
  loopback but replaces the GmSSL-CLI dependency of
  `tests/gm_tlcp_loopback.rs::run_ecdhe_or_ecc_loopback` with
  `CaSigner`-issued certs issued from the same root SM2 CA. Client
  cert chain `[client_sign, client_enc, root_ca]` is also issued by
  `CaSigner` (server `CertificateRequest` step is non-skippable for
  ECC suites per the `with_client_certs` hard requirement). File is
  gated behind `#[cfg(feature = "tlcp-profiles")]`; `cargo test
  --features tlcp-profiles` runs them (≈0.3s wall-clock).

### Internal

- **`cert::build_tbs_certificate`, `cert::build_certificate_der`,
  `cert::build_extensions` refactored to be algorithm-agnostic**
  (Phase 4). They now take pre-built `sig_alg_id`, `spki_alg_id`,
  and 20-byte `subject_key_id` / `ca_key_id` values instead of
  SM2-specific pubkey bytes. The SM2 `CaSigner` path uses thin SM2
  wrappers (`sm2_sig_alg_id`, `sm2_spki_alg_id`, `sm3_key_id`) and
  the new `RsaCaSigner` path uses RSA wrappers (`rsa_sig_alg_id`,
  `rsa_spki_alg_id`, `sha1_key_id`). No behavior change to existing
  SM2 callers.

### Changed

- Default end-entity extension set now includes an explicit
  `BasicConstraints CA:FALSE` extension (previously omitted).
  `gm-tls` / `gm-tlcp` both accept it unchanged.

## [0.1.2] - 2026-09-07

### Changed

- **Dependency bump**: `gm-crypto` requirement relaxed from `0.2.0`
  to `0.3` (caret range). No public API change in this crate.
  Required because `gm-crypto 0.3.0` adds the
  `Sm2EcdhKeypair::private_key_bytes()` method, which downstream
  callers (notably `gm-tlcp 0.2.2`'s `tlcp-strict` mode) need.

## [0.1.1] - 2026-09-05

### Added

- TLS gRPC integration via `gm-tls = { features = ["grpc"] }` and
  Tonic health endpoints.
- Generic CA service for SM2 certificate management.

[Unreleased]: https://github.com/GM-Engineers/gm/compare/main...HEAD
[0.4.4]: https://github.com/GM-Engineers/gm/compare/gm-ca-v0.4.3...gm-ca-v0.4.4
[0.2.1]: https://github.com/GM-Engineers/gm/compare/gm-ca-v0.2.0...gm-ca-v0.2.1
[0.2.0]: https://github.com/GM-Engineers/gm/compare/gm-ca-v0.1.2...gm-ca-v0.2.0
[0.1.2]: https://github.com/GM-Engineers/gm/compare/gm-ca-v0.1.1...gm-ca-v0.1.2
[0.1.1]: https://github.com/GM-Engineers/gm/releases/tag/gm-ca-v0.1.1
