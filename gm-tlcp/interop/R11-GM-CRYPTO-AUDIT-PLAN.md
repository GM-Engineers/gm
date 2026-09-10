# R-11 plan — gm-crypto strict-spec audit (formalization)

**Date:** 2026-09-10
**Scope:** `gm-crypto 0.3.0` (master branch, target version `0.3.1` if audit demands)
**Owner:** gm-tlcp maintainer (EricZHANG1688)
**Audit standard:** GM/T 0028-2014 (密码模块通用准则) + GM/T 0003-2012 (SM3) + GB/T 32918-2016 (SM2) + GB/T 32907-2016 (SM4)

---

## Why gm-crypto now

After closing R-9 / R-10 (F4 upstream tracking), the next prudent work item
is a **formal audit of `gm-crypto`** — the cryptographic foundation crate
used by:

- `gm-tlcp` (SM2 KAP / sign / verify / enc / KDF; SM3 hash + HMAC; SM4-CBC/GCM record layer)
- `gm-ca` (planned; will reuse SM2 sign + X.509 helpers)
- `gm-http-client` (planned; will reuse SM3 + SM4)
- `gm-sm9-rs` (separate crate but shares design patterns + KAT framework)

`gm-tlcp`'s compliance audit (`AUDIT-2026-09-06-v2.md` v2-rev13) is structurally
clean **only insofar as `gm-crypto` is correct**. If `gm-crypto` has a defect,
the dependency chain compromises everything upstream.

## What already exists (do NOT redo)

gm-crypto already has a substantial compliance infrastructure. R-11 is
formalization + gap-fill, not a fresh audit from scratch:

| Asset | Location | LOC | Coverage |
|---|---|---|---|
| KAT self-test framework | `src/kat.rs` | 699 | All 4 primitives: `kat_sm3` (line 102), `kat_sm4` (176), `kat_sm2` (244), `kat_rng` (307), `kat_sm2_pairwise` (410), `kat_sm2_kex` (438), `kat_sm4_gcm` (501), `kat_critical_functions` (555), `kat_software_integrity` (585) |
| Public test suite | `tests/` | 1959 | `conformance_test.rs` (819), `sm2.rs` (502), `sm3.rs` (159), `sm4.rs` (379), `x509.rs` (33), `utils.rs` (67) |
| GM/T standard test vectors | `tests/sm3.rs:9-30` | inline | SM3 empty string + "abc" per GM/T 0003-2012 |
| GM/T 0028-2014 self-test wrapper | `src/kat.rs:353-401` | 48 | `self_test()`, `self_test_with_options()`, `ensure_self_test()`, `is_self_test_passed()` |
| SM2 KAP KAT | `src/kat.rs:438-499` | 61 | Per GM/T 0003.3-2012 Annex A (the `55B0AC62…` vector that gm-tlcp's audit cites) |

## What is missing (the actual audit work)

1. **Formal audit document** — `AUDIT-2026-09-10-gm-crypto-v1.md` reusing the
   AUDIT v2 template (severity legend + summary table + per-finding sections
   + Final tally). Currently the audit lives only in code comments + KAT
   labels.

2. **Test vector coverage gaps**:
   - SM3: empty string + "abc" are present; longer vectors (e.g. "abcd…×16",
     "abcd…×N" for N=448, N=896 per GB/T 32905-2016 Annex A) are **not
     explicitly tested** — likely covered transitively through other tests
     but no canonical anchor.
   - SM2 KAP: the GM/T 0003.3-2012 Annex A KAT is implemented but **only
     for the test curve**, not sm2p256v1. Per gm-tlcp AUDIT v2 §C-3
     "KAT evidence": "A sm2p256v1 KAT is not in GM/T 0003.3-2012 or in any
     of the peer source trees". Need to verify this claim still holds in
     2026-09+ sources (GmSSL master / Tongsuo / openHiTLS).
   - SM4: GB/T 32907-2016 Annex A publishes 5 ECB mode test vectors; the
     `kat_sm4` function exists but its test-vector coverage is not
     documented.
   - SM2 sign/verify: GM/T 0003.3-2012 §7.1 + Annex B.1 KAT — verify
     coverage in `kat_sm2_pairwise` (line 410).

3. **Cross-implementation interoperability evidence** — per gm-tlcp
   AUDIT v2 §3.4 caveat ("CI green is structurally uninformative about
   interop"), the analogous concern applies to gm-crypto: tests verify
   self-consistency (sign-verify round-trip) but do not verify
   cross-impl byte-for-byte identity. Need a R-11.x sub-task to
   build `gm-crypto ↔ gmssl ↔ tongsuo` SM2 sign-verify cross-impl test
   vectors.

4. **Constant-time audit** — SM2 scalar multiplication, SM4 S-box
   access patterns. gm-crypto uses `subtle = "2.6"`, but a paper
   review of which operations are `subtle::Choice` / `subtle::ConditionallySelectable`
   vs which are plain `if` branches is needed. This is **out of
   scope for a SPEC-COMPLIANCE audit** but is the natural next step
   (would be R-12).

5. **Versioning** — `gm-crypto 0.3.0` already has a `CHANGELOG.md`
   (at `/Users/laozhang/Work/opensource/gm/gm-crypto/CHANGELOG.md`,
   3.4 KB; `[0.3.0] - 2026-09-07` + `[Unreleased]` entries present).
   Audit findings that result in a fix will append a new `[0.3.1]`
   SemVer PATCH entry + crates.io republish.

## Constraint envelope (per user)

The constraint envelope established in R-9 (and now extended to R-11):

- **Audit-only changes OK, behavior changes NOT OK without user
  authorization.** KAT test-vector additions, audit doc write,
  cross-impl harness scaffolding are all in scope. Any change to
  gm-crypto production source (even a 1-byte fix) requires an
  explicit user go.
- **Do NOT touch `gm-tlcp` source** unless R-11 reveals a gm-crypto
  defect that propagates back; that would be a separate R-12.
- **Do NOT touch `gm-sm9-rs`** — separate crate, separate audit (would
  be R-13+).
- **Do NOT publish a new gm-crypto release** from R-11 alone — only
  after user explicitly approves the 0.3.1 bump.

## R-11 stages

- **R-11.1** (this session) — plan + scope survey (DONE in this file)
- **R-11.2** — write `AUDIT-2026-09-10-gm-crypto-v1.md` skeleton: severity
  legend + summary table + per-primitive audit sections (SM2 sign / SM2
  encrypt / SM2 KAP / SM3 hash / SM3 HMAC / SM4-CBC / SM4-GCM / X.509)
  + Final tally.
- **R-11.3** — enumerate all GM/T standard test vectors and check coverage:
  - GM/T 0003-2012 (SM3) — currently empty + "abc"; need 16-aligned + 448 + 896
  - GB/T 32918.5-2016 (SM2 sign KAT) — verify `kat_sm2_pairwise` uses Annex B.1
  - GB/T 32918.4-2016 (SM2 encrypt KAT) — check coverage in `kat_sm2`
  - GM/T 0003.3-2012 Annex A (SM2 KAP KAT) — already covered but only test curve
  - GB/T 32907-2016 Annex A (SM4 ECB KAT) — check coverage in `kat_sm4`
- **R-11.4** — re-verify gm-tlcp AUDIT §C-3 claim "sm2p256v1 KAT not in any peer
  source tree" against current 2026-09+ GmSSL / Tongsuo / openHiTLS trees.
- **R-11.5** — present findings + propose R-12 (cross-impl harness) + R-13
  (constant-time audit) follow-up plans.

## Verification gates (preserved from R-9)

7 gates, all must stay green at every R-11.x milestone:

- `cargo +stable fmt --check` clean
- `cargo +stable clippy --lib --tests -- -D warnings` clean
- `cargo +stable test --lib` (current count preserved; new tests must NOT
  decrease the count)
- `cargo +stable test --test <each>` all integration tests
- `cargo +stable doc --no-deps` clean
- `cargo +stable test --features <each>` (any feature flags added)
- `cargo +stable test --release` (if benchmarks are present)

For gm-crypto: 6 test files × `cargo +stable test`. The bench harness
`benches/sm_benchmarks.rs` is optional (no required verification).

## Risk register

| Risk | Mitigation |
|---|---|
| Audit reveals a real gm-crypto defect | Per constraint envelope: STOP, present finding + minimal patch to user, await explicit go |
| sm2p256v1 KAT not findable in any peer | The KAT we cite (test-curve `55B0AC62…`) is sufficient for SM2 KAP proof-of-correctness; sm2p256v1 KAT is a "nice-to-have" not a blocker |
| Cross-impl harness scaffolding affects existing test counts | Stage as `--ignored` tests (cf. gm-tlcp `gmssl_interop.rs` pattern) so they don't run in default `cargo test` |
| New 0.3.1 release affects crates.io indexing | Defer publish to R-11.6 (after user authorizes); do not auto-publish from R-11 |
| User disagrees with scope (e.g. wants R-12 constant-time audit first) | This plan is a starting proposal; await user feedback before R-11.2 |

## What R-11 explicitly does NOT do

- ❌ Does not publish `gm-crypto 0.3.1` (awaits user + audit findings)
- ❌ Does not change gm-crypto production source (awaiting audit findings)
- ❌ Does not run a constant-time / side-channel audit (R-12)
- ❌ Does not audit `gm-sm9-rs` (R-13+)
- ❌ Does not modify gm-tlcp tests / source (R-12 if propagation)

## Lessons from R-9 / R-10 applied to R-11

1. **Verify external state via API before acting.** For R-11.4 (peer source
   check), `git ls-remote` + `git archive` + `grep` on the actual HEAD of
   each peer's `main` branch; do not trust any cache or assumption.
2. **Reuse existing infrastructure.** gm-crypto already has KAT; the
   audit work is filling test-vector gaps + writing the formal doc,
   not building a new KAT framework.
3. **Stage all irreversible actions behind user authorization.**
   crates.io publish is the canonical irreversible action in R-11
   (per pre-1.0 versioning convention); do not auto-publish.

## OPEN QUESTION for user

Before R-11.2 starts, please confirm or adjust:

1. **Scope** — is R-11.x plan as drafted acceptable, or do you want
   to swap one of the stages (e.g. drop R-11.4 peer-source scan, or
   add constant-time audit as R-11.5)?

2. **gm-tlcp propagation** — if R-11 finds a real defect in
   gm-crypto that affects gm-tlcp's `compute_tlcp_ecdhe_pms` or
   `Sm2Signer::sign`, do you want that surfaced as a follow-up
   R-12 (separate decision), or bundled into R-11?

3. **0.3.1 release decision** — if R-11 surface-only finds no
   defects but the formal audit doc + test-vector additions are
   in scope, do you want a `0.3.1` PATCH bump with no source change
   (just doc + tests), or hold the version until/unless an actual
   code fix is needed?

(If you say "由你审慎推进" without further spec, I'll proceed with the
plan as drafted above: R-11.2 audit doc skeleton + R-11.3 test-vector
gap-fill survey, no production source change, defer publish.)
