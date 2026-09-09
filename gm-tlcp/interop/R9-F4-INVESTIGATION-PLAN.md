# R-9 Plan: F4 record-layer hang investigation & disposition

**Author:** Qoder (audit auditor) — 2026-09-09
**Status:** Draft v0.1 — pending empirical evidence from R-9.1
**Scope:** `gm-tlcp` 0.6.4 (next PATCH bump) + audit doc revision v2-rev12
**Reference:** [AUDIT-2026-09-06-v2.md](AUDIT-2026-09-06-v2.md) §F4, R-8 tag message

---

## Background

R-8 (gm-tlcp 0.6.3) filed F4 as a NEW Critical audit finding after the first
positive cross-impl interop evidence: with `--features tlcp-gmssl-compat`,
`gm-tlcp` (client) ↔ `gmssl-master` 3.3.0-dev.1183 (server) completes the
9-message handshake successfully. The **post-handshake application-data
exchange hangs indefinitely** — `gmssl tlcp_server` spins at 95% CPU in a
`do_send_select → tls_send → __select` retry loop. The existing test
`tests/gmssl_interop.rs::gmssl_tlcp_handshake_and_app_data` works around
this with a `500ms` pre-write sleep, but on 2026-09-09 verification the
workaround did **not** resolve the hang (server stalled for 8+ minutes on
the second attempt with identical `Finished verify_data = c15df0d192dee236b4f1167d`).

R-8's audit hypothesis enumerated three record-layer candidates:

1. GCM nonce layout per RFC 5288 §3
2. GCM AAD per RFC 5246 §6.2.3.3
3. CBC padding order

R-9 pre-work eliminated all three by code-level comparison:

| Candidate | gm-tlcp | gmssl-master | Equiv? |
|---|---|---|---|
| GCM nonce | `base_nonce[12]` = `fixed_iv(4)‖0(8)`; per-record XOR `seq(8)` into last 8 bytes | `fixed_iv(4)‖seq(8)` direct concat | **Yes** — XOR with `0` is identity |
| GCM AAD | `seq(8)‖type(1)‖version(2)‖pt_len(2)` (13 bytes) | `seq(8)‖header(5)` where header carries `pt_len` (encrypted and decrypted paths both yield PT length) | **Yes** |
| CBC padding | `N pad bytes‖1 length byte`, both filled with `N` | Same (per `tls.c:tlcp_record_send` code review) | **Yes** (not exercised in the failing ECDHE_GCM path anyway) |

So R-9 cannot be a wire-format bug as originally hypothesized. New hypotheses
emerge from the empirical observation that the gmssl verbose log
(`/tmp/gm-tlcp-server-<pid>.log`) terminates right after `send server
{Finished}` is printed, with no subsequent `recv`/`send` lines — i.e.
the gmssl server is **stuck somewhere between announcing the server
Finished record and reaching its data loop**, not in the data loop's
`do_send_select` as the audit text described.

## Goal

Close F4 (either by gm-tlcp fix, gmssl-side workaround, or upstream bug
report) without regressing the 7 prior Critical findings (C-1..C-5),
3 Major findings (M-1..M-3), 6 Minor findings, or 2 Doc findings.

## Non-Goals

- No changes to RSA suite wire path (closed by R-5)
- No changes to ECDHE-ECC / static-ECC suite wire path (closed by R-3)
- No changes to the `tlcp-gmssl-compat` feature flag shape
- No refactoring of record-layer modules unrelated to F4
- No new feature work

## Staged Plan

Each stage ends with a written finding. We do **not** advance to the next
stage without (a) the prior stage's finding written down and (b) a clear
go/no-go decision.

### R-9.1 — Empirical diagnostic (root-cause capture)

**Objective:** Identify the exact syscall + wire-byte state of the
gmssl server at the moment of hang.

**Inputs:**
- Built `gmssl-master/build/bin/gmssl` v3.3.0-dev.1183 (already present)
- `tests/gmssl_interop.rs::gmssl_tlcp_handshake_and_app_data` (already `#[ignore]`-d)
- gmssl verbose log writer at `/tmp/gm-tlcp-server-<pid>.log` (already wired)

**Method:**
1. Re-run the failing test with `PATH` including gmssl-master build bin
2. Within ~30s of `client.write_application_data(...)` returning,
   capture the stuck gmssl server with `sample PID 5 -file /tmp/g9-server.sample`
   and the gm-tlcp client with `sample PID 5 -file /tmp/g9-client.sample`
3. Capture the on-wire state by:
   - Reading both sides' last emitted log lines (verbose + tracing)
   - Cross-referencing gmssl's `do_handshake_select` /
     `tlcp_do_server_handshake` switch (state = `TLS_state_server_finished`
     at last log line)
   - Cross-referencing gm-tlcp's last `record.rs::write_application_data`
     trace
4. Determine:
   - Where gmssl is blocked (kernel `send` waiting for buffer? `select`
     not firing writable?)
   - Whether gm-tlcp client `read_application_data` ever completed
   - Whether the gmssl server ever transitioned past `tlcp_do_accept`

**Deliverable:** `gm-tlcp/interop/F4-DIAGNOSTIC-2026-09-09.md` with the
sample output excerpts, syscall interpretation, and conclusion.

**Go/No-Go gate:** If R-9.1 conclusively identifies a gm-tlcp-side defect,
proceed to R-9.2a (gm-tlcp fix). If it identifies a gmssl-side bug,
proceed to R-9.2b (workaround + upstream report). If it identifies a
network-stack or environment issue, proceed to R-9.2c (test
infrastructure only).

### R-9.2a — gm-tlcp-side fix (if R-9.1 shows gm-tlcp defect)

**Scope:** Narrow record-layer or handshake-state change. Candidate
sub-paths:

- **R-9.2a-i:** Defer the gmssl server's Finished read until after the
  client has fully drained the kernel receive buffer (unlikely — already
  the case in tokio's read_exact pattern)
- **R-9.2a-ii:** Add a post-handshake "tickle" CCS or zero-byte app-data
  frame to push the server out of its post-handshake race window
  (workaround, not a true fix)
- **R-9.2a-iii:** Reorder the client's Finished send to allow the
  server to interleave its own CCS+Finished send sooner

**Deliverable:** `gm-tlcp/CHANGELOG.md` 0.6.4 entry + commit
referencing F4-DIAGNOSTIC.

### R-9.2b — gmssl-side workaround + upstream report (if R-9.1 shows gmssl bug)

**Scope:** No gm-tlcp code change. Add a defensive 1.5s post-handshake
sleep in the failing test (replacing the 500ms partial workaround),
with a comment referencing the gmssl upstream bug report URL.

**Deliverable:**
- `gm-tlcp/interop/AUDIT-2026-09-06-v2.md` v2-rev12 — F4 reclassified
  as `gm-tlcp: documented gmssl-upstream limitation; gm-tlcp emits
  spec-conformant records`. Critical-severity downgraded to
  External-Upstream-Blocker with reference to GmSSL issue
- `gm-tlcp/interop/TLCP-IMPLEMENTATION-COMPARISON.md` — gmssl-master
  row updated to "handshake OK, app-data: open gmssl issue #XXX"
- No gm-tlcp source change → no 0.6.4 release; close R-9 with
  documentation revision only.

### R-9.2c — Test-infrastructure only (if R-9.1 shows env issue)

**Scope:** Skip the gmssl_interop tests under `cargo test` by default;
introduce a `--features gmssl-interop` cfg + Docker compose harness for
nightly CI. The failing tests remain `#[ignore]`-d and require explicit
`--ignored` invocation. No gm-tlcp production code change.

**Deliverable:** `gm-tlcp/interop/R9-TEST-INFRASTRUCTURE.md` + Cargo.toml
feature gate.

### R-9.3 — Verification + docs

**Common to all R-9.2 paths:**
1. Re-run the failing test 10 times to confirm reliability
2. Re-run `cargo +stable fmt --check`, `clippy -- -D warnings`,
   `test --lib` (125 passed), `test --test gm_tlcp_loopback` (13 passed),
   `test --test integration_tlcp` (32 passed), `cargo +stable doc --no-deps`
3. Update `gm-tlcp/CHANGELOG.md` (or note "no change" if R-9.2b path)
4. Update `gm-tlcp/interop/AUDIT-2026-09-06-v2.md` → v2-rev12
5. Update `gm-tlcp/interop/TLCP-IMPLEMENTATION-COMPARISON.md`
6. Update `gm-tlcp/README.md` status bullet

### R-9.4 — Publishing (R-9.2a path only)

Per the R-6/R-7/R-8 publishing playbook:
1. `git commit` + `git tag gm-tlcp-v0.6.4` + push to 3 remotes
2. `gh release create gm-tlcp-v0.6.4`
3. `cargo publish -p gm-tlcp --registry crates-io` (irreversible; user
   authorization required)

For R-9.2b/R-9.2c paths, no publish (gm-tlcp source unchanged).

## Risk Assessment

| Risk | Mitigation |
|---|---|
| R-9.1 diagnostic inconclusive | Fall back to R-9.2c (test-infra only) — accept that F4 is environment-dependent and stop blocking 0.6.x |
| R-9.2a fix regresses a closed Critical finding | Full re-run of all 7 verification gates + 10x interop test repeat |
| gmssl-master upstream rejects the bug report | Document as `Won't Fix` upstream + add gm-tlcp-side workaround in R-9.2a-ii if needed |
| tcpdump / `sample` blocked by sandbox | Use Rust-side tracing (`RUST_LOG=trace`) + gmssl's existing verbose log + manual `read()` interception via `tokio::net::TcpStream::into_std` in a test-only wrapper |

## Open Questions

None for R-9.1 (the diagnostic step is well-bounded). R-9.2 paths will
require a fresh user authorization before any code or doc change.
