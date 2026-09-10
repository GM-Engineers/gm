# R-10 Plan: Tongsuo #836 comment submission

**Author:** Qoder (audit auditor) — 2026-09-10
**Status:** Draft v0.1 — pending R-10.1 (Tongsuo re-verification)
**Scope:** `gm-tlcp` `Unreleased` changelog only (no production code change)
**Reference:** [`interop/tongsuo/upstream/ISSUE-836-comment-bundled-repro-2026-09-06.md`](../../gm-tlcp/interop/tongsuo/upstream/ISSUE-836-comment-bundled-repro-2026-09-06.md)

---

## Background

The [`interop/tongsuo/upstream/ISSUE-836-comment-bundled-repro-2026-09-06.md`](../../gm-tlcp/interop/tongsuo/upstream/ISSUE-836-comment-bundled-repro-2026-09-06.md) draft
was prepared during PR8 (gm-tlcp 0.6.0 R-5 cycle) but never submitted.

It contains:

- **Path 1** (already covered by Tongsuo #836 itself): server with `-enable_ntls` only
  → `state_machine_ntls` → `tls_setup_handshake_ntls` → `SSL_R_NO_PROTOCOLS_AVAILABLE`
- **Path 2** (new): server with `-enable_ntls -ntls` → regular `state_machine`
  → `(0x0101 >> 8) == 0x01 ≠ SSL3_VERSION_MAJOR` → fatal
- **Path 3** (new): s_client ↔ s_client → same fatal
- **Bundled-Tongsuo self-roundtrip**: rules out any peer-client bug
- **Complete reproduction setup**: `enable-ntls` build + 2 cert generation commands

14 days have elapsed since issue #836 was filed (2026-08-27). No commit,
no comment, no PR addressing it.

## Goal

Close the gm-tlcp audit's open Tongsuo follow-up (mentioned in
`AUDIT-2026-09-06-v2.md` and `interop/tongsuo/upstream/`) by
submitting the existing 239-line bundled-only repro comment to
[guanzhi Tongsuo Issue #836](https://github.com/Tongsuo-Project/Tongsuo/issues/836).

## Non-Goals

- No new TLCP code change
- No new gm-tlcp release
- No new audit finding or severity bump
- No PR to Tongsuo (comment only)

## Staged Plan

### R-10.1 — Re-verify Tongsuo 8.3.0 state-machine NTLS rejection (mandatory)

**Objective:** Confirm the issue still reproduces as of 2026-09-10
(Tongsuo may have fixed it in 14 days). Re-run the existing Docker
harness before publishing the comment.

**Inputs:**
- `interop/tongsuo/Tongsuo-8.3.0/` source tree (already present)
- `interop/tongsuo/build_tongsuo.sh` (already present)
- `interop/tongsuo/run_interop.sh` (already present)
- The bundled repro script from the 239-line draft

**Method:**
1. Re-run `bash interop/tongsuo/build_tongsuo.sh` if Docker cache stale
2. Run the 3 paths from the draft against the rebuilt Tongsuo:
   - Path 1: server `-enable_ntls`, client `-enable_ntls -ntls`
   - Path 2: server `-enable_ntls -ntls`, client `-enable_ntls -ntls`
   - Path 3: client `-enable_ntls -ntls` ↔ client `-enable_ntls -ntls`
   - Bundled self-roundtrip
3. Capture: server-side `error_string` + gdb-style stack (or `addr2line` from a
   core dump); client-side `error_string`
4. Compare to the verbatim quotes in the draft. If anything differs, update
   the draft with current line numbers before posting.

**Deliverable:** `gm-tlcp/interop/tongsuo/upstream/R10-1-VERIFY-2026-09-10.md`
with verification table (3 paths × pass/fail + line numbers from current
source).

**Go/No-Go gate:**
- **All 3 paths still fail** → proceed to R-10.2 verbatim, with the date stamp
  refreshed to "verified 2026-09-10"
- **Some path now succeeds** → re-scope the comment to only the still-failing
  paths; update the draft accordingly
- **All paths succeed** → R-10 done; document Tongsuo fix in AUDIT; no comment
  needed (close issue upstream instead)

### R-10.2 — Submit comment to Tongsuo #836

**Inputs:**
- R-10.1 verification result
- The 239-line draft, refreshed

**Method:**
1. `gh auth status` — confirm we're authenticated as `GM-Engineers`
2. Extract the comment body from the draft (everything from `## Why a comment,
   not a new issue` onwards)
3. Submit:
   ```bash
   BODY=$(awk '/^## Why a comment, not a new issue/{found=1} found' \
       interop/tongsuo/upstream/ISSUE-836-comment-bundled-repro-2026-09-10.md)
   gh issue comment 836 --repo Tongsuo-Project/Tongsuo --body "$BODY"
   ```
4. Capture the comment URL; record in `R10-2-COMMENT-URL.md`

**Deliverable:** `gm-tlcp/interop/tongsuo/upstream/R10-2-COMMENT-URL.md`
with the GitHub comment URL + comment ID + submission timestamp.

**Go/No-Go gate:** User authorization (R-10 plan §2 said STOP for
publishing step). The `gh issue comment` is **irreversible** (the comment
becomes permanent on the upstream tracker).

### R-10.3 — Document + verify (no release)

**Method:**
1. Add `[Unreleased]` entry to `gm-tlcp/CHANGELOG.md`:
   "Tongsuo interop: posted bundled-only repro comment to Tongsuo #836
   (closes the upstream follow-up left open since gm-tlcp PR8 / R-5). No
   code change."
2. Update `gm-tlcp/interop/AUDIT-2026-09-06-v2.md`:
   - Rev to v2-rev13
   - Note: Tongsuo upstream follow-up filed at v2-rev11 now submitted
3. Update `gm-tlcp/interop/TLCP-IMPLEMENTATION-COMPARISON.md`:
   - Tongsuo 8.3.0 row: note "comment submitted to upstream #836"
4. Update `gm-tlcp/README.md` and `gm-tlcp/README.en.md`:
   - Add R-10 status bullet under "R-8 / gm-tlcp 0.6.3" section
5. Re-run all 7 verification gates:
   - `cargo +stable fmt --check` clean
   - `cargo +stable clippy --lib --tests -- -D warnings` clean
   - `cargo +stable test --lib` 125 passed (preserved)
   - `cargo +stable test --test gm_tlcp_loopback` 13 passed (preserved)
   - `cargo +stable test --test integration_tlcp` 32 passed (preserved)
   - `cargo +stable doc --no-deps` clean
   - `cargo +stable test --features tlcp-strict --lib` 125 passed (preserved)

**Deliverable:** 4 doc updates + commit on top of `dc38a64`.

**Go/No-Go gate:** No gm-tlcp release for R-10. Version stays at `0.6.3`.
The `Unreleased` section accumulates pending changes for the next PATCH.

## Risk Assessment

| Risk | Mitigation |
|---|---|
| Tongsuo upstream may have already fixed the issue | R-10.1 re-verifies before posting; comment only covers verified reproductions |
| Comment conflicts with #836 existing gdb trace | Comment is strictly additive; quotes #836's own evidence verbatim before extending |
| Tongsuo maintainers interpret as competitive | Draft explicitly identifies the source line numbers and Tongsuo's design intent; suggests a minimal patch in the draft body |
| `gh auth` not configured as GM-Engineers | R-10.2 has fallback to `gh auth login --web`; if it fails, abort and document |
| R-10.1 harness takes longer than 30 min | Time-box at 30 min; if Docker build is slow, fall back to static byte-trace diff against current source line numbers |

## Open Questions

None — the user has explicitly chosen path A (Tongsuo #836 comment)
and the verify-first variant. Will stop before R-10.2's `gh issue
comment` for user authorization on the irreversible step.
