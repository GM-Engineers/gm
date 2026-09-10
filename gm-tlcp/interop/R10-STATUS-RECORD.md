# R-10 Status — Tongsuo + GmSSL upstream tracking

**Date:** 2026-09-10
**Owner:** gm-tlcp maintainer (EricZHANG1688)

This file records the actual state of R-10's external upstream work
after re-verification on 2026-09-10. It supersedes the aspirational
plan in `R10-TONGSUO-836-COMMENT-PLAN.md`.

---

## R-10.2 — Tongsuo #836 comment (CLOSED, history-only)

**Status:** **Submitted on 2026-09-06 by EricZHANG1688 manually.**
Verified on 2026-09-10 via GitHub REST API.

| Field | Value |
|---|---|
| Issue | https://github.com/Tongsuo-Project/Tongsuo/issues/836 |
| Comment URL | https://github.com/Tongsuo-Project/Tongsuo/issues/836#issuecomment-5557341448 |
| Comment ID | **5557341448** |
| Author | EricZHANG1688 (gm-tlcp maintainer) |
| Created | 2026-09-06T06:03:33Z |
| Body first line | "## Setup — no third-party code required" |
| Source file | `gm-tlcp/interop/tongsuo/upstream/ISSUE-836-comment-bundled-repro-2026-09-06.md` |

**Upstream maintainer response** (pr000000f, 2026-09-09T08:01:28Z, comment id `5598372285`):

> 感谢指出这些 issues，issue-836 是一个语义问题：禁用所有的 TLS/SSL 版本不应该影响 NTLS 的正常使用。触发这个问题的根本原因是 NTLS 的握手初始化逻辑里复用了 TLS 状态机中查询协议版本的函数，当外部禁用掉所有 TLS/SSL 版本时，这个函数会由于查不到可用的 TLS/SSL 版本而失败。我们修改了 NTLS 的相关逻辑，使得其中只包含 NTLS 的版本。@EricZHANG1688 指出的另外两个 issue 和上面的 root cause 没有关系，我会另外开两个 sub-issue。

(pr000000f commits "另外两个 sub-issue" on 2026-09-09 as #840 and #841,
both currently "No description provided" — placeholder issues awaiting
the maintainer's own reproduction details).

### Sub-issues opened by pr000000f

| # | Title | State | Body |
|---|---|---|---|
| https://github.com/Tongsuo-Project/Tongsuo/issues/840 | Path 2 (new) — state_machine (regular), server with -ntls -enable_ntls | Open | (empty placeholder) |
| https://github.com/Tongsuo-Project/Tongsuo/issues/841 | The security level of NTLS | Open | (empty placeholder) |

### R-10.2 → gm-tlcp obligations (recurring, until both closed)

1. **Re-verify when upstream closes either sub-issue**: run the
   R-10.1 harness (Path 2) against the new Tongsuo build; if the
   `statem_ntls/statem_srvr.c:1478` error no longer reproduces,
   promote the corresponding gm-tlcp audit item from
   `External-Upstream-Blocker` → `Resolved`.
2. **Optional helper to pr000000f**: since #840 + #841 are placeholders,
   gm-tlcp can offer to attach the R-10.1 verification + the line-number
   analysis (`statem_lib.c:101-105` block, `state_machine` short-circuit
   `(0x0101 >> 8) == 0x01 ≠ SSL3_VERSION_MAJOR`). This is **opt-in and
   polite only** — do not post unsolicited diagnosis on Tongsuo
   tracker; wait for pr000000f to request clarification.

### R-10.2 what is NOT done (and should NOT be done)

- ❌ Do NOT submit a second comment on #836 (we already have
  comment 5557341448; a second duplicate would violate GitHub community
  guidelines and dilute the signal).
- ❌ Do NOT re-submit the comment body via `gh issue comment 836`.
- ❌ Do NOT cross-link GmSSL #1920 on Tongsuo #836 — they are unrelated
  upstream bugs in different code paths (different teams, different
  trackers, different release schedules).

---

## R-9.4c-final — GmSSL #1920 (CLOSED, upstream filed)

See `R9-4C-SUBMISSION-RECORD.md` for the full submission record.

| Field | Value |
|---|---|
| Issue | https://github.com/guanzhi/GmSSL/issues/1920 |
| Title | `tlcp_server：握手成功后 do_send_select 进入无限 tls_send → __select 循环，应用层数据无法交换（macOS 26.6.2 / GmSSL 24ae482 实测）` |
| Submitter | EricZHANG1688 (gm-tlcp maintainer) |
| Created | 2026-09-10 |
| Labels | `bug` |

### R-9.4c-final → gm-tlcp obligations

1. **Watch for upstream response**: gmssl maintainer may ask for a
   minimal patch (the issue body already suggests a
   `sentlen == 0` defense in `do_send_select`).
2. **If asked, prepare a minimal gm-tlcp-side test that demonstrates
   the deadlock reproducibly on the latest gmssl-master** — use the
   `R9-1-DIAGNOSTIC.sh` wrapper.
3. **Do NOT volunteer a gm-tlcp-side workaround** unless asked; the
   audit currently stands at "gm-tlcp production source is not at
   fault; the bug is in gmssl-master" and we should let the upstream
   fix it.

---

## Consolidated upstream tracker status (gm-tlcp 0.6.3 R-9 + R-10)

| Tracker | Issue | Submitter | State | Audit reclassification |
|---|---|---|---|---|
| guanzhi/GmSSL | [#1920](https://github.com/guanzhi/GmSSL/issues/1920) | EricZHANG1688 | Open (no response yet) | F4 = External-Upstream-Blocker (R-9) |
| Tongsuo-Project/Tongsuo | [#836](https://github.com/Tongsuo-Project/Tongsuo/issues/836) | hou2gou | Open; gm-tlcp comment 5557341448 posted 2026-09-06 | (separate audit item; documented in `interop/tongsuo/FINDINGS.md`) |
| Tongsuo-Project/Tongsuo | [#840](https://github.com/Tongsuo-Project/Tongsuo/issues/840) | pr000000f (Tongsuo) | Open; placeholder (no body) | sub-issue of #836; tracked under same finding |
| Tongsuo-Project/Tongsuo | [#841](https://github.com/Tongsuo-Project/Tongsuo/issues/841) | pr000000f (Tongsuo) | Open; placeholder (no body) | sub-issue of #836; tracked under same finding |

---

## R-10 closure summary

- R-10.1 (Tongsuo harness re-verification) ✅
- R-10.2 (Tongsuo #836 comment) ✅ — **closed by user manual submit on 2026-09-06**;
  re-verified via GitHub REST API on 2026-09-10
- R-10.3 (AUDIT / COMPARISON / README / CHANGELOG docs) → PENDING (next step)

## Lessons captured

1. **Always verify external state via API before acting.** The R-10 plan
   mis-stated R-10.2 as "pending user authorization"; in fact the user
   had already submitted on 2026-09-06. Catching this earlier would
   have saved one round-trip. The corrective is: any plan that touches
   a long-lived external resource (upstream issue / PR / registry)
   must `curl /api/...` to confirm the latest state on the day of
   execution, not on the day the plan was written.

2. **Sub-issue placeholders are useful but require followup.** pr000000f
   opening #840 + #841 with empty bodies is a "I will populate later"
   signal. Our obligation is to wait, not to populate them with our
   own content. If they remain empty for >30 days, a polite ping
   asking whether we should attach the R-10.1 verification + line
   analysis is acceptable; unsolicited contribution is not.
