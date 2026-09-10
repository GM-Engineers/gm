# R-9.4c-final — GmSSL upstream issue submission record

**Date:** 2026-09-10
**Submitted by:** EricZHANG1688 (gm-tlcp maintainer, via `gh` CLI)
**Upstream tracker:** https://github.com/guanzhi/GmSSL

---

## Submission

| Field | Value |
|---|---|
| Issue URL | https://github.com/guanzhi/GmSSL/issues/1920 |
| Issue # | **1920** |
| Title | `tlcp_server：握手成功后 do_send_select 进入无限 tls_send → __select 循环，应用层数据无法交换（macOS 26.6.2 / GmSSL 24ae482 实测）` |
| State | Open |
| Labels | `bug` |
| Created | 2026-09-10 (EricZHANG1688) |
| Body source | `gm-tlcp/interop/GmSSL-F4-ISSUE-DRAFT.md` (189 lines) → trimmed to 185 lines before final submit |

## Draft finalisation

The original draft (`GmSSL-F4-ISSUE-DRAFT.md`) was prepared before user
approval and contained two scratch-pad lines that needed removal
before the final submit:

1. `# TLCP: 服务端在握手成功后陷入 do_send_select 死循环（应用层数据无法交换）` (redundant H1 — issue body already has GitHub's `## Description` title bar)
2. `**状态：** 待 user 审批后通过 \`gh issue create -R guanzhi/GmSSL\` 提交。` (workflow-internal status note)

Both removed via `awk 'NR>4' GmSSL-F4-ISSUE-DRAFT.md > /tmp/gmssl-f4-body-clean.md`
before `gh issue create`. After create, body looked clean but the title bar
rendered the trimmed lines as a soft block at the top. Used
`gh issue edit 1920 -R guanzhi/GmSSL --body-file /tmp/gmssl-f4-body-clean.md`
to replace with the clean version.

Final issue body verified via WebFetch to start with `## 标题 Title`
(no scratch-pad residue).

## Exhaustive search before submit

Re-verified that no F4-equivalent issue exists in gmssl-master
repository (394 issues + all PRs, 14 GitHub Search API query groups).
Last search: 2026-09-10. Adjacent issues already filed (SIGPIPE/fd
leak/DoS/ECC chain) are different vectors; #1828 (tls_do_handshake
sync/async semantics) is the same family of server-side tool bugs but
doesn't describe deadlock. Issue #1920 is the first F4 report.

## Self-check

- [x] Body has no scratch-pad lines
- [x] Title fits GitHub's 256-char limit (well under)
- [x] All code blocks (```text) close properly
- [x] All `https://` links resolve
- [x] Labels: `bug` applied (default triage label for upstream)
- [x] No accidental `assignees` / `milestone` / `projects` (defaults to none)

## Followup commitments

- **gm-tlcp side**: no production code change. The 7 `#[ignore]`-d
  `gmssl_interop.rs` tests remain `#[ignore]`-d until upstream ships a
  fix. Once gmssl-master resolves the deadlock, those tests can be
  re-evaluated for inclusion in CI (a separate decision).
- **Re-verify on upstream fix**: when gmssl-master publishes a fix,
  re-run `R10-1-VERIFY` style harness to confirm the deadlock is
  actually gone (not just relocated) before removing the `#[ignore]`
  attributes and promoting gm-tlcp's audit `External-Upstream-Blocker`
  back to `Resolved`.
- **Stay polite on the tracker**: do not post competitive or
  aggressive comments. If maintainers request changes, address them
  in a follow-up edit or comment within 48h.
