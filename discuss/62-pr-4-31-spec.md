# PR-4.31 — gm-crypto：按算法拆分 Cargo feature，裁剪可选依赖闭包

> Status: **PROPOSED**
> Crates: `gm-crypto`（0.3.13 → 0.4.0）、`gm-tls` / `gm-ca` / `gm-tlcp` / `gm-sm9-rs`（依赖下限同步）
> Trigger: 内部依赖治理（构建产物体积 / 下游可选依赖裁剪）
> Spec version: 1.0
> Generated: 2026-12-02

---

## 0. 上下文

`gm-crypto` 此前**没有 `[features]` 表**：所有算法模块与其依赖无条件编译。
只需要 SM4-GCM 的下游仍然要拉进 SM2 / X.509 / IDNA 全栈（默认依赖闭包 114 个包）。
本批次为每个算法族引入独立 Cargo feature，使下游可以只编译自己真正使用的原语，
并顺带清理两个零引用的依赖。

同时，PR-4.30（PBKDF2-HMAC-SM3 适配）尚未发布，其版本号一并并入本批次的
`0.4.0`，避免为同一批未发布的改动连续抬版本。

核实基线：`main @ 159c6f1`（gm-crypto 0.3.13）。

## 1. 核实结论矩阵

| # | 事项 | 核实结论 | 处置 |
|---|------|---------|------|
| 1 | 依赖 → 模块映射 | 23 个既有依赖逐一核对**全部成立**：`gm-der`/`sm2`/`elliptic-curve`/`pkcs8`/`signature`/`rand_core` → `sm2`；`sm3`/`digest`/`pbkdf2` → `sm3`；`sm4`/`ctr`/`ghash`/`universal-hash`/`typenum` → `sm4`；`time`/`pem`/`x509-parser`/`idna` → `x509`；`subtle` → `sm2` / `sm3` / `sm4`（仅被三个算法模块使用）；`hex`/`base64`/`thiserror`/`zeroize` → 共享基础层 | §2 |
| 2 | `serde` 为零引用依赖 | **属实**：`src/**` 与 `tests/**` 中 `serde` 出现次数为 0 | §3 移除 |
| 3 | `rand` 是否为零引用依赖 | **属实（超出原判断）**：全仓唯一的 `rand::` 出现在 `src/sm2.rs` 的**注释**里；剥离注释后重新扫描，`rand::` 代码引用为 0。该注释本身写明「`rand` 不是 gm-crypto 的直接依赖」——移除后该注释反而变准确 | §3 一并移除 |
| 4 | `sm2` feature 是否需要 `dep:rand_core` | **必须补充**：初始方案只列了 `sm2`/`elliptic-curve`/`pkcs8`/`signature`/`gm-der`，但 `src/sm2.rs` 与 `src/sm2_kex.rs` 都 `use rand_core::{... OsRng ...}`。漏掉会在 `--features sm2` 时编译失败 | §2 修正 |
| 5 | `traits` 模块能否无条件保留 | ❌ **不准确**：`src/traits.rs` 为具体算法类型实现了统一 trait（`crate::sm2::*` 6 处、`crate::sm3::*` 2 处、`crate::sm4::*` 2 处），模块本身可无条件保留，但**这些 impl 必须随对应 feature 门控**，否则 `--features sm3` 会因 `crate::sm2` 不存在而编译失败 | §4 修正 |
| 6 | `kat` 的 feature 语义 | 取**方案 A**：`kat` 隐含开启全部算法 feature。KAT 覆盖 SM2/SM2-KEX/SM3/SM4 四族，拆成多个子 feature 会让「KAT 覆盖范围」随组合漂移，语义不如方案 A 清晰 | §2 |
| 7 | 依赖闭包 114 → 27 | **属实**（§5 实测表） | §5 |
| 8 | `default` feature 集是否保持兼容 | **属实**：`default` 开启全部算法 feature 时，0.3.13 既有模块集合与函数签名**一字未改**，公开 API 仅**新增**（PR-4.30 的 `Sm3HmacCtx` / `pbkdf2_hmac_sm3` / `gm_crypto::digest` 三项） | §2 / §6 |

## 2. feature 设计

### 2.1 feature 表

```toml
[features]
default = ["sm2", "sm2-kex", "sm3", "sm4", "x509", "kat"]

sm2     = ["dep:sm2", "dep:elliptic-curve", "dep:pkcs8", "dep:signature", "dep:rand_core", "dep:gm-der", "dep:subtle", "sm3"]
sm2-kex = ["sm2"]
sm3     = ["dep:sm3", "dep:digest", "dep:pbkdf2", "dep:subtle"]
sm4     = ["dep:sm4", "dep:ctr", "dep:ghash", "dep:universal-hash", "dep:typenum", "dep:subtle"]
x509    = ["sm2", "dep:gm-der", "dep:time", "dep:pem", "dep:x509-parser", "dep:idna"]
kat     = ["sm2", "sm2-kex", "sm3", "sm4"]
```

| feature | 模块 | 隐含开启 | 说明 |
|---------|------|----------|------|
| `sm2` | `gm_crypto::sm2` | `sm3` | SM2 签名 / 验签 / 加解密；签名与验签路径依赖 SM3 摘要 |
| `sm2-kex` | `gm_crypto::sm2_kex` | `sm2` | SM2 密钥交换建立在 SM2 密钥对之上 |
| `sm3` | `gm_crypto::sm3` | — | SM3 摘要、HMAC-SM3、PBKDF2-HMAC-SM3 |
| `sm4` | `gm_crypto::sm4` | — | SM4 分组密码与 GCM |
| `x509` | `gm_crypto::x509` | `sm2` | X.509 证书解析与链校验建立在 SM2 签名/验签之上 |
| `kat` | `gm_crypto::kat` | `sm2` / `sm2-kex` / `sm3` / `sm4` | GM/T 0028 上电自检（KAT），覆盖面随 feature 变化 |

### 2.2 设计要点

- **`dep:` 前缀**：所有算法依赖都写成 `dep:<name>`，抑制 Cargo 自动生成的同名
  隐式 feature，避免 `sm2` / `sm3` / `sm4` 这类「feature 名 == 依赖名」的场景
  产生二义性。
- **共享基础层始终编译**：`hex` / `base64` / `thiserror` / `zeroize`
  4 个依赖不加 `optional`。`error` / `utils` / `traits` 三个模块以及 crate root
  的 `pub use error::CryptoError;` / `pub use utils::*;` 保持无条件。
  `zeroize` 因 `traits` 再导出 `ZeroizeOnDrop` 而属于公开 API，不可裁剪；
  `subtle` 只被 `sm2.rs` / `sm2_kex.rs` / `sm3.rs` / `sm4.rs` 引用，因此随算法
  feature 一并裁剪（`sm2-kex` 隐含 `sm2`，不会漏掉）。
- **`default` 不变**：开启 `default` 时 0.3.13 既有模块集合与函数签名一字未改，
  公开 API 仅新增 PR-4.30 的 `Sm3HmacCtx` / `pbkdf2_hmac_sm3` /
  `gm_crypto::digest` 三项，现有下游无需改动任何一行。
- **`--no-default-features` 语义变化**：此前 gm-crypto 没有 feature 表，该标志是
  空操作；拆分后它表示「只要共享基础层」。这是本批次唯一的破坏性变更，
  记入 CHANGELOG 的 Breaking Changes。

### 2.3 KAT 方案取舍

| 方案 | 描述 | 结论 |
|------|------|------|
| A（采用） | `kat` 隐含开启全部算法 feature | KAT 覆盖范围恒定，语义清晰；代价是启用 `kat` 必然带上全栈 |
| B（不采用） | 拆成 `kat-sm2` / `kat-sm3` / `kat-sm4` 等子 feature | 子 feature 数量随算法增长，且「KAT 覆盖率」变成组合相关的隐式语义，易误用 |

### 2.4 下游 `default-features = false` 的连带影响

`gm-sm9-rs/Cargo.toml` 早已声明 `gm-crypto = { default-features = false, ... }`。
在 gm-crypto 没有 feature 表时该声明是空操作（拿到全部模块）；拆分后它意味着
「只要共享基础层」。核实 `gm-sm9-rs` 仅使用 `gm_crypto::error::CryptoError` 与
`gm_crypto::traits::*`——两者都无条件编译，因此该声明**保持原样仍然正确**，
无需改动。

## 3. 依赖清理

| 依赖 | 处置 | 依据 |
|------|------|------|
| `serde` | 移除 | 全仓零代码引用 |
| `rand` | 移除 | 全仓零代码引用（唯一出现处是 `src/sm2.rs` 的注释）；crate 只用 `rand_core::OsRng` |

两者合计让默认依赖闭包减少 7 个包（114 → 107）。

## 4. 代码门控

| 位置 | 门控方式 | 说明 |
|------|----------|------|
| `src/lib.rs` | `#[cfg(feature = "...")] pub mod ...` | 6 个算法模块（`sm2` / `sm2_kex` / `sm3` / `sm4` / `x509` / `kat`）逐个门控 |
| `src/lib.rs` | crate 级文档 | 增加 feature 表；根 doctest 改用 rustdoc 条件编译惯用法（`# #[cfg(all(feature = "sm2", feature = "sm3", feature = "sm4"))] # fn main() { ... }` + `# #[cfg(not(...))] # fn main() {}`），使 doctest 在任意 feature 组合下都可编译 |
| `src/traits.rs` | `#[cfg(feature = "...")]` | 11 处算法相关 impl / 结构体门控（§1 #5）；8 处单测门控。trait **定义**保持无条件 |
| `src/lib.rs` | `#[cfg(feature = "sm3")] pub use digest;` | `Sm3HmacCtx` 的 trait 实现写的是 `digest` 的 trait，`digest` 因此属于公开 API；再导出后下游可以用同一个 `digest` 版本，避免 0.10 / 0.11 混用 |
| `tests/*.rs` | 文件级 `#![cfg(...)]` | 13 个集成测试文件按其覆盖的算法整体编译掉；`tests/utils.rs` 不涉及算法，保持无条件 |
| `benches/sm_benchmarks.rs` | `required-features = ["sm2", "sm3", "sm4"]` | criterion bench 目标在缺少任一算法时由 Cargo 跳过，而不是编译失败 |

## 5. 依赖闭包实测

统计口径：`cargo tree -p gm-crypto --edges normal --prefix none`，按
`name@version` 去重。

| feature 组合 | 包数 | 备注 |
|--------------|------|------|
| 基线（0.3.13，默认 feature） | 114 | 本批次之前 |
| `--no-default-features`（仅基础层） | 12 | `error` / `utils` / `traits` |
| `--no-default-features --features sm3` | 20 | |
| `--no-default-features --features sm4` | **27** | 无 sm2 / x509-parser / idna / elliptic-curve / pkcs8 |
| `--no-default-features --features sm2` | 52 | 隐含 `sm3` |
| `--no-default-features --features sm2-kex` | 52 | 隐含 `sm2` |
| `--no-default-features --features kat` | 58 | 隐含 SM2 / SM2-KEX / SM3 / SM4 |
| `--no-default-features --features x509` | 101 | 隐含 `sm2` |
| 默认 feature | **107** | 相对基线减少 7（`serde` + `rand`） |

外部消费者验证：用一个独立 crate（`default-features = false, features = ["sm4"]`）
引用 gm-crypto，可编译、可运行（`sm4-only consumer ok: ct=5 tag=16`），依赖闭包 27 个包
（不含消费者自身），且图中不含任何 SM2 / X.509 依赖。反向验证：在同一 crate 里引用
`gm_crypto::sm2` 会得到 `error[E0433]: cannot find 'sm2' in 'gm_crypto'`，确认门控
对外生效而不是只在 crate 内部可见。

## 6. 版本与发布

- `gm-crypto` 0.3.13 → **0.4.0**。
  - 0.3.13 是当前 crates.io 上的最新 tag；PR-4.30 的 0.3.14 **从未发布**，
    因此两批改动合并进同一个 0.4.0，不产生「已发布版本被撤回」的歧义。
  - `--no-default-features` 的语义变化是编译期破坏性变更，按仓库「0.x 期间无
    SemVer 承诺」的约定走 minor bump（0.3 → 0.4）。
- 依赖下限同步（workspace 内 path 依赖的 version requirement 必须落在新版本上，
  否则 cargo 无法解析）：
  | crate | 变更 |
  |-------|------|
  | `gm-tls` | `gm-crypto` `0.3` → `0.4` |
  | `gm-ca` | `gm-crypto` `0.3` → `0.4` |
  | `gm-tlcp` | `gm-crypto` `0.3` → `0.4` |
  | `gm-sm9-rs` | `gm-crypto` `0.3` → `0.4`（保留 `default-features = false`） |
- CHANGELOG：`## [0.4.0] - 2026-12-02`，分 Added / Changed / Breaking Changes /
  Removed 四段。
- README（中/英）：新增「Cargo features（按算法裁剪依赖）」小节，含 feature 表、
  `default-features = false` 用法示例与实测包数。

## 7. 质量门禁

| 门禁 | 内容 |
|------|------|
| 编译矩阵 | `cargo check -p gm-crypto --lib` 覆盖 9 种组合：基础层 / sm2 / sm2-kex / sm3 / sm4 / x509 / kat / 全开 / 默认 |
| 测试矩阵 | 关闭 gm-ca dev-dependency 后，`cargo test -p gm-crypto` 在 9 种组合下全绿（基础层 10 / sm4 43 / sm3 40 / sm2 78 / sm2-kex 94 / x509 123 / kat 191 / default 236 / 全开 236）。**注：这是本地一次性实测，CI 只覆盖编译（`cargo check --all-targets`），不执行裁剪 feature 下的测试** |
| CI | `.github/workflows/ci.yml` 新增 `feature-matrix` 作业：编译矩阵 + 依赖闭包断言（SM4-only 闭包不得出现 SM2/X.509 依赖，且包数不超过 40） + **裁剪 feature 下的测试目标编译**（见 §7.3） |
| 字节一致性 | feature 拆分不得改变任何算法输出。默认 feature 下既有 KAT / Wycheproof / GmSSL 活体互操作测试全部复跑通过（见下方实测） |
| 常规 | `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --all-features -- -D warnings`、`cargo test --workspace`、`cargo doc --workspace --all-features --no-deps` |

> 注：CI 编译矩阵使用 `--lib`。workspace 内 `gm-ca` 作为 gm-crypto 的
> dev-dependency 反向依赖 gm-crypto 的默认 feature，Cargo 会把 dev-target 的
> feature 统一进来；只构建 lib 才能得到与下游一致的、真正被裁剪的 feature 组合。

### 7.1 实测结果（2026-12-02）

| 项 | 结果 |
|----|------|
| `cargo check -p gm-crypto --lib` × 9 种组合 | 全部通过 |
| `cargo test -p gm-crypto --release`（默认 feature） | 90 lib + 全部集成测试 + 8 doctest（6 通过 + 2 `ignore`），**0 失败** |
| `cargo test -p gm-der` / `gm-sm9-rs` / `gm-http-client` | 全部通过 |
| `cargo test -p gm-tls --features grpc` | 全部通过 |
| `cargo test -p gm-tlcp --features tlcp-profiles` | 全部通过 |
| `cargo test -p gm-ca --all-targets --features tlcp-profiles` | 全部通过 |
| `cargo test --workspace --doc` | 全部通过 |
| `cargo fmt --all -- --check`（stable + nightly） | clean |
| `cargo +nightly clippy --workspace --all-targets --all-features -- -D warnings` | clean |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps` | clean |
| `cargo build --workspace --release --all-targets --features gm-tls/grpc` | 成功 |
| GmSSL 3.1.1 CLI 活体互操作 | SM4-GCM 逐字节一致、SM2 签名/加解密交叉验证均通过 |

**本批次顺带修复的两项存量问题**（均为主动修复，已记入对应 crate 的 CHANGELOG）：

- `gm-tls/tests/property_tests.rs:248,250`：`clippy::unnecessary_to_owned`
  （ALPN 属性测试每次断言都分配一次 `String`）；本批次改为直接比较 `&str`。
- `gm-ca/tests/tlcp_loopback_sm2.rs::sm2_issued_sign_cert_has_sm2_spki_and_sm3withsm2_sig`：
  断言期望 SPKI 的算法 OID 是 SM2 OID（1.2.156.10197.1.301），但 gm-ca 的
  `cert.rs::sm2_spki_alg_id()` 按 RFC 5480 §2.1.1 输出具名曲线形式
  （算法 OID = `id-ecPublicKey` 1.2.840.10045.2.1，参数 OID = `sm2p256v1`
  1.2.156.10197.1.301）——后者才是 OpenSSL / GmSSL / `x509-cert` 唯一接受的
  形式。本批次把断言改为校验具名曲线形式的两个 OID，并让 CI 的 gm-ca 步骤
  带上 `--features tlcp-profiles`，使该测试二进制真正参与 CI。

### 7.2 与上一批次（PR-4.30）合并的原因

PR-4.30 的版本号 0.3.14 **从未发布**（crates.io 上 gm-crypto 的最新 tag 仍是
0.3.13），因此本批次直接把版本抬到 0.4.0，两批改动在同一个版本里发布，避免
出现「0.3.14 已发布又被 0.4.0 取代」的历史歧义。

### 7.3 CI 覆盖范围的补充决定

首轮实现只在 CI 里跑了 `--lib` 矩阵，测试目标（integration test）没有被
裁剪 feature 覆盖：workspace 内 `gm-ca` 作为 gm-crypto 的 dev-dependency
反向依赖 gm-crypto 的默认 feature，Cargo 会把 dev-target 的 feature 统一进来，
于是 `cargo check -p gm-crypto --all-targets --no-default-features --features sm4`
实际编译的是「默认 feature + sm4」，裁剪效果被完全掩盖。

Cargo 不支持可选的 dev-dependency（`dev-dependencies are not allowed to be
optional`），因此只能临时把该 dev-dependency 从清单里移除。CI 增加第三个步骤
「Build the test targets under reduced features」：

1. 备份 `gm-crypto/Cargo.toml`，用正则精确移除 `[dev-dependencies.gm-ca]` 表
   （移除数量不等于 1 时直接报错，避免静默失效）；
2. 把三个依赖 `gm_ca` 的测试文件
   （`multi_ca_anchor_chain_verify.rs` / `x509_enc_cert_ku.rs` / `x509_uri_san.rs`）
   移出 `tests/`；
3. 对 6 种组合执行 `cargo check -p gm-crypto --all-targets`；
4. `trap … EXIT` 无条件恢复清单与测试文件。

实测 6 种组合全部通过（基础层 / sm3 / sm4 / sm2 / x509 / kat），其中
`--no-default-features` 组合只编译 `utils.rs`，`--features sm4` 组合编译
`utils.rs` + `sm4.rs` + `wycheproof_sm4_gcm.rs`。

另外修正了依赖闭包断言的一处隐患：原实现用 `printf … | grep -q`，而
`grep -q` 命中后立即退出会让 `printf` 收到 SIGPIPE，在 `set -o pipefail` 下
把「命中」变成非零管道状态，断言因此永远不会触发。改为 here-string
（`grep -Eiq … <<< "$tree"`）后无管道，断言按预期生效（已用注入 `sm2@` 的
样例反向验证）。

## 8. 明确不做（本批次）

- 不改动任何算法实现（`sm2.rs` / `sm2_kex.rs` / `sm4.rs` / `x509/` /
  `kat.rs` 的算法逻辑一行未动；`sm3.rs` 的改动属于上一批次 PR-4.30，
  不在本批次的范围内）；
- 不改 `default` feature 集，不提供 feature 组合的运行时检测 API；
- 不把 `error` / `utils` / `traits` 拆成可选模块（它们是 crate root 的公开
  再导出项，裁剪会破坏公开 API 形状）；
- 不合并 `gm-sm9-rs` / `gm-ca` 等下游 crate 自身的 feature 拆分（另立批次）；
- 不引入 `serde` 的 feature 化回退路径（零引用依赖没有保留价值）。
