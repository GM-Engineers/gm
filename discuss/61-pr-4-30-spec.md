# PR-4.30 — gm-crypto：PBKDF2-HMAC-SM3 与 RustCrypto `digest` trait 适配

> Status: **PROPOSED**
> Crates: `gm-crypto`（0.3.13 → **0.4.0**，原计划 0.3.14，合并发布见 §6）
> Trigger: 内部技术评估（口令派生原语补全，2026-12-02）
> Spec version: 1.0
> Generated: 2026-12-02

---

## 0. 上下文

国密口令派生与盲索引目前缺少统一的原语实现：调用方往往用 RustCrypto 三件套
（`hmac` + `pbkdf2` + `sm3`）自行实现。本批次把 HMAC-SM3 / PBKDF2-HMAC-SM3
两个原语收敛到 `gm-crypto`，并约定：

1. 提供一个**带状态**的 HMAC-SM3 类型，实现 RustCrypto `digest` 的 trait
   集合，从而可直接作为 `pbkdf2::pbkdf2::<PRF>` 的 PRF；
2. 提供 `pbkdf2_hmac_sm3(password, salt, rounds, output)` 便捷函数，并对
   `rounds = 0` / 空 `output` 返回 `Err`。

本 SPEC 记录**逐条源码级核实结论**（含 4 处对原始诉求的澄清/修正）与本批次
的接口、依赖、测试与门禁。

核实基线：`main @ 159c6f1`（gm-crypto 0.3.13）。

## 1. 核实结论矩阵

| # | 原始诉求 | 核实结论 | 处置 |
|---|------|---------|------|
| 1 | 需要带状态的 HMAC-SM3 类型实现 `digest` trait | **属实**：`digest 0.10.7` 的 `Mac` blanket impl（`mac.rs:97`）要求 `Update + FixedOutput + MacMarker`；`pbkdf2 0.12.2` 的 `pbkdf2::<PRF>` 要求 `PRF: KeyInit + Update + FixedOutput + Clone + Sync`。现有 `Sm3Hmac` 只有一次性 `compute`，无法充当 PRF | §2 实现 |
| 2 | 需覆写 `KeyInit::new_from_slice` 以接受任意长度密钥 | **属实且必要**：`crypto-common 0.1.7` 的默认实现要求密钥长度**恰好**等于 `KeySize`（`lib.rs:129-135`），而 RFC 2104 允许任意长度；不覆写则 PBKDF2 的口令（典型长度 ≠ 64）无法初始化 PRF | §2.2 实现 |
| 3 | `pbkdf2` 需 `default-features = false`、不开 `hmac` feature | **属实**：只用泛型入口 `pbkdf2::<PRF>`；`hmac` feature 会额外引入 `hmac` / `password-hash` / `rayon` | §3 |
| 4 | `rounds = 0` 与空 `output` 需返回 `Err` | **属实且必要**：`pbkdf2 0.12.2` 的 `pbkdf2_body` 使用 `for _ in 1..rounds`，`rounds = 0` 会**静默按 1 轮计算**（不报错、结果错误）；空 `res` 时函数直接 `Ok(())` 且不写入任何字节 | §4 实现 |
| 5 | `digest` 的 `mac` feature 可由 `pbkdf2` 间接开启 | ❌ **不准确**：`digest` crate root 对 `KeyInit` / `Key` / `InvalidLength` / `Mac` / `MacMarker` 的再导出**受 `mac` feature 门控**，而 `pbkdf2` 自身依赖 `digest` 时并未开启该 feature。必须在本 crate 显式声明 `features = ["mac"]`，否则依赖版本一变就编译失败 | §3 修正 |
| 6 | `digest 0.10.7` 提供了 `FixedOutputReset` blanket impl | ❌ **不准确**：0.10.7 **没有** blanket `FixedOutputReset`（仅 `CoreWrapper<T>` 提供）。必须手写 `finalize_into_reset` 与 `Reset` | §2.2 修正 |
| 7 | 引入 `digest` / `pbkdf2` 会带来新的依赖成本 | **顾虑不成立**：workspace `Cargo.lock` 中**已存在** `digest 0.10.7`（经 `sm3 0.4` → `digest`）与 `pbkdf2 0.12.2`（经 `pkcs8` / `pkcs5`）。提为 gm-crypto 的直接依赖**新增 0 个包**，只是把传递依赖提升为直接依赖 | §3 澄清 |
| 8 | 早期方案中的验收项要求 `Cargo.lock` 中不得出现 `digest 0.11` | ❌ **不准确**：`digest 0.11.3` 已由 `gm-tlcp` → `sm3 0.5` 引入，仓库现状即已存在。真正需要保证的不变量是 **gm-crypto 自身**要求 `digest = "0.10.7"`（与 `pbkdf2 0.12` / `hmac 0.12` 同属 0.10 系） | §3 澄清 |

## 2. 接口设计

### 2.1 `Sm3HmacCtx`

新增公开类型 `gm_crypto::sm3::Sm3HmacCtx`：HMAC-SM3 的**增量计算状态**。

- 内部持有 `H(K' ^ ipad ‖ message)` 的 SM3 状态、`ipad`、`opad` 两个
  64 字节填充块；
- `ipad` / `opad` 用 `Zeroizing<[u8; 64]>` 承载，Drop 时自动清零；
- 类型名对齐 GmSSL C 侧 `SM3_HMAC_CTX` 的惯例，与 crate 内既有的 `Sm3Hmac`
  形成「一次性 API / 增量 API」的清晰分工（不改动 `Sm3Hmac` 的公开形状）。

### 2.2 trait 实现

| trait | 实现要点 |
|-------|---------|
| `digest::Update` | 追加消息到内部 SM3 状态 |
| `digest::FixedOutput` | `finalize_into` 转调 `finalize_into_reset` |
| `digest::FixedOutputReset` | 手写：先固化内层摘要，再用 `opad` 计算外层摘要，输出后复位到初始状态 |
| `digest::Reset` | 复位内层 SM3 状态并重新吸收 `ipad` |
| `digest::OutputSizeUser` | `OutputSize = U32` |
| `digest::crypto_common::KeySizeUser` | `KeySize = U64`（SM3 块大小） |
| `digest::crypto_common::KeyInit` | 覆写 `new_from_slice`：**接受任意长度密钥**（RFC 2104），不施加默认实现的长度等值校验 |
| `digest::MacMarker` | 使 `digest::Mac` blanket impl 生效，从而 `Sm3HmacCtx` 可直接作为 `Mac` 使用 |

密钥长度处理遵循 RFC 2104：密钥长于 SM3 块大小（64 字节）时先做一次 SM3
摘要，短于块大小则零填充到块大小。

### 2.3 `pbkdf2_hmac_sm3`

```rust
pub fn pbkdf2_hmac_sm3(
    password: &[u8],
    salt: &[u8],
    rounds: u32,
    output: &mut [u8],
) -> Result<(), CryptoError>
```

RFC 8018 §5.2 的 PBKDF2，PRF 取 HMAC-SM3。口令长度任意。

### 2.4 `Sm3Hmac::compute` 改为委托

`Sm3Hmac::compute` 改为调用 `Sm3HmacCtx::with_key`，crate 内 HMAC-SM3
只保留**一份实现**。**签名与输出字节均不变**（已用既有 KAT 与参考实现逐字节
比对验证）。

## 3. 依赖与 feature 选择

```toml
digest = { version = "0.10.7", features = ["mac"] }
pbkdf2 = { version = "0.12", default-features = false }
```

- `digest` 的 `mac` feature **显式声明**（见 §1 #5）；
- `pbkdf2` 关闭默认 feature，只用泛型入口，不引入 `hmac` / `password-hash`
  / `rayon`；
- 两者均已在 workspace `Cargo.lock` 中，**新增 0 个包**（见 §1 #7）；
- `hmac` 仅作为 dev-dependency，用于测试中的逐字节参考实现比对。

MSRV 保持 `rust-version = "1.85"` 不抬高。

## 4. 参数校验

| 情形 | 行为 | 依据 |
|------|------|------|
| `rounds == 0` | `Err(CryptoError::Sm3Error(..))` | `pbkdf2 0.12.2` 会静默按 1 轮计算，必须拦在调用方之前（§1 #4） |
| `output` 为空 | `Err(CryptoError::Sm3Error(..))` | `pbkdf2 0.12.2` 会返回 `Ok(())` 且不写入任何字节（§1 #4） |
| `password` / `salt` 为空 | 允许 | RFC 8018 未禁止；PBKDF2 的 salt 长度由调用方的口令策略决定 |
| `rounds >= 1`、`output` 非空 | 确定性输出 | — |

迭代数下限、盐长度、口令哈希串编码格式等属于业务口径，**不在本批次范围**。

## 5. 测试与验证证据

新增 `gm-crypto/tests/sm3_pbkdf2.rs`（12 个用例）：

| 类别 | 用例 |
|------|------|
| KAT | `hmac_sm3_known_answers`（7 组）、`pbkdf2_hmac_sm3_known_answers`（7 组） |
| 与既有实现一致 | `hmac_ctx_matches_one_shot_algorithm` |
| 分段吸收 | `hmac_ctx_accepts_messages_in_parts` |
| 参考实现比对 | `hmac_ctx_matches_reference_implementation`（密钥长度 0..=70 × 消息长度 0/1/31/32/33/64/65/200） |
| trait 互操作 | `hmac_ctx_supports_the_mac_trait`、`pbkdf2_hmac_sm3_works_as_a_generic_prf` |
| 状态复位 | `hmac_ctx_reset_restores_the_initial_state` |
| PBKDF2 结构性 | `pbkdf2_hmac_sm3_multi_block_prefix_is_consistent`、`pbkdf2_hmac_sm3_is_deterministic_and_salt_sensitive` |
| 错误语义 | `pbkdf2_hmac_sm3_rejects_invalid_parameters`（`rounds = 0`、空 `output`） |

**双源交叉验证**：

- RustCrypto 侧参考实现：`hmac::Hmac<sm3::Sm3>` + `pbkdf2` crate；
- 独立 C 参考：GmSSL 3.1.1 CLI（`gmssl sm3_hmac` / `gmssl sm3_pbkdf2`）；
- KAT 取值均为**中性测试数据**生成（口令 / 盐 / 密钥均与任何具体业务无关），
  并逐条经上述两套独立实现复算一致后方才写入测试。

## 6. 版本与发布

- `gm-crypto` 0.3.13 → **0.4.0**（纯 additive：新类型 + 新函数；`Sm3Hmac::compute`
  行为不变）。原计划的 0.3.14 号从未发布，实际以 0.4.0 发布。
- 实际发布版本为 **0.4.0**：本批次与 PR-4.31（按算法拆分 Cargo feature）合并为
  同一次发布，因为 0.3.14 从未发布过。详见 `62-pr-4-31-spec.md` §7.2。
- CHANGELOG 增加 `## [0.4.0] - 2026-12-02` 段（Added / Changed / Breaking Changes /
  Removed 四段）。
- `README.md` / `README.en.md`：算法表 SM3 行补充 PBKDF2-HMAC-SM3，快速开始
  增加调用示例。

## 7. 质量门禁

`cargo fmt --all -- --check`（stable + nightly 双通道）、
`cargo +nightly clippy -p gm-crypto --all-targets --all-features -- -D warnings`、
`cargo test -p gm-crypto`（含 doctest）、`cargo test -p gm-tls`、
`cargo test -p gm-tlcp --lib`、`cargo doc -p gm-crypto --no-deps` 无警告。

**下游回归**：`gm-tls` / `gm-tlcp` 是 `Sm3Hmac` 的消费方，本批次对
`Sm3Hmac::compute` 的实现替换必须保持字节一致——已用参考实现逐字节复跑既有
KAT 全部相等，下游测试套件全绿。

## 8. 明确不做（本批次）

- 不改动 `Sm3Hmac` / `Sm3Hasher` 的既有公开 API 形状；
- 不实现 PBKDF2 的口令策略（迭代数下限、盐长度、口令哈希串编码）；
- 不引入 `pbkdf2` 的 `hmac` feature，也不引入 `password-hash` 的 PHC 串编码；
- 不改动 SM3 / SM2 / SM4 的其它模块。
