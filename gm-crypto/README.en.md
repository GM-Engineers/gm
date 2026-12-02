# gm-crypto

**gm-crypto — SM2/SM3/SM4 (national cryptography) primitives** — Pure Rust implementation.

**[中文版](./README.md)**

## Algorithms

| Algorithm | Type | Description |
|-----------|------|-------------|
| SM2 | Asymmetric | Elliptic curve signature and key exchange, based on GF(p) curve |
| SM3 | Hash | National hash algorithm, 256-bit output; also provides HMAC-SM3 and PBKDF2-HMAC-SM3 password derivation |
| SM4 | Symmetric | Block cipher, supports ECB/CBC/GCM modes (⚠️ ECB is deprecated, use GCM for new projects) |

## Cargo features (trim the dependency tree per algorithm)

The default feature set enables every algorithm, so existing users need no change. If only one
primitive is needed, turn the default features off and enable the algorithms you use — the
remaining algorithms and their transitive dependencies are then left out of the build:

| Feature | Module | Implies | Description |
|---------|--------|---------|-------------|
| `sm2` | `gm_crypto::sm2` | `sm3` | SM2 sign / verify / encrypt / decrypt |
| `sm2-kex` | `gm_crypto::sm2_kex` | `sm2` | SM2 key exchange |
| `sm3` | `gm_crypto::sm3` | — | SM3 digest, HMAC-SM3, PBKDF2-HMAC-SM3 |
| `sm4` | `gm_crypto::sm4` | — | SM4 block cipher and GCM |
| `x509` | `gm_crypto::x509` | `sm2` | X.509 certificate parsing and chain validation |
| `kat` | `gm_crypto::kat` | `sm2`, `sm2-kex`, `sm3`, `sm4` | GM/T 0028 power-on self-test (KAT); coverage follows the enabled features |

The `error`, `utils` and `traits` modules are always compiled, whatever the features are. The trait
implementations for a given algorithm in `traits` are enabled together with that algorithm's feature.

```toml
# SM4-GCM only: no SM2, X.509, IDNA or their transitive dependencies
[dependencies]
gm-crypto = { version = "0.4", default-features = false, features = ["sm4"] }
```

Measured dependency closure (deduplicated `name@version`): **107** packages with the default
features, **27** packages with `--no-default-features --features sm4`.

## Security Features

- SM4 keys are automatically zeroized on `Drop` (`ZeroizeOnDrop`)
- HMAC verification uses constant-time comparison (prevents timing attacks)
- All random numbers use `OsRng` (OS CSPRNG)

## Quick Start

```toml
[dependencies]
gm-crypto = "0.4"
```

```rust
use gm_crypto::sm2::{Sm2KeyPair, Sm2Signer};
use gm_crypto::sm3::{pbkdf2_hmac_sm3, Sm3Hasher};
use gm_crypto::sm4::Sm4Cipher;

// SM2 signing
let key_pair = Sm2KeyPair::generate().unwrap();  // generate() returns Result
let signer = Sm2Signer::new(&key_pair)?;
let sig = signer.sign(b"message")?;

// SM3 hash
let hash = Sm3Hasher::hash(b"data")?;

// PBKDF2-HMAC-SM3 password derivation
let mut derived = [0u8; 32];
pbkdf2_hmac_sm3(b"password", b"salt", 100_000, &mut derived)?;

// SM4-GCM encryption
let cipher = Sm4Cipher::new(b"0123456789abcdef".as_slice())?;
let (ct, tag) = cipher.encrypt_gcm(b"plaintext", b"0123456789ab", b"")?;
```

## License

MIT OR Apache-2.0 — See [../LICENSE](../LICENSE)
