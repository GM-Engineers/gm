//! GM cryptography algorithm library (gm-crypto)
//!
//! Provides unified interface for SM2, SM3, SM4
//!
//! # Cargo features
//!
//! Every algorithm family is behind its own feature so that a consumer only
//! pays for the primitives it actually uses:
//!
//! | Feature | Modules | Notes |
//! |---------|---------|-------|
//! | `sm2` | `sm2` | implies `sm3` |
//! | `sm2-kex` | `sm2_kex` | implies `sm2` |
//! | `sm3` | `sm3` | |
//! | `sm4` | `sm4` | |
//! | `x509` | `x509` | implies `sm2` |
//! | `kat` | `kat` | implies `sm2`, `sm2-kex`, `sm3`, `sm4` |
//!
//! The `default` feature set enables all of them, which is the complete
//! 0.3.x surface. Turning the default features off leaves the shared base
//! layer — [`error`], [`utils`] and [`traits`] — available on their own.
//!
//! # Examples
//!
//! ```rust
//! # #[cfg(all(feature = "sm2", feature = "sm3", feature = "sm4"))]
//! # fn main() {
//! use gm_crypto::sm2::{Sm2KeyPair, Sm2Signer, Sm2Verifier};
//! use gm_crypto::sm3::Sm3Hasher;
//! use gm_crypto::sm4::Sm4Cipher;
//!
//! // SM2 sign/verify
//! let keypair = Sm2KeyPair::generate().unwrap();
//! let signer = Sm2Signer::new(&keypair).unwrap();
//! let signature = signer.sign(b"hello").unwrap();
//!
//! // SM3 hash
//! let hash = Sm3Hasher::hash(b"hello").unwrap();
//!
//! // SM4-GCM encryption
//! let key = [0u8; 16];
//! let cipher = Sm4Cipher::new(&key).unwrap();
//! let nonce = [0u8; 12];
//! let (ct, tag) = cipher.encrypt_gcm(b"hello", &nonce, &[]).unwrap();
//! # }
//! # #[cfg(not(all(feature = "sm2", feature = "sm3", feature = "sm4")))]
//! # fn main() {}
//! ```

/// Cryptography error type definitions
pub mod error;

/// SM2 elliptic curve public key cryptography (signing/verification/key management)
#[cfg(feature = "sm2")]
pub mod sm2;

/// SM2 Key Exchange Protocol (SM2-KEX)
#[cfg(feature = "sm2-kex")]
pub mod sm2_kex;

/// SM3 cryptographic hash algorithm
#[cfg(feature = "sm3")]
pub mod sm3;

/// SM4 block cipher algorithm (encryption/decryption)
#[cfg(feature = "sm4")]
pub mod sm4;

/// Encryption utility functions
pub mod utils;

/// X.509 certificate parsing
#[cfg(feature = "x509")]
pub mod x509;

/// Known Answer Tests (KAT) for cryptographic self-testing
#[cfg(feature = "kat")]
pub mod kat;

/// Unified cryptographic trait definitions
pub mod traits;

/// Encryption operation error types
pub use error::CryptoError;
pub use utils::*;

/// The RustCrypto `digest` crate, re-exported so that a consumer can name the
/// exact `digest` version that the HMAC-SM3 state implements. The trait
/// implementations of `sm3::Sm3HmacCtx` are expressed in terms of it, so
/// downstream code should use this re-export instead of depending on a
/// different `digest` release.
#[cfg(feature = "sm3")]
pub use digest;
