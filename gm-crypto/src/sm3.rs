//! SM3 hash algorithm implementation

use crate::error::CryptoError;
use crate::utils::{bytes_to_base64, bytes_to_hex};
use digest::core_api::BlockSizeUser;
use digest::crypto_common::{InvalidLength, Key, KeyInit, KeySizeUser};
use digest::typenum::{U32, U64, Unsigned};
use digest::{MacMarker, Output, OutputSizeUser};
use sm3::{Digest, Sm3};
use subtle::ConstantTimeEq;
use zeroize::ZeroizeOnDrop;
use zeroize::Zeroizing;

/// SM3 block size in bytes (GM/T 0004-2012).
const SM3_BLOCK_SIZE: usize = <Sm3 as BlockSizeUser>::BlockSize::USIZE;

/// SM3 hasher
pub struct Sm3Hasher;

impl Sm3Hasher {
    /// Compute SM3 hash of data
    pub fn hash(data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut hasher = Sm3::new();
        hasher.update(data);
        let result = hasher.finalize();
        Ok(result.to_vec())
    }

    /// Compute SM3 hash of data, return hex string
    pub fn hash_hex(data: &[u8]) -> Result<String, CryptoError> {
        let hash = Self::hash(data)?;
        Ok(bytes_to_hex(&hash))
    }

    /// Compute SM3 hash of data, return Base64 string
    pub fn hash_base64(data: &[u8]) -> Result<String, CryptoError> {
        let hash = Self::hash(data)?;
        Ok(bytes_to_base64(&hash))
    }
}

/// SM3 HMAC calculator
#[derive(ZeroizeOnDrop)]
pub struct Sm3Hmac {
    key: Vec<u8>,
}

impl Sm3Hmac {
    /// Create HMAC calculator
    pub fn new(key: &[u8]) -> Self {
        Self { key: key.to_vec() }
    }

    /// Compute HMAC value
    pub fn compute(&self, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut ctx = Sm3HmacCtx::with_key(&self.key);
        digest::Update::update(&mut ctx, data);
        Ok(digest::FixedOutput::finalize_fixed(ctx).to_vec())
    }

    /// Compute HMAC value, return hex string
    pub fn compute_hex(&self, data: &[u8]) -> Result<String, CryptoError> {
        let hmac = self.compute(data)?;
        Ok(bytes_to_hex(&hmac))
    }

    /// Verify HMAC value
    pub fn verify(&self, data: &[u8], hmac: &[u8]) -> Result<bool, CryptoError> {
        let computed = self.compute(data)?;
        if computed.len() != hmac.len() {
            return Ok(false);
        }
        // Constant-time comparison to prevent timing attacks
        Ok(computed.ct_eq(hmac).into())
    }
}

/// Incremental HMAC-SM3 computation state.
///
/// This is the streaming counterpart of [`Sm3Hmac`]: the message is absorbed
/// in parts with [`digest::Update::update`] and the tag is produced by
/// [`digest::FixedOutput::finalize_fixed`]. It implements the RustCrypto
/// `digest` traits, so it can be handed to any PRF-generic API — for
/// example the PBKDF2 implementation of the `pbkdf2` crate:
///
/// ```rust
/// use gm_crypto::sm3::Sm3HmacCtx;
///
/// let mut derived = [0u8; 32];
/// pbkdf2::pbkdf2::<Sm3HmacCtx>(b"password", b"salt", 10_000, &mut derived)
///     .expect("HMAC-SM3 accepts a key of any length");
/// ```
///
/// HMAC keys may be of any length (RFC 2104); keys longer than the SM3 block
/// size are hashed before use.
///
/// # Zeroization
///
/// The `ipad` / `opad` blocks are zeroized when the state is dropped. The
/// inner SM3 state is not, because the upstream `sm3` type does not implement
/// `Zeroize`; it therefore holds key-derived state until it is dropped.
#[derive(Clone)]
pub struct Sm3HmacCtx {
    /// Inner hash state `H(K' ^ ipad || message)`.
    inner: Sm3,
    /// Inner pad `K' ^ ipad`.
    ipad: Zeroizing<[u8; SM3_BLOCK_SIZE]>,
    /// Outer pad `K' ^ opad`.
    opad: Zeroizing<[u8; SM3_BLOCK_SIZE]>,
}

impl Sm3HmacCtx {
    /// Create an HMAC-SM3 state from a key of arbitrary length.
    fn with_key(key: &[u8]) -> Self {
        // RFC 2104: a key longer than the block size is hashed first, a
        // shorter one is zero-padded to the block size.
        let mut key_block = Zeroizing::new([0u8; SM3_BLOCK_SIZE]);
        if key.len() > SM3_BLOCK_SIZE {
            let mut hasher = Sm3::new();
            Digest::update(&mut hasher, key);
            let digest = Digest::finalize(hasher);
            key_block[..digest.len()].copy_from_slice(&digest);
        } else {
            key_block[..key.len()].copy_from_slice(key);
        }

        let mut ipad = Zeroizing::new([0x36u8; SM3_BLOCK_SIZE]);
        let mut opad = Zeroizing::new([0x5Cu8; SM3_BLOCK_SIZE]);
        for i in 0..SM3_BLOCK_SIZE {
            ipad[i] ^= key_block[i];
            opad[i] ^= key_block[i];
        }

        let mut inner = Sm3::new();
        Digest::update(&mut inner, ipad.as_slice());

        Self { inner, ipad, opad }
    }

    /// Compute the HMAC tag of the absorbed message, leaving the state
    /// untouched.
    ///
    /// Shared by the consuming and the resettable finalization paths so that
    /// the tag computation exists only once.
    fn tag(&self) -> Output<Self> {
        // HMAC(K, m) = H(K' ^ opad || H(K' ^ ipad || m))
        let inner_digest = Digest::finalize(self.inner.clone());
        let mut outer = Sm3::new();
        Digest::update(&mut outer, self.opad.as_slice());
        Digest::update(&mut outer, inner_digest.as_slice());
        Digest::finalize(outer)
    }
}

impl digest::Update for Sm3HmacCtx {
    fn update(&mut self, data: &[u8]) {
        Digest::update(&mut self.inner, data);
    }
}

impl digest::FixedOutput for Sm3HmacCtx {
    fn finalize_into(self, out: &mut Output<Self>) {
        // No reset here: the state is consumed together with `self`, so
        // re-absorbing the ipad would be wasted work. This path is taken once
        // per PBKDF2 round, where the PRF is finalized on a clone.
        out.copy_from_slice(self.tag().as_slice());
    }
}

impl digest::FixedOutputReset for Sm3HmacCtx {
    fn finalize_into_reset(&mut self, out: &mut Output<Self>) {
        out.copy_from_slice(self.tag().as_slice());

        digest::Reset::reset(self);
    }
}

impl digest::Reset for Sm3HmacCtx {
    fn reset(&mut self) {
        self.inner = Sm3::new();
        Digest::update(&mut self.inner, self.ipad.as_slice());
    }
}

impl OutputSizeUser for Sm3HmacCtx {
    type OutputSize = U32;
}

impl KeySizeUser for Sm3HmacCtx {
    type KeySize = U64;
}

impl KeyInit for Sm3HmacCtx {
    fn new(key: &Key<Self>) -> Self {
        Self::with_key(key.as_slice())
    }

    /// HMAC keys may be of any length (RFC 2104), so the exact-length check
    /// of the default implementation is deliberately not applied.
    fn new_from_slice(key: &[u8]) -> Result<Self, InvalidLength> {
        Ok(Self::with_key(key))
    }
}

impl MacMarker for Sm3HmacCtx {}

/// Derive a key from a password with PBKDF2 using HMAC-SM3 as the PRF.
///
/// This is the PBKDF2 construction of RFC 8018 §5.2 instantiated with
/// HMAC-SM3 (GM/T 0004-2012 with the RFC 2104 construction).
///
/// # Arguments
///
/// * `password` — the password to derive from; any length is accepted.
/// * `salt` — the salt; its length is not constrained here.
/// * `rounds` — the iteration count; must be at least 1.
/// * `output` — the buffer receiving the derived key. Its length is the
///   derived key length in bytes and must be greater than 0.
///
/// # Errors
///
/// Returns [`CryptoError::Sm3Error`] when `rounds` is 0 or `output` is
/// empty. Any other parameter combination yields a deterministic output.
///
/// # Example
///
/// ```rust
/// use gm_crypto::sm3::pbkdf2_hmac_sm3;
///
/// let mut key = [0u8; 32];
/// pbkdf2_hmac_sm3(b"password", b"salt", 10_000, &mut key)
///     .expect("valid parameters");
/// ```
pub fn pbkdf2_hmac_sm3(
    password: &[u8],
    salt: &[u8],
    rounds: u32,
    output: &mut [u8],
) -> Result<(), CryptoError> {
    if rounds == 0 {
        return Err(CryptoError::Sm3Error(
            "PBKDF2 iteration count must be at least 1".to_string(),
        ));
    }
    if output.is_empty() {
        return Err(CryptoError::Sm3Error(
            "PBKDF2 derived key length must be greater than 0".to_string(),
        ));
    }
    pbkdf2::pbkdf2::<Sm3HmacCtx>(password, salt, rounds, output).map_err(|_| {
        CryptoError::Sm3Error(
            "PBKDF2-HMAC-SM3 failed to initialize the PRF (invalid password or output length)"
                .to_string(),
        )
    })
}
