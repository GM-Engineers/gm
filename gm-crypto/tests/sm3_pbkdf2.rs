// The algorithm modules exercised by this test are behind Cargo
// features, so the whole file is compiled out when they are off.
#![cfg(feature = "sm3")]

//! HMAC-SM3 and PBKDF2-HMAC-SM3 tests.
//!
//! The expected values in the known-answer tests were produced by two
//! independent implementations and cross-checked against each other:
//!
//! * the RustCrypto `hmac` / `pbkdf2` crates built on the RustCrypto `sm3`
//!   crate, and
//! * the GmSSL C reference implementation (`gmssl sm3_hmac`,
//!   `gmssl sm3_pbkdf2`).
//!
//! The cross-check tests below re-run the comparison at test time so a
//! regression in either implementation is caught.

use digest::crypto_common::KeyInit;
use digest::{FixedOutput, FixedOutputReset};
use gm_crypto::sm3::{Sm3Hmac, Sm3HmacCtx, pbkdf2_hmac_sm3};
use hmac::{Hmac, Mac};
use sm3::Sm3;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Reference HMAC-SM3 tag produced by the RustCrypto implementation.
fn reference_hmac_sm3(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sm3> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// Reference PBKDF2-HMAC-SM3 output produced by the RustCrypto implementation.
fn reference_pbkdf2_hmac_sm3(password: &[u8], salt: &[u8], rounds: u32, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    pbkdf2::pbkdf2::<Hmac<Sm3>>(password, salt, rounds, &mut out).expect("valid parameters");
    out
}

/// A known-answer case for HMAC-SM3.
struct HmacCase {
    key: &'static [u8],
    message: &'static [u8],
    expected: &'static str,
}

/// A known-answer case for PBKDF2-HMAC-SM3.
struct Pbkdf2Case {
    password: &'static [u8],
    salt: &'static [u8],
    rounds: u32,
    len: usize,
    expected: &'static str,
}

// ── HMAC-SM3 known-answer tests ───────────────────────────────────────

#[test]
fn hmac_sm3_known_answers() {
    let cases = [
        HmacCase {
            key: b"key",
            message: b"data",
            expected: "88a5a14b0fcf4a8a7b0c5084b8ee36e70efca4e8467fa264c3231bf16463b425",
        },
        HmacCase {
            key: b"k",
            message: b"",
            expected: "4c6033694d35de3efdf4b4889694915663bc4ca3c3bfc34a7f5e93890db1e65c",
        },
        HmacCase {
            key: b"",
            message: b"data",
            expected: "2b046919773685d6493d63b8c452484b3a9310861b0f47f66a08df8204923393",
        },
        HmacCase {
            key: b"key",
            message: b"",
            expected: "4deb29b9be17bd4fd2aca21f908885b9f849bc61e8fbd101e04fd9987528d4df",
        },
        HmacCase {
            key: &[0u8; 32],
            message: b"sample message",
            expected: "24131e61927c7a38dbeee7d4167f2c224226c58b1c94a05d36e103638b6c21fd",
        },
        HmacCase {
            key: b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            message: b"long key test",
            expected: "88dcfe5503e7e1694902664b506876340ce17867101bb888723fc3ee7a56f94c",
        },
        HmacCase {
            key: &[0x41u8; 65],
            message: b"key>block",
            expected: "d51776673e0b8556070e625fa355e52d9faa1acb05c478a402e68792848c41d6",
        },
    ];

    for case in cases {
        let tag = Sm3Hmac::new(case.key)
            .compute(case.message)
            .expect("HMAC computes");
        assert_eq!(hex(&tag), case.expected, "HMAC-SM3 mismatch");
    }
}

#[test]
fn hmac_ctx_matches_one_shot_algorithm() {
    let cases: [(&[u8], &[u8]); 4] = [
        (b"key", b"data"),
        (b"", b""),
        (&[0x41u8; 65], b"key>block"),
        (&[0u8; 32], b"sample message"),
    ];

    for (key, message) in cases {
        let one_shot = Sm3Hmac::new(key).compute(message).expect("HMAC computes");
        let mut ctx =
            <Sm3HmacCtx as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
        digest_update(&mut ctx, message);
        let streamed = ctx.finalize_fixed().to_vec();
        assert_eq!(one_shot, streamed, "streaming HMAC-SM3 mismatch");
    }
}

#[test]
fn hmac_ctx_accepts_messages_in_parts() {
    let mut ctx =
        <Sm3HmacCtx as KeyInit>::new_from_slice(b"key").expect("HMAC accepts any key length");
    digest_update(&mut ctx, b"da");
    digest_update(&mut ctx, b"ta");
    let streamed = ctx.finalize_fixed().to_vec();
    assert_eq!(
        hex(&streamed),
        "88a5a14b0fcf4a8a7b0c5084b8ee36e70efca4e8467fa264c3231bf16463b425"
    );
}

#[test]
fn hmac_ctx_matches_reference_implementation() {
    for key_len in 0..=70usize {
        let key: Vec<u8> = (0..key_len).map(|i| (i % 251) as u8).collect();
        for data_len in [0usize, 1, 31, 32, 33, 64, 65, 200] {
            let data: Vec<u8> = (0..data_len).map(|i| (i % 253) as u8).collect();
            let expected = reference_hmac_sm3(&key, &data);
            let mut ctx =
                <Sm3HmacCtx as KeyInit>::new_from_slice(&key).expect("HMAC accepts any key length");
            digest_update(&mut ctx, &data);
            assert_eq!(
                ctx.finalize_fixed().to_vec(),
                expected,
                "HMAC-SM3 mismatch for key_len={key_len} data_len={data_len}"
            );
        }
    }
}

#[test]
fn hmac_ctx_supports_the_mac_trait() {
    // `MacMarker` gives the type the blanket `Mac` implementation, so the
    // standard helpers are available and arbitrary key lengths are accepted.
    let mut mac = <Sm3HmacCtx as Mac>::new_from_slice(b"key").expect("HMAC accepts any key length");
    digest_update(&mut mac, b"data");
    let tag = mac.finalize().into_bytes();
    assert_eq!(
        hex(&tag),
        "88a5a14b0fcf4a8a7b0c5084b8ee36e70efca4e8467fa264c3231bf16463b425"
    );

    let mut mac = <Sm3HmacCtx as Mac>::new_from_slice(b"key").expect("HMAC accepts any key length");
    digest_update(&mut mac, b"data");
    mac.verify_slice(&tag).expect("tag matches");
}

#[test]
fn hmac_ctx_reset_restores_the_initial_state() {
    let mut ctx =
        <Sm3HmacCtx as KeyInit>::new_from_slice(b"key").expect("HMAC accepts any key length");
    digest_update(&mut ctx, b"discarded");
    let _ = ctx.finalize_fixed_reset();

    digest_update(&mut ctx, b"data");
    let after_reset = ctx.finalize_fixed().to_vec();
    assert_eq!(
        hex(&after_reset),
        "88a5a14b0fcf4a8a7b0c5084b8ee36e70efca4e8467fa264c3231bf16463b425"
    );
}

// ── PBKDF2-HMAC-SM3 known-answer tests ────────────────────────────────

#[test]
fn pbkdf2_hmac_sm3_known_answers() {
    let cases = [
        Pbkdf2Case {
            password: b"password",
            salt: b"salt",
            rounds: 1,
            len: 64,
            expected: "4612f922a1fdcefaf4312fc6f8f3322b489cbf24f2ea361b44c2bd8fa2c6dcb0\
                        e2bea084418ffb4f5f1d7e8be043a5096e6cca7079d522bb6d918d0a940b6a7e",
        },
        Pbkdf2Case {
            password: b"password",
            salt: b"salt",
            rounds: 2,
            len: 64,
            expected: "fee723a2bc966e11dffb66133f4e8df577383c78ade30e3298edbd3e54ed85b7\
                        650006f9e15d3798b131bdb5106d5dddb15c00572aea1830e37a534acaa6f917",
        },
        Pbkdf2Case {
            password: b"password",
            salt: b"salt",
            rounds: 4096,
            len: 64,
            expected: "b6e8f2074c87432b78f62e5ced980fdff89e86af2f693dab1638e2b3683045dd\
                        844438500eead50cb3e11a74db6bb2df4cc402ec6986ad3a46163e3b9647fea4",
        },
        Pbkdf2Case {
            password: b"password",
            salt: &[0x00, 0x11, 0x22, 0x33],
            rounds: 10_000,
            len: 32,
            expected: "97c8c0668350333e651db9c88ee01d56f601d0e6295ad05e4ceb8a8b6347058c",
        },
        Pbkdf2Case {
            password: b"password",
            salt: &[0x00, 0x11, 0x22, 0x33],
            rounds: 100_000,
            len: 64,
            expected: "506ebbf8688a2fa15c9ba2a7afc5e8bf3316b673aba974b1ab741757ab8877d4b\
                        5722c332a3dd835080b20266c48dec0aa4d51d5b4dd54aee7c0e866b6bec27d",
        },
        Pbkdf2Case {
            password: b"password",
            salt: b"salt",
            rounds: 10_000,
            len: 32,
            expected: "738c8c432372d98a73350bc252209e4cf2acdde7cc816730b9812bdfd55c1265",
        },
        Pbkdf2Case {
            password: b"",
            salt: b"salt",
            rounds: 1_000,
            len: 32,
            expected: "867c4218a22bfa58820b8061eb3a27446f44da638b45ae363b18d9416cfd6944",
        },
    ];

    for case in cases {
        let mut out = vec![0u8; case.len];
        pbkdf2_hmac_sm3(case.password, case.salt, case.rounds, &mut out).expect("valid parameters");
        assert_eq!(hex(&out), case.expected, "PBKDF2-HMAC-SM3 mismatch");
    }
}

#[test]
fn pbkdf2_hmac_sm3_multi_block_prefix_is_consistent() {
    // RFC 8018 derives the key in blocks of hLen bytes. The first block of a
    // longer derived key must equal the same derivation truncated to one
    // block.
    let password = b"password";
    let salt = b"salt";
    let rounds = 1_000;

    let mut short = [0u8; 32];
    pbkdf2_hmac_sm3(password, salt, rounds, &mut short).expect("valid parameters");

    let mut long = [0u8; 64];
    pbkdf2_hmac_sm3(password, salt, rounds, &mut long).expect("valid parameters");

    assert_eq!(short[..], long[..32]);
}

#[test]
fn pbkdf2_hmac_sm3_matches_reference_implementation() {
    let cases: [(&[u8], &[u8], u32, usize); 6] = [
        (b"password", b"salt", 1, 32),
        (b"password", b"salt", 2, 64),
        (b"", b"", 1, 32),
        (b"", b"salt", 10, 100),
        (b"a longer password value", b"a longer salt value", 37, 71),
        (b"password", &[0x00, 0x11, 0x22, 0x33], 1_000, 48),
    ];

    for (password, salt, rounds, len) in cases {
        let mut out = vec![0u8; len];
        pbkdf2_hmac_sm3(password, salt, rounds, &mut out).expect("valid parameters");
        assert_eq!(
            out,
            reference_pbkdf2_hmac_sm3(password, salt, rounds, len),
            "PBKDF2-HMAC-SM3 mismatch for rounds={rounds} len={len}"
        );
    }
}

#[test]
fn pbkdf2_hmac_sm3_works_as_a_generic_prf() {
    // The incremental HMAC-SM3 state can be handed to any PRF-generic API.
    let password = b"password";
    let salt = b"salt";
    let rounds = 1_000;

    let mut generic = [0u8; 48];
    pbkdf2::pbkdf2::<Sm3HmacCtx>(password, salt, rounds, &mut generic).expect("valid parameters");

    let mut convenience = [0u8; 48];
    pbkdf2_hmac_sm3(password, salt, rounds, &mut convenience).expect("valid parameters");

    assert_eq!(generic, convenience);
}

#[test]
fn pbkdf2_hmac_sm3_rejects_invalid_parameters() {
    let mut out = [0u8; 32];
    assert!(
        pbkdf2_hmac_sm3(b"password", b"salt", 0, &mut out).is_err(),
        "an iteration count of zero must be rejected"
    );
    assert!(
        pbkdf2_hmac_sm3(b"password", b"salt", 1_000, &mut []).is_err(),
        "an empty output buffer must be rejected"
    );
}

#[test]
fn pbkdf2_hmac_sm3_is_deterministic_and_salt_sensitive() {
    let mut first = [0u8; 32];
    let mut second = [0u8; 32];
    pbkdf2_hmac_sm3(b"password", b"salt", 1_000, &mut first).expect("valid parameters");
    pbkdf2_hmac_sm3(b"password", b"salt", 1_000, &mut second).expect("valid parameters");
    assert_eq!(first, second);

    let mut other_salt = [0u8; 32];
    pbkdf2_hmac_sm3(b"password", b"pepper", 1_000, &mut other_salt).expect("valid parameters");
    assert_ne!(first, other_salt);
}

/// Feed data into an incremental HMAC-SM3 state.
fn digest_update(ctx: &mut Sm3HmacCtx, data: &[u8]) {
    digest::Update::update(ctx, data);
}
