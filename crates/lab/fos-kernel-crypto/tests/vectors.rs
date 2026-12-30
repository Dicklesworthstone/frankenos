//! Published known-answer vector and negative-control tests for `fos-kernel-crypto` (GOV.06 G1).
#![forbid(unsafe_code)]

use fos_kernel_crypto::blake3::{self, Hasher};
use fos_kernel_crypto::chacha20poly1305::{self, AeadError};
use fos_kernel_crypto::crash_seal::{
    self, CrashSealError, PrearmedCrashSlot, PrearmedCrashSpec, SlotState, envelope_len,
    open_envelope, verify_outer_envelope,
};
use fos_kernel_crypto::csprng::{
    AT_RANDOM_LEN, BootCsprng, CsprngError, MAX_SINGLE_CALL_BYTES, derive_boot_csprng_seed,
    getrandom_checked, take_handoff_seed,
};
use fos_kernel_crypto::ed25519::{self, VerifyError};
use fos_kernel_crypto::hpke::{self, HpkeError};
use fos_kernel_crypto::sha256::{self, HkdfError, Sha256};
use fos_kernel_crypto::sha512::sha512;
use fos_kernel_crypto::swap_aead::{MAX_WRITE_GEN, SwapBootKey, SwapDescriptor, SwapError};
use fos_kernel_crypto::x25519::{self, X25519Error};

fn decode_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn blake3_official_published_vectors_and_streaming_equivalence() {
    // Official BLAKE3 test vectors (input[i] = i % 251), independently cross-verified
    // against b3sum 1.8.7 across single-block, multi-block, chunk-boundary, and multi-chunk trees.
    let cases: &[(usize, &str)] = &[
        (
            0,
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        ),
        (
            1,
            "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
        ),
        (
            2,
            "7b7015bb92cf0b318037702a6cdd81dee41224f734684c2c122cd6359cb1ee63",
        ),
        (
            3,
            "e1be4d7a8ab5560aa4199eea339849ba8e293d55ca0a81006726d184519e647f",
        ),
        (
            63,
            "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b",
        ),
        (
            64,
            "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
        ),
        (
            65,
            "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee",
        ),
        (
            1024,
            "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
        ),
        (
            1025,
            "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
        ),
        (
            2048,
            "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
        ),
        (
            2049,
            "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030",
        ),
        (
            4096,
            "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969",
        ),
        (
            8192,
            "aae792484c8efe4f19e2ca7d371d8c467ffb10748d8a5a1ae579948f718a2a63",
        ),
        (
            65536,
            "68d647e619a930e7b1082f74f334b0c65a315725569bdc123f0ee11881717bfe",
        ),
    ];

    for &(len, expected) in cases {
        let input: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let got = encode_hex(&blake3::hash(&input));
        assert_eq!(got, expected, "BLAKE3 mismatch for len={len}");

        // Streaming chunked update must match one-shot bit-for-bit.
        let mut h = Hasher::new();
        for piece in input.chunks(37) {
            h.update(piece);
        }
        assert_eq!(
            encode_hex(&h.finalize()),
            expected,
            "BLAKE3 streaming mismatch for len={len}"
        );

        // Negative control: flipping a single bit in non-empty input must alter digest.
        if !input.is_empty() {
            let mut mutated = input.clone();
            mutated[len / 2] ^= 0x01;
            assert_ne!(
                encode_hex(&blake3::hash(&mutated)),
                expected,
                "BLAKE3 failed to reject mutated byte for len={len}"
            );
        }
    }

    // Official BLAKE3 derive-key mode vectors.
    let ctx = "BLAKE3 2019-12-27 16:29:52 test vectors context";
    let derive_cases: &[(usize, &str)] = &[
        (
            0,
            "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d",
        ),
        (
            64,
            "a5c4a7053fa86b64746d4bb688d06ad1f02a18fce9afd3e818fefaa7126bf73e",
        ),
        (
            1025,
            "effaa245f065fbf82ac186839a249707c3bddf6d3fdda22d1b95a3c970379bcb",
        ),
    ];
    for &(len, expected) in derive_cases {
        let input: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        assert_eq!(
            encode_hex(&blake3::derive_key(ctx, &input)),
            expected,
            "BLAKE3 derive_key mismatch for len={len}"
        );
    }
}

#[test]
fn sha512_fips_180_4_published_vectors() {
    assert_eq!(
        encode_hex(&sha512(b"")),
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
    );
    assert_eq!(
        encode_hex(&sha512(b"abc")),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );
    assert_eq!(
        encode_hex(&sha512(
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
        )),
        "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
    );
}

#[test]
fn ed25519_rfc8032_published_vectors_and_bad_signature_negative_controls() {
    // RFC 8032 Section 7.1 official test vectors (cross-verified with OpenSSL 4.1.0).
    let vectors: &[(&str, &str, &str, &str)] = &[
        (
            "TEST1_empty",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "TEST2_1byte",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "TEST3_2byte",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
             18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
        (
            "TEST_SHA_abc",
            "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589\
             09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",
        ),
    ];

    for &(name, pk_hex, msg_hex, sig_hex) in vectors {
        let pk: [u8; 32] = decode_hex(pk_hex).try_into().unwrap();
        let msg = decode_hex(msg_hex);
        let sig: [u8; 64] = decode_hex(&sig_hex.replace(' ', "")).try_into().unwrap();
        assert_eq!(
            ed25519::verify(&pk, &msg, &sig),
            Ok(()),
            "RFC 8032 vector {name} failed"
        );

        // Negative control 1: flip one bit in signature scalar S.
        let mut bad_s = sig;
        bad_s[40] ^= 0x01;
        assert_eq!(
            ed25519::verify(&pk, &msg, &bad_s),
            Err(VerifyError::SignatureMismatch),
            "{name}: mutated signature S must fail"
        );

        // Negative control 2: mutate message.
        let mut bad_msg = msg.clone();
        bad_msg.push(0x42);
        assert_eq!(
            ed25519::verify(&pk, &bad_msg, &sig),
            Err(VerifyError::SignatureMismatch),
            "{name}: mutated message must fail"
        );
    }

    // Negative control 3: non-canonical scalar S == L (malleability rejection).
    let pk1: [u8; 32] = decode_hex(vectors[0].1).try_into().unwrap();
    let mut non_canon_s: [u8; 64] = decode_hex(&vectors[0].3.replace(' ', ""))
        .try_into()
        .unwrap();
    let l_bytes: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    non_canon_s[32..].copy_from_slice(&l_bytes);
    assert_eq!(
        ed25519::verify(&pk1, b"", &non_canon_s),
        Err(VerifyError::NonCanonicalScalar)
    );

    // Negative control 4: non-canonical y == p in public key must be rejected.
    let non_canon_pk: [u8; 32] = [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ];
    let sig1: [u8; 64] = decode_hex(&vectors[0].3.replace(' ', ""))
        .try_into()
        .unwrap();
    assert_eq!(
        ed25519::verify(&non_canon_pk, b"", &sig1),
        Err(VerifyError::InvalidPublicKey)
    );

    // Negative control 5: invalid/non-canonical R encoding (negative zero y = 1, sign = 1).
    let mut neg_zero_r = sig1;
    neg_zero_r[..32].fill(0);
    neg_zero_r[0] = 1;
    neg_zero_r[31] = 0x80;
    assert_eq!(
        ed25519::verify(&pk1, b"", &neg_zero_r),
        Err(VerifyError::InvalidSignaturePoint)
    );

    // Negative control 6: all 8 small-order torsion points in E[8] must be rejected
    // both as public key A and as signature point R (blocks universal forgery where
    // pk = identity, R = identity, S = 0 satisfies [S]B == R + [k]A for any message).
    let small_order_points: &[&str] = &[
        // Order 1: identity (0, 1)
        "0100000000000000000000000000000000000000000000000000000000000000",
        // Order 2: (0, -1)
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        // Order 4: (+sqrt(-1), 0) and (-sqrt(-1), 0)
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        // Order 8: all four canonical order-8 points
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    ];
    for hex_pt in small_order_points {
        let pt: [u8; 32] = decode_hex(hex_pt).try_into().unwrap();
        let mut forged_sig = [0u8; 64];
        forged_sig[..32].copy_from_slice(&pt);
        // S = 0 with pk = R = torsion point must never verify.
        assert_eq!(
            ed25519::verify(&pt, b"arbitrary forged message", &forged_sig),
            Err(VerifyError::InvalidPublicKey),
            "small-order public key {hex_pt} must be rejected"
        );
        // Small-order R with a valid prime-order public key must also be rejected.
        assert_eq!(
            ed25519::verify(&pk1, b"arbitrary forged message", &forged_sig),
            Err(VerifyError::InvalidSignaturePoint),
            "small-order signature point R {hex_pt} must be rejected"
        );
    }
}

#[test]
fn sha256_hmac_hkdf_published_vectors_and_controls() {
    // FIPS 180-4 SHA-256 published vectors (cross-verified against OpenSSL 4.1.0).
    assert_eq!(
        encode_hex(&sha256::sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        encode_hex(&sha256::sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let two_block = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    assert_eq!(
        encode_hex(&sha256::sha256(two_block)),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    // Streaming chunked update must match one-shot bit-for-bit.
    let mut streaming = Sha256::new();
    for piece in two_block.chunks(7) {
        streaming.update(piece);
    }
    assert_eq!(
        encode_hex(&streaming.finalize()),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );

    // RFC 5869 HKDF-SHA256 Test Case 1.
    let ikm = [0x0bu8; 22];
    let salt1 = decode_hex("000102030405060708090a0b0c");
    let info1 = decode_hex("f0f1f2f3f4f5f6f7f8f9");
    let prk1 = sha256::hkdf_extract(&salt1, &ikm);
    assert_eq!(
        encode_hex(&prk1),
        "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
    );
    let mut okm1 = [0u8; 42];
    sha256::hkdf_expand(&prk1, &info1, &mut okm1).unwrap();
    assert_eq!(
        encode_hex(&okm1),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    );

    // RFC 5869 HKDF-SHA256 Test Case 3 (empty salt, empty info).
    let prk3 = sha256::hkdf_extract(b"", &ikm);
    assert_eq!(
        encode_hex(&prk3),
        "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"
    );
    let mut okm3 = [0u8; 42];
    sha256::hkdf_expand(&prk3, b"", &mut okm3).unwrap();
    assert_eq!(
        encode_hex(&okm3),
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
    );

    // Negative control: HKDF-Expand rejects > 255 * 32 output bytes.
    let mut too_long = vec![0u8; 255 * 32 + 1];
    assert_eq!(
        sha256::hkdf_expand(&prk1, b"", &mut too_long),
        Err(HkdfError::OutputTooLong)
    );
}

#[test]
fn chacha20_poly1305_rfc8439_published_vectors_and_negative_controls() {
    // RFC 8439 §2.8.2 AEAD_CHACHA20_POLY1305 official test vector (cross-verified with OpenSSL 4.1.0).
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let key: [u8; 32] =
        decode_hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
            .try_into()
            .unwrap();
    let nonce: [u8; 12] = decode_hex("070000004041424344454647").try_into().unwrap();
    let aad = decode_hex("50515253c0c1c2c3c4c5c6c7");
    let expected_ct = decode_hex(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
         3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
         92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
         3ff4def08e4b7a9de576d26586cec64b6116",
    );
    let expected_tag: [u8; 16] = decode_hex("1ae10b594f09e26a7e902ecbd0600691")
        .try_into()
        .unwrap();

    // Multi-slice AAD must match single-slice AAD identically.
    let mut buf = pt.to_vec();
    let tag = chacha20poly1305::seal_in_place(&key, &nonce, &[&aad[..5], &aad[5..]], &mut buf)
        .expect("RFC 8439 seal");
    assert_eq!(buf, expected_ct);
    assert_eq!(tag, expected_tag);

    chacha20poly1305::open_in_place(&key, &nonce, &[&aad], &mut buf, &tag).expect("RFC 8439 open");
    assert_eq!(buf, pt);

    // Negative control 1: flipped tag bit fails and wipes output buffer.
    let mut bad_tag = tag;
    bad_tag[15] ^= 0x01;
    let mut ct_copy = expected_ct.clone();
    assert_eq!(
        chacha20poly1305::open_in_place(&key, &nonce, &[&aad], &mut ct_copy, &bad_tag),
        Err(AeadError::AuthenticationFailed)
    );
    assert!(
        ct_copy.iter().all(|&b| b == 0),
        "failed AEAD open must wipe buffer"
    );

    // Negative control 2: flipped ciphertext bit fails and wipes buffer.
    let mut bad_ct = expected_ct.clone();
    bad_ct[17] ^= 0x80;
    assert_eq!(
        chacha20poly1305::open_in_place(&key, &nonce, &[&aad], &mut bad_ct, &tag),
        Err(AeadError::AuthenticationFailed)
    );
    assert!(bad_ct.iter().all(|&b| b == 0));

    // Negative control 3: mutated AAD fails and wipes buffer.
    let mut bad_aad = aad.clone();
    bad_aad[0] ^= 0x01;
    let mut ct_copy2 = expected_ct.clone();
    assert_eq!(
        chacha20poly1305::open_in_place(&key, &nonce, &[&bad_aad], &mut ct_copy2, &tag),
        Err(AeadError::AuthenticationFailed)
    );
    assert!(ct_copy2.iter().all(|&b| b == 0));

    // Negative control 4: wrong nonce fails and wipes buffer.
    let mut bad_nonce = nonce;
    bad_nonce[0] ^= 0x01;
    let mut ct_copy3 = expected_ct;
    assert_eq!(
        chacha20poly1305::open_in_place(&key, &bad_nonce, &[&aad], &mut ct_copy3, &tag),
        Err(AeadError::AuthenticationFailed)
    );
    assert!(ct_copy3.iter().all(|&b| b == 0));

    verify_fos_4954o_boot_csprng_controls();
}

fn verify_fos_4954o_boot_csprng_controls() {
    // 1. Missing seed is refused with a typed error (never falls back to predictable bytes).
    assert!(matches!(
        BootCsprng::from_boot_seed(None),
        Err(CsprngError::NoEntropySeed)
    ));
    let mut empty_handoff: Option<[u8; 32]> = None;
    assert!(matches!(
        BootCsprng::from_handoff(&mut empty_handoff),
        Err(CsprngError::NoEntropySeed)
    ));
    let mut scratch = [0xAAu8; 32];
    assert_eq!(
        getrandom_checked(None, &mut scratch),
        Err(CsprngError::NoEntropySeed)
    );
    assert_eq!(
        scratch, [0u8; 32],
        "missing seed must wipe output buffer and never leave predictable bytes"
    );

    // 2. Domain separation + handoff consumption wipes the handoff slot and forbids reuse.
    let entropy_boot_1 = [0x11u8; 32];
    let entropy_boot_2 = [0x22u8; 32];
    let seed_a = derive_boot_csprng_seed(&entropy_boot_1, b"nucleus.getrandom");
    let seed_other_purpose = derive_boot_csprng_seed(&entropy_boot_1, b"swap.aead");
    assert_ne!(
        seed_a, seed_other_purpose,
        "boot CSPRNG seed must be separated by purpose from other entropy uses"
    );
    let mut handoff_slot = Some(seed_a);
    let taken = take_handoff_seed(&mut handoff_slot).expect("first take succeeds");
    assert_eq!(taken, seed_a);
    assert_eq!(handoff_slot, None, "handoff slot must be cleared on take");
    assert_eq!(
        take_handoff_seed(&mut handoff_slot),
        Err(CsprngError::NoEntropySeed),
        "second take from cleared handoff must fail closed"
    );

    // 3. Same seed gives identical deterministic streams (simulator / host reproducibility).
    let mut boot1_copy_a = BootCsprng::from_boot_seed(Some(seed_a)).expect("boot1 a");
    let mut boot1_copy_b = BootCsprng::from_boot_seed(Some(seed_a)).expect("boot1 b");
    let mut proc1_a = boot1_copy_a.spawn_process_rng(1, b"linux");
    let mut proc1_b = boot1_copy_b.spawn_process_rng(1, b"linux");
    let at_rand_a = proc1_a.fill_at_random();
    let at_rand_b = proc1_b.fill_at_random();
    assert_eq!(at_rand_a, at_rand_b);
    assert_eq!(at_rand_a.len(), AT_RANDOM_LEN);
    assert_ne!(at_rand_a, [0u8; AT_RANDOM_LEN]);
    let mut stream_a = [0u8; 96];
    let mut stream_b = [0u8; 96];
    assert_eq!(getrandom_checked(Some(&mut proc1_a), &mut stream_a), Ok(96));
    assert_eq!(getrandom_checked(Some(&mut proc1_b), &mut stream_b), Ok(96));
    assert_eq!(stream_a, stream_b);
    assert_ne!(&stream_a[..AT_RANDOM_LEN], &at_rand_a[..]);

    // 4. Two different boot seeds produce distinct AT_RANDOM and getrandom streams.
    let seed_b = derive_boot_csprng_seed(&entropy_boot_2, b"nucleus.getrandom");
    let mut boot2 = BootCsprng::from_boot_seed(Some(seed_b)).expect("boot2");
    let mut proc_boot2 = boot2.spawn_process_rng(1, b"linux");
    assert_ne!(proc_boot2.fill_at_random(), at_rand_a);
    let mut stream_boot2 = [0u8; 96];
    assert_eq!(
        getrandom_checked(Some(&mut proc_boot2), &mut stream_boot2),
        Ok(96)
    );
    assert_ne!(stream_boot2, stream_a);

    // 5. Two instances within the SAME boot (even with the same PID!) produce distinct streams.
    let mut proc2_same_boot = boot1_copy_a.spawn_process_rng(1, b"linux");
    assert_ne!(proc2_same_boot.fill_at_random(), at_rand_a);
    let mut stream_inst2 = [0u8; 96];
    assert_eq!(
        getrandom_checked(Some(&mut proc2_same_boot), &mut stream_inst2),
        Ok(96)
    );
    assert_ne!(stream_inst2, stream_a);

    // 6. Fast-key-erasure ratchet advances on every call and never repeats prior output.
    let mut out_call_1 = [0u8; 32];
    let mut out_call_2 = [0u8; 32];
    let r_before = proc1_a.ratchet_count();
    proc1_a.fill_bytes(&mut out_call_1).expect("call 1");
    assert_eq!(proc1_a.ratchet_count(), r_before + 1);
    proc1_a.fill_bytes(&mut out_call_2).expect("call 2");
    assert_eq!(proc1_a.ratchet_count(), r_before + 2);
    assert_ne!(out_call_1, out_call_2);
    assert_ne!(out_call_1, [0u8; 32]);

    // 7. Oversized single-call request rejected cleanly without advancing ratchet or poisoning RNG.
    let mut empty = [];
    let r_empty_before = proc1_a.ratchet_count();
    assert_eq!(getrandom_checked(Some(&mut proc1_a), &mut empty), Ok(0));
    assert_eq!(proc1_a.ratchet_count(), r_empty_before);
    assert_eq!(MAX_SINGLE_CALL_BYTES, 64 * 1024 * 1024);

    let mut oversized = vec![0xAAu8; MAX_SINGLE_CALL_BYTES + 1];
    let r_oversized_before = proc1_a.ratchet_count();
    assert_eq!(
        getrandom_checked(Some(&mut proc1_a), &mut oversized),
        Err(CsprngError::RequestTooLarge),
        "getrandom_checked must reject requests exceeding MAX_SINGLE_CALL_BYTES"
    );
    assert_eq!(
        proc1_a.fill_bytes(&mut oversized),
        Err(CsprngError::RequestTooLarge),
        "fill_bytes must reject requests exceeding MAX_SINGLE_CALL_BYTES"
    );
    assert_eq!(
        proc1_a.ratchet_count(),
        r_oversized_before,
        "oversized rejection must not advance the fast-key-erasure ratchet"
    );
    assert_eq!(oversized[0], 0xAA);
    assert_eq!(oversized[MAX_SINGLE_CALL_BYTES], 0xAA);
    drop(oversized);
    let mut post_oversized = [0u8; 32];
    assert_eq!(
        getrandom_checked(Some(&mut proc1_a), &mut post_oversized),
        Ok(32)
    );
    assert_eq!(proc1_a.ratchet_count(), r_oversized_before + 1);
    assert_ne!(post_oversized, [0u8; 32]);
}

#[test]
fn x25519_rfc7748_published_vectors_and_low_order_rejection() {
    // RFC 7748 §6.1 Alice & Bob Diffie-Hellman (cross-verified with OpenSSL 4.1.0).
    let a_sk: [u8; 32] =
        decode_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
            .try_into()
            .unwrap();
    let b_sk: [u8; 32] =
        decode_hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
            .try_into()
            .unwrap();
    let a_pk = x25519::public_key(&a_sk);
    let b_pk = x25519::public_key(&b_sk);
    assert_eq!(
        encode_hex(&a_pk),
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    );
    assert_eq!(
        encode_hex(&b_pk),
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
    );
    let ss_ab = x25519::diffie_hellman(&a_sk, &b_pk).unwrap();
    let ss_ba = x25519::diffie_hellman(&b_sk, &a_pk).unwrap();
    assert_eq!(ss_ab, ss_ba);
    assert_eq!(
        encode_hex(&ss_ab),
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    );

    // RFC 7748 §5: bit 255 of u-coordinate must be masked out.
    let mut b_pk_hi = b_pk;
    b_pk_hi[31] |= 0x80;
    assert_eq!(x25519::diffie_hellman(&a_sk, &b_pk_hi).unwrap(), ss_ab);

    // RFC 7748 §5.2 iterated test vector (k = u = 9, 1 and 1000 iterations).
    let mut k = x25519::BASEPOINT;
    let mut u = x25519::BASEPOINT;
    for iter in 1..=1000 {
        let next = x25519::x25519_raw(&k, &u);
        u = k;
        k = next;
        if iter == 1 {
            assert_eq!(
                encode_hex(&k),
                "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"
            );
        }
    }
    assert_eq!(
        encode_hex(&k),
        "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"
    );

    // Negative controls: low-order curve points must be rejected with LowOrderPoint.
    let low_order_points: &[&str] = &[
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];
    for hex_pt in low_order_points {
        let pt: [u8; 32] = decode_hex(hex_pt).try_into().unwrap();
        assert_eq!(
            x25519::diffie_hellman(&a_sk, &pt),
            Err(X25519Error::LowOrderPoint),
            "low-order point {hex_pt} must be rejected"
        );
    }
}

#[test]
fn hpke_rfc9180_appendix_a21_base_mode_vectors_and_controls() {
    // RFC 9180 Appendix A.2.1: DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / ChaCha20Poly1305
    // Cross-verified end-to-end against OpenSSL 4.1.0 native OSSL_HPKE.
    let ikm_e = decode_hex("909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b");
    let sk_r: [u8; 32] =
        decode_hex("8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb")
            .try_into()
            .unwrap();
    let pk_r: [u8; 32] =
        decode_hex("4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a")
            .try_into()
            .unwrap();
    let info = b"Ode on a Grecian Urn";
    let pt = b"Beauty is truth, truth beauty";

    assert_eq!(x25519::public_key(&sk_r), pk_r);
    let (enc, mut sender) = hpke::setup_base_sender_deterministic(&pk_r, info, &ikm_e).unwrap();
    assert_eq!(
        encode_hex(&enc),
        "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a"
    );
    let mut receiver = hpke::setup_base_receiver(&enc, &sk_r, info).unwrap();

    // seq=0
    let mut buf0 = pt.to_vec();
    let tag0 = sender.seal_in_place(&[b"Count-0"], &mut buf0).unwrap();
    let mut ct0 = buf0.clone();
    ct0.extend_from_slice(&tag0);
    assert_eq!(
        encode_hex(&ct0),
        "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28"
    );

    // Failed Open with wrong AAD must NOT advance receiver seq and must wipe buffer.
    let mut bad_open = buf0.clone();
    assert_eq!(
        receiver.open_in_place(&[b"Wrong-AAD"], &mut bad_open, &tag0),
        Err(HpkeError::AuthenticationFailed)
    );
    assert!(bad_open.iter().all(|&b| b == 0));
    assert_eq!(receiver.seq(), 0);

    // Valid Open at seq=0 advances receiver seq to 1.
    receiver
        .open_in_place(&[b"Count-0"], &mut buf0, &tag0)
        .unwrap();
    assert_eq!(buf0, pt);
    assert_eq!(receiver.seq(), 1);

    // seq=1
    let mut buf1 = pt.to_vec();
    let tag1 = sender.seal_in_place(&[b"Count-1"], &mut buf1).unwrap();
    let mut ct1 = buf1.clone();
    ct1.extend_from_slice(&tag1);
    assert_eq!(
        encode_hex(&ct1),
        "6b53c051e4199c518de79594e1c4ab18b96f081549d45ce015be002090bb119e85285337cc95ba5f59992dc98c"
    );
    receiver
        .open_in_place(&[b"Count-1"], &mut buf1, &tag1)
        .unwrap();
    assert_eq!(buf1, pt);
    assert_eq!(sender.seq(), 2);
    assert_eq!(receiver.seq(), 2);

    // Export("TestContext", 32) cross-verified against OpenSSL 4.1.0 OSSL_HPKE_export.
    let mut exp_s = [0u8; 32];
    let mut exp_r = [0u8; 32];
    sender.export_into(b"TestContext", &mut exp_s).unwrap();
    receiver.export_into(b"TestContext", &mut exp_r).unwrap();
    assert_eq!(exp_s, exp_r);
    assert_eq!(
        encode_hex(&exp_s),
        "5acb09211139c43b3090489a9da433e8a30ee7188ba8b0a9a1ccf0c229283e53"
    );

    // RFC 9180 §7.1.3 requires `ikm.len() >= N_SK` (32 bytes).
    assert!(matches!(
        hpke::derive_key_pair(&[]),
        Err(HpkeError::InsufficientKeyMaterial)
    ));
    assert!(matches!(
        hpke::setup_base_sender_deterministic(&pk_r, info, &[0x11u8; 31]),
        Err(HpkeError::InsufficientKeyMaterial)
    ));

    // Low-order recipient key / encapsulation rejected.
    let zero_pk = [0u8; 32];
    assert!(matches!(
        hpke::setup_base_sender_deterministic(&zero_pk, info, &ikm_e),
        Err(HpkeError::LowOrderPeerKey)
    ));
    assert!(matches!(
        hpke::setup_base_receiver(&zero_pk, &sk_r, info),
        Err(HpkeError::LowOrderPeerKey)
    ));

    // Wiped context refuses further operations.
    sender.wipe();
    assert!(sender.is_wiped());
    let mut dummy = [1u8; 8];
    assert_eq!(
        sender.seal_in_place(&[], &mut dummy),
        Err(HpkeError::ContextWiped)
    );
}

#[test]
fn swap_aead_plan_19_6_roundtrip_and_hostile_block_service_controls() {
    let mut key = SwapBootKey::new([0x33u8; 32], 17).unwrap();
    let page: Vec<u8> = (0..4096usize).map(|i| ((i * 31 + 7) % 251) as u8).collect();
    let desc = SwapDescriptor {
        slot_id: 42,
        vmo_id: 9001,
        vmo_incarnation: 5,
        page_offset: 8192,
        label_epoch: 12,
        codec: 1,
        raw_len: 4096,
        encoded_len: 4096,
    };

    let mut scratch1 = page.clone();
    let rec1 = key.seal_in_place(&desc, &mut scratch1).unwrap();
    assert_ne!(scratch1, page);

    // Retry of the exact same descriptor allocates a strictly new 96-bit write generation/nonce.
    let mut scratch2 = page.clone();
    let rec2 = key.seal_in_place(&desc, &mut scratch2).unwrap();
    assert_ne!(rec1.write_gen, rec2.write_gen);
    assert_ne!(scratch1, scratch2);

    // Valid decrypt succeeds.
    let mut decrypted = scratch1.clone();
    key.open_in_place(&rec1, &mut decrypted).unwrap();
    assert_eq!(decrypted, page);

    // Hostile block service controls (Plan §19.6 STO.13):
    // 1. Slot swap across zones/slots.
    let mut swapped_slot = rec1;
    swapped_slot.slot_id += 1;
    let mut s = scratch1.clone();
    assert_eq!(
        key.open_in_place(&swapped_slot, &mut s),
        Err(SwapError::IntegrityFault)
    );
    assert!(s.iter().all(|&b| b == 0));

    // 2. Old image replayed into newer generation's metadata.
    let mut s_replay = scratch1.clone();
    assert_eq!(
        key.open_in_place(&rec2, &mut s_replay),
        Err(SwapError::IntegrityFault)
    );
    assert!(s_replay.iter().all(|&b| b == 0));

    // 3. Mutated VMO identity, incarnation, page offset, label epoch, codec, or raw_len.
    let mut bad_meta_cases = [rec1; 6];
    bad_meta_cases[0].vmo_id += 1;
    bad_meta_cases[1].vmo_incarnation += 1;
    bad_meta_cases[2].page_offset += 4096;
    bad_meta_cases[3].label_epoch += 1;
    bad_meta_cases[4].codec += 1;
    bad_meta_cases[5].raw_len += 1;
    for bad in bad_meta_cases {
        let mut buf = scratch1.clone();
        assert_eq!(
            key.open_in_place(&bad, &mut buf),
            Err(SwapError::IntegrityFault)
        );
        assert!(buf.iter().all(|&b| b == 0));
    }

    // 4. Reboot invalidates inherited swap identities.
    let rebooted_key = SwapBootKey::new([0x77u8; 32], 18).unwrap();
    let mut s_reboot = scratch1.clone();
    assert_eq!(
        rebooted_key.open_in_place(&rec1, &mut s_reboot),
        Err(SwapError::BootIncarnationMismatch)
    );
    assert!(s_reboot.iter().all(|&b| b == 0));

    // 5. Stop-before-wrap at MAX_WRITE_GEN.
    let mut near_wrap =
        SwapBootKey::with_generation_range([0x44u8; 32], 19, MAX_WRITE_GEN, MAX_WRITE_GEN).unwrap();
    let mut last_buf = page.clone();
    near_wrap.seal_in_place(&desc, &mut last_buf).unwrap();
    let mut wrap_buf = page;
    assert_eq!(
        near_wrap.seal_in_place(&desc, &mut wrap_buf),
        Err(SwapError::GenerationExhausted)
    );

    // 6. Wiped key refuses operations.
    key.wipe();
    assert!(key.is_wiped());
    let mut s_wiped = scratch1;
    assert_eq!(
        key.open_in_place(&rec1, &mut s_wiped),
        Err(SwapError::KeyWiped)
    );
    assert!(s_wiped.iter().all(|&b| b == 0));
}

#[test]
fn crash_seal_plan_31_5_prearmed_single_use_and_rel06_controls() {
    let recipient_sk: [u8; 32] =
        decode_hex("8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb")
            .try_into()
            .unwrap();
    let recipient_pk = x25519::public_key(&recipient_sk);
    let outer_mac_key = [0xa5u8; 32];
    let ephemeral_ikm: [u8; 32] =
        decode_hex("909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b")
            .try_into()
            .unwrap();
    let spec = PrearmedCrashSpec {
        boot_incarnation: 9,
        cpu_id: 7,
        recipient_gen: 3,
        record_id: 0xfeed_face_0001,
        build_digest: [0x55u8; 32],
        label_join: [0x66u8; 32],
        flags: 0x0002,
    };

    // Unarmed slot fails closed.
    let mut empty_slot = PrearmedCrashSlot::empty();
    assert_eq!(empty_slot.state(), SlotState::Empty);
    let mut out_empty = [0u8; 256];
    assert_eq!(
        empty_slot.seal_into(b"fault", &mut out_empty),
        Err(CrashSealError::SlotUnarmed)
    );

    // Pre-fault arming outside failure path.
    let mut slot = PrearmedCrashSlot::arm(&recipient_pk, spec, outer_mac_key, &ephemeral_ikm)
        .expect("arm crash slot");
    assert_eq!(slot.state(), SlotState::Armed);

    let canary_payload = b"CANARY-SECRET-PAGE-9f8e7d6c5b4a3210:sanitized-panic-frame";
    let env_size = envelope_len(canary_payload.len()).unwrap();
    let mut envelope = vec![0u8; env_size];

    // Fault-time seal: zero RNG, zero heap allocation, single-use.
    let written = slot.seal_into(canary_payload, &mut envelope).unwrap();
    assert_eq!(written, env_size);
    assert_eq!(slot.state(), SlotState::Consumed);
    assert!(
        slot.is_wiped(),
        "consumed crash slot must erase secret key material"
    );

    // Plaintext canary must never appear in the sealed envelope.
    assert!(
        !envelope
            .windows(b"CANARY-SECRET-PAGE".len())
            .any(|w| w == b"CANARY-SECRET-PAGE"),
        "secret canary leaked into sealed crash envelope"
    );

    // Nested second fault on same slot must fail closed (never reuses nonce).
    let mut nested_out = vec![0u8; env_size];
    assert_eq!(
        slot.seal_into(b"nested-fault", &mut nested_out),
        Err(CrashSealError::SlotAlreadyConsumed)
    );

    // Atomic claim contention control (simulating NMI arriving mid-seal).
    let mut slot2 = PrearmedCrashSlot::arm(&recipient_pk, spec, outer_mac_key, &ephemeral_ikm)
        .expect("arm slot 2");
    slot2.try_claim_atomic().unwrap();
    assert_eq!(slot2.state(), SlotState::Sealing);
    assert_eq!(
        slot2.try_claim_atomic(),
        Err(CrashSealError::SlotAlreadyConsumed)
    );
    slot2.erase_unused();
    assert_eq!(slot2.state(), SlotState::Consumed);
    assert!(slot2.is_wiped());

    // Early import BEFORE vault unlock (no recipient private key needed).
    let hdr = verify_outer_envelope(&envelope, &outer_mac_key).unwrap();
    assert_eq!(hdr.schema, crash_seal::CRASH_ENVELOPE_SCHEMA);
    assert_eq!(hdr.boot_incarnation, spec.boot_incarnation);
    assert_eq!(hdr.cpu_id, spec.cpu_id);
    assert_eq!(hdr.recipient_gen, spec.recipient_gen);
    assert_eq!(hdr.record_id, spec.record_id);
    assert_eq!(hdr.build_digest, spec.build_digest);
    assert_eq!(hdr.label_join, spec.label_join);
    assert_eq!(hdr.payload_len as usize, canary_payload.len());

    // Authorized offline recovery (`fos crash show`).
    let mut plain = vec![0u8; canary_payload.len()];
    let (open_hdr, n) =
        open_envelope(&envelope, &recipient_sk, &outer_mac_key, &mut plain).unwrap();
    assert_eq!(open_hdr, hdr);
    assert_eq!(n, canary_payload.len());
    assert_eq!(plain, canary_payload);

    // Negative controls (REL.06):
    // 1. Incomplete record (all-zero marker).
    let mut incomplete = envelope.clone();
    incomplete[..crash_seal::MARKER_LEN].fill(0);
    assert_eq!(
        verify_outer_envelope(&incomplete, &outer_mac_key),
        Err(CrashSealError::IncompleteRecord)
    );

    // 2. Corrupt completion marker.
    let mut bad_marker = envelope.clone();
    bad_marker[7] = b'X';
    assert_eq!(
        verify_outer_envelope(&bad_marker, &outer_mac_key),
        Err(CrashSealError::CorruptCompletionMarker)
    );

    // 3. Truncated envelope.
    assert_eq!(
        verify_outer_envelope(&envelope[..100], &outer_mac_key),
        Err(CrashSealError::TruncatedEnvelope)
    );

    // 4. Tampered header rejected by outer MAC.
    let mut bad_hdr = envelope.clone();
    bad_hdr[crash_seal::MARKER_LEN + 16] ^= 0x01; // flip cpu_id bit
    assert_eq!(
        verify_outer_envelope(&bad_hdr, &outer_mac_key),
        Err(CrashSealError::OuterMacMismatch)
    );

    // 5. Wrong outer verification key rejected, and all-zero key fails closed with
    //    `InvalidKeyMaterial` even on a syntactically valid envelope MACed with `[0u8; 32]`.
    let mut wrong_outer_key = outer_mac_key;
    wrong_outer_key[0] ^= 0x01;
    assert_eq!(
        verify_outer_envelope(&envelope, &wrong_outer_key),
        Err(CrashSealError::OuterMacMismatch)
    );
    let zero_outer_key = [0u8; 32];
    let mut zero_mac_env = envelope.clone();
    let z_mac_off = zero_mac_env.len() - crash_seal::OUTER_MAC_LEN;
    let mut z_mac = sha256::HmacSha256::new(&zero_outer_key);
    z_mac.update(b"FOS-CRASH-OUTER-MAC-v1");
    z_mac.update(&zero_mac_env[crash_seal::MARKER_LEN..z_mac_off]);
    zero_mac_env[z_mac_off..].copy_from_slice(&z_mac.finalize());
    assert_eq!(
        verify_outer_envelope(&zero_mac_env, &zero_outer_key),
        Err(CrashSealError::InvalidKeyMaterial)
    );
    let mut zero_out = vec![0xaa; canary_payload.len()];
    assert_eq!(
        open_envelope(&zero_mac_env, &recipient_sk, &zero_outer_key, &mut zero_out),
        Err(CrashSealError::InvalidKeyMaterial)
    );

    // 6. Wrong offline recipient private key fails inner AEAD and wipes output buffer.
    let mut wrong_sk = recipient_sk;
    wrong_sk[0] ^= 0x08;
    let mut wiped_plain = vec![0xccu8; canary_payload.len()];
    assert_eq!(
        open_envelope(&envelope, &wrong_sk, &outer_mac_key, &mut wiped_plain),
        Err(CrashSealError::InnerAuthenticationFailed)
    );
    assert!(wiped_plain.iter().all(|&b| b == 0));

    // 7. Re-MACed tampered ciphertext (compromised outer key) still fails inner HPKE AEAD!
    let mut forged_outer = envelope.clone();
    let ct_start = crash_seal::MARKER_LEN + crash_seal::HEADER_LEN + 32;
    forged_outer[ct_start] ^= 0x01;
    let mac_off = forged_outer.len() - crash_seal::OUTER_MAC_LEN;
    let mut mac = sha256::HmacSha256::new(&outer_mac_key);
    mac.update(b"FOS-CRASH-OUTER-MAC-v1");
    mac.update(&forged_outer[crash_seal::MARKER_LEN..mac_off]);
    let new_mac = mac.finalize();
    forged_outer[mac_off..].copy_from_slice(&new_mac);
    // Outer verification accepts the forged outer MAC, but inner HPKE AEAD rejects it and wipes!
    assert!(verify_outer_envelope(&forged_outer, &outer_mac_key).is_ok());
    let mut inner_buf = vec![0xddu8; canary_payload.len()];
    assert_eq!(
        open_envelope(&forged_outer, &recipient_sk, &outer_mac_key, &mut inner_buf),
        Err(CrashSealError::InnerAuthenticationFailed)
    );
    assert!(inner_buf.iter().all(|&b| b == 0));

    // 8. Re-MACed envelope with low-order all-zero `enc` fails setup_base_receiver AND wipes `out_plain`.
    let mut forged_low_order_enc = envelope;
    let enc_start = crash_seal::MARKER_LEN + crash_seal::HEADER_LEN;
    forged_low_order_enc[enc_start..enc_start + 32].fill(0);
    let mac_off = forged_low_order_enc.len() - crash_seal::OUTER_MAC_LEN;
    let mut mac = sha256::HmacSha256::new(&outer_mac_key);
    mac.update(b"FOS-CRASH-OUTER-MAC-v1");
    mac.update(&forged_low_order_enc[crash_seal::MARKER_LEN..mac_off]);
    let new_mac = mac.finalize();
    forged_low_order_enc[mac_off..].copy_from_slice(&new_mac);
    assert!(verify_outer_envelope(&forged_low_order_enc, &outer_mac_key).is_ok());
    let mut low_order_buf = vec![0xeeu8; canary_payload.len()];
    assert_eq!(
        open_envelope(
            &forged_low_order_enc,
            &recipient_sk,
            &outer_mac_key,
            &mut low_order_buf,
        ),
        Err(CrashSealError::InnerAuthenticationFailed)
    );
    assert!(low_order_buf.iter().all(|&b| b == 0));
}

/// What the crate makes of the inputs of one case of `reference.py`, `size` bytes of it.
fn answer(name: &str, given: &[&[u8]], size: usize) -> Vec<u8> {
    fn fixed<const N: usize>(bytes: &[u8]) -> [u8; N] {
        bytes.try_into().expect("as long as the primitive wants it")
    }
    let mut out = vec![0; size];
    match (name, given) {
        ("sha256", [message]) => out = sha256::sha256(message).to_vec(),
        ("sha512", [message]) => out = sha512(message).to_vec(),
        ("hmac", [key, message]) => out = sha256::hmac_sha256(key, message).to_vec(),
        ("hkdf", [salt, ikm, info]) => {
            let prk = sha256::hkdf_extract(salt, ikm);
            sha256::hkdf_expand(&prk, info, &mut out).expect("at most 255 blocks");
        }
        ("blake3", [key, context, message]) => {
            let mut hasher = if !key.is_empty() {
                Hasher::new_keyed(&fixed(key))
            } else if !context.is_empty() {
                Hasher::new_derive_key(std::str::from_utf8(context).expect("text"))
            } else {
                Hasher::new()
            };
            let (first, rest) = message.split_at(message.len() / 3);
            hasher.update(first);
            hasher.update(rest);
            hasher.finalize_xof(&mut out);
        }
        ("chacha20", [key, counter, nonce, message]) => {
            out = message.to_vec();
            let counter = u32::from_le_bytes(fixed(counter));
            chacha20poly1305::chacha20_xor(&fixed(key), counter, &fixed(nonce), &mut out)
                .expect("the counter does not wrap");
        }
        ("poly1305", [key, message]) => {
            let mut mac = chacha20poly1305::Poly1305::new(&fixed(key));
            let (first, rest) = message.split_at(message.len() / 3);
            mac.update(first);
            mac.update(rest);
            out = mac.finalize().to_vec();
        }
        ("aead", [key, nonce, aad, message]) => {
            let (key, nonce) = (fixed(key), fixed(nonce));
            let (first, rest) = aad.split_at(aad.len() / 3);
            let mut text = message.to_vec();
            let tag = chacha20poly1305::seal_in_place(&key, &nonce, &[first, rest], &mut text)
                .expect("short enough");
            out = [&text[..], &tag].concat();
            let opened = chacha20poly1305::open_in_place(&key, &nonce, &[aad], &mut text, &tag);
            assert_eq!((opened, &text[..]), (Ok(()), *message));
        }
        ("x25519", [scalar, u]) => {
            let (scalar, u) = (fixed(scalar), fixed(u));
            let shared = x25519::x25519_raw(&scalar, &u);
            let zero = shared == [0; 32];
            let wanted = if zero {
                Err(X25519Error::LowOrderPoint)
            } else {
                Ok(shared)
            };
            assert_eq!(x25519::diffie_hellman(&scalar, &u), wanted);
            out = shared.to_vec();
        }
        ("ed25519", [key, message, signature]) => {
            out = vec![
                match ed25519::verify(&fixed(key), message, &fixed(signature)) {
                    Ok(()) => 0,
                    Err(VerifyError::InvalidPublicKey) => 1,
                    Err(VerifyError::NonCanonicalScalar) => 2,
                    Err(VerifyError::InvalidSignaturePoint) => 3,
                    Err(VerifyError::SignatureMismatch) => 4,
                },
            ];
        }
        ("hpke", [receiver, secret, info, ikm, aad, first, second]) => {
            let (enc, mut sender) =
                hpke::setup_base_sender_deterministic(&fixed(receiver), info, ikm)
                    .expect("a receiver's key");
            let mut opener =
                hpke::setup_base_receiver(&enc, &fixed(secret), info).expect("the sender's key");
            out = enc.to_vec();
            for message in [first, second] {
                let mut text = message.to_vec();
                let tag = sender
                    .seal_in_place(&[aad], &mut text)
                    .expect("short enough");
                out.extend_from_slice(&text);
                out.extend_from_slice(&tag);
                let opened = opener.open_in_place(&[aad], &mut text, &tag);
                assert_eq!((opened, &text[..]), (Ok(()), *message));
            }
            let mut exported = [0; 48];
            opener
                .export_into(aad, &mut exported)
                .expect("short enough");
            out.extend_from_slice(&exported);
        }
        _ => panic!("no such case: {name} with {} inputs", given.len()),
    }
    out
}

/// `reference.py` has the primitives a second time, from their specifications and with big
/// integers in place of limbs. Many of its inputs are at edges, where a lost carry shows.
#[test]
fn every_primitive_agrees_with_a_second_implementation() {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/reference.py");
    let run = std::process::Command::new("python3")
        .args(["-IB", script])
        .output()
        .expect("python3 runs");
    let errors = String::from_utf8_lossy(&run.stderr);
    assert!(run.status.success(), "{script}: {errors}");

    let mut seen = std::collections::BTreeMap::new();
    let text = String::from_utf8(run.stdout).expect("the cases are text");
    for (at, line) in text.lines().enumerate() {
        let mut parts = line.split(' ');
        let name = parts.next().expect("a name");
        let fields: Vec<_> = parts
            .map(|field| decode_hex(field.trim_start_matches('-')))
            .collect();
        let fields: Vec<_> = fields.iter().map(Vec::as_slice).collect();
        let (wanted, given) = fields.split_last().expect("an answer");
        let (cases, differ) = seen.entry(name).or_insert((0, Vec::new()));
        *cases += 1;
        if answer(name, given, wanted.len()) != *wanted {
            differ.push(at + 1);
        }
    }
    println!("{seen:?}");
    let names = "aead blake3 chacha20 ed25519 hkdf hmac hpke poly1305 sha256 sha512 x25519";
    assert!(names.split(' ').eq(seen.keys().copied()));
    seen.retain(|_, (_, differ)| !differ.is_empty());
    assert!(seen.is_empty(), "name: (cases, lines that differ) {seen:?}");
}
