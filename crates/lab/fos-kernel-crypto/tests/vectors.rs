//! Published known-answer vector and negative-control tests for `fos-kernel-crypto` (GOV.06 G1).
#![forbid(unsafe_code)]

use fos_kernel_crypto::blake3::{self, Hasher};
use fos_kernel_crypto::ed25519::{self, VerifyError};
use fos_kernel_crypto::sha512::sha512;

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
}
