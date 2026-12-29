//! Offline CLI vector verifier for `fos-kernel-crypto` (GOV.06 G1).
//! Drives the `#![no_std]` library directly for `scripts/test_gov06_e2e.py`.
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use fos_kernel_crypto::crash_seal::{
    self, PrearmedCrashSlot, PrearmedCrashSpec, envelope_len, open_envelope, verify_outer_envelope,
};
use fos_kernel_crypto::swap_aead::{MAX_WRITE_GEN, SwapBootKey, SwapDescriptor};
use fos_kernel_crypto::{blake3, chacha20poly1305, ed25519, hpke, sha256, x25519};

const MAX_BLAKE3_PATTERN_LEN: usize = 256 * 1024 * 1024;

fn decode_hex(s: &str) -> Result<Vec<u8>, ()> {
    let trimmed = s.trim();
    if !trimmed.len().is_multiple_of(2) {
        return Err(());
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, ()> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(()),
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn parse_kv_file(path: &PathBuf) -> Result<Vec<(String, String)>, &'static str> {
    let text = fs::read_to_string(path).map_err(|_| "MissingVectorFile")?;
    let mut pairs: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            return Err("MalformedVectorFile");
        };
        let key = k.trim();
        if key.is_empty() || pairs.iter().any(|(existing, _)| existing == key) {
            return Err("MalformedVectorFile");
        }
        pairs.push((key.to_owned(), v.trim().to_owned()));
    }
    Ok(pairs)
}

fn run_blake3(args: &[String]) -> ExitCode {
    let mut msg_hex: Option<String> = None;
    let mut pattern_len: Option<usize> = None;
    let mut expected_hex: Option<String> = None;
    let mut derive_ctx: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--msg-hex" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("fos-kernel-crypto status=unavailable reason=InvalidArguments");
                    return ExitCode::from(2);
                };
                msg_hex = Some(val.clone());
            }
            "--pattern-len" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("fos-kernel-crypto status=unavailable reason=InvalidArguments");
                    return ExitCode::from(2);
                };
                let Ok(len) = val.parse::<usize>() else {
                    eprintln!("fos-kernel-crypto status=unavailable reason=InvalidArguments");
                    return ExitCode::from(2);
                };
                pattern_len = Some(len);
            }
            "--expected" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("fos-kernel-crypto status=unavailable reason=InvalidArguments");
                    return ExitCode::from(2);
                };
                expected_hex = Some(val.clone());
            }
            "--derive-context" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("fos-kernel-crypto status=unavailable reason=InvalidArguments");
                    return ExitCode::from(2);
                };
                derive_ctx = Some(val.clone());
            }
            _ => {
                eprintln!("fos-kernel-crypto status=unavailable reason=InvalidArguments");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    if msg_hex.is_some() && pattern_len.is_some() {
        eprintln!("fos-kernel-crypto status=unavailable reason=ConflictingInputs");
        return ExitCode::from(2);
    }

    let decoded_msg = if let Some(len) = pattern_len {
        if len > MAX_BLAKE3_PATTERN_LEN {
            eprintln!("fos-kernel-crypto status=unavailable reason=InvalidArguments");
            return ExitCode::from(2);
        }
        None
    } else if let Some(hex) = msg_hex {
        match decode_hex(&hex) {
            Ok(v) => Some(v),
            Err(()) => {
                eprintln!("fos-kernel-crypto status=unavailable reason=InvalidHexInput");
                return ExitCode::from(2);
            }
        }
    } else {
        eprintln!("fos-kernel-crypto status=unavailable reason=MissingInput");
        return ExitCode::from(2);
    };

    let Some(expected_str) = expected_hex else {
        eprintln!("fos-kernel-crypto status=unavailable reason=MissingExpectedDigest");
        return ExitCode::from(2);
    };
    let Ok(expected) = decode_hex(&expected_str) else {
        eprintln!("fos-kernel-crypto status=unavailable reason=InvalidExpectedDigest");
        return ExitCode::from(2);
    };
    if expected.len() != 32 {
        eprintln!("fos-kernel-crypto status=unavailable reason=InvalidExpectedDigest");
        return ExitCode::from(2);
    }

    let mut hasher = match derive_ctx.as_deref() {
        Some(ctx) => blake3::Hasher::new_derive_key(ctx),
        None => blake3::Hasher::new(),
    };
    let msg_len = if let Some(len) = pattern_len {
        let mut chunk = [0u8; 1024];
        let mut offset = 0usize;
        while offset < len {
            let take = (len - offset).min(chunk.len());
            for (j, byte) in chunk[..take].iter_mut().enumerate() {
                *byte = ((offset + j) % 251) as u8;
            }
            hasher.update(&chunk[..take]);
            offset += take;
        }
        len
    } else if let Some(msg) = decoded_msg {
        hasher.update(&msg);
        msg.len()
    } else {
        return ExitCode::from(2);
    };

    let digest = hasher.finalize();
    if sha256::ct_eq(&digest, &expected) {
        println!(
            "fos-kernel-crypto status=passed primitive=blake3 len={} digest={}",
            msg_len,
            encode_hex(&digest)
        );
        ExitCode::SUCCESS
    } else {
        eprintln!(
            "fos-kernel-crypto status=failed primitive=blake3 reason=DigestMismatch len={} observed={}",
            msg_len,
            encode_hex(&digest)
        );
        ExitCode::from(1)
    }
}

fn run_ed25519(args: &[String]) -> ExitCode {
    let mut vector_file: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--vector-file" => {
                i += 1;
                vector_file = args.get(i).map(PathBuf::from);
            }
            _ => {
                eprintln!("fos-kernel-crypto status=unavailable reason=InvalidArguments");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let Some(path) = vector_file else {
        eprintln!("fos-kernel-crypto status=unavailable reason=MissingVectorFile");
        return ExitCode::from(2);
    };
    let pairs = match parse_kv_file(&path) {
        Ok(p) => p,
        Err(reason) => {
            eprintln!("fos-kernel-crypto status=unavailable reason={reason}");
            return ExitCode::from(2);
        }
    };

    let mut pk_hex = None;
    let mut msg_hex = None;
    let mut sig_hex = None;
    for (k, v) in pairs {
        match k.as_str() {
            "public_key" => pk_hex = Some(v),
            "message" => msg_hex = Some(v),
            "signature" => sig_hex = Some(v),
            _ => {
                eprintln!("fos-kernel-crypto status=unavailable reason=MalformedVectorFile");
                return ExitCode::from(2);
            }
        }
    }

    let (Some(pk_s), Some(msg_s), Some(sig_s)) = (pk_hex, msg_hex, sig_hex) else {
        eprintln!("fos-kernel-crypto status=unavailable reason=IncompleteVectorFile");
        return ExitCode::from(2);
    };
    let (Ok(pk_vec), Ok(msg), Ok(sig_vec)) =
        (decode_hex(&pk_s), decode_hex(&msg_s), decode_hex(&sig_s))
    else {
        eprintln!("fos-kernel-crypto status=unavailable reason=InvalidHexInput");
        return ExitCode::from(2);
    };
    let Ok(pk): Result<[u8; 32], _> = pk_vec.try_into() else {
        eprintln!("fos-kernel-crypto status=unavailable reason=InvalidKeyLength");
        return ExitCode::from(2);
    };
    let Ok(sig): Result<[u8; 64], _> = sig_vec.try_into() else {
        eprintln!("fos-kernel-crypto status=unavailable reason=InvalidSignatureLength");
        return ExitCode::from(2);
    };

    match ed25519::verify(&pk, &msg, &sig) {
        Ok(()) => {
            println!(
                "fos-kernel-crypto status=passed primitive=ed25519 msg_len={}",
                msg.len()
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!(
                "fos-kernel-crypto status=failed primitive=ed25519 reason={err} msg_len={}",
                msg.len()
            );
            ExitCode::from(1)
        }
    }
}

fn run_chacha20poly1305(args: &[String]) -> ExitCode {
    let mut vector_file: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--vector-file" => {
                i += 1;
                vector_file = args.get(i).map(PathBuf::from);
            }
            _ => {
                eprintln!("fos-kernel-crypto status=unavailable reason=InvalidArguments");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let Some(path) = vector_file else {
        eprintln!("fos-kernel-crypto status=unavailable reason=MissingVectorFile");
        return ExitCode::from(2);
    };
    let pairs = match parse_kv_file(&path) {
        Ok(p) => p,
        Err(reason) => {
            eprintln!("fos-kernel-crypto status=unavailable reason={reason}");
            return ExitCode::from(2);
        }
    };

    let (mut key_s, mut nonce_s, mut aad_s, mut pt_s, mut ct_s, mut tag_s) =
        (None, None, None, None, None, None);
    for (k, v) in pairs {
        match k.as_str() {
            "key" => key_s = Some(v),
            "nonce" => nonce_s = Some(v),
            "aad" => aad_s = Some(v),
            "plaintext" => pt_s = Some(v),
            "ciphertext" => ct_s = Some(v),
            "tag" => tag_s = Some(v),
            _ => {
                eprintln!("fos-kernel-crypto status=unavailable reason=MalformedVectorFile");
                return ExitCode::from(2);
            }
        }
    }
    let (Some(key_s), Some(nonce_s), Some(aad_s), Some(pt_s), Some(ct_s), Some(tag_s)) =
        (key_s, nonce_s, aad_s, pt_s, ct_s, tag_s)
    else {
        eprintln!("fos-kernel-crypto status=unavailable reason=IncompleteVectorFile");
        return ExitCode::from(2);
    };
    let (Ok(key_v), Ok(nonce_v), Ok(aad), Ok(pt), Ok(exp_ct), Ok(tag_v)) = (
        decode_hex(&key_s),
        decode_hex(&nonce_s),
        decode_hex(&aad_s),
        decode_hex(&pt_s),
        decode_hex(&ct_s),
        decode_hex(&tag_s),
    ) else {
        eprintln!("fos-kernel-crypto status=unavailable reason=InvalidHexInput");
        return ExitCode::from(2);
    };
    let (Ok(key), Ok(nonce), Ok(exp_tag)) = (
        <[u8; 32]>::try_from(key_v),
        <[u8; 12]>::try_from(nonce_v),
        <[u8; 16]>::try_from(tag_v),
    ) else {
        eprintln!("fos-kernel-crypto status=unavailable reason=InvalidKeyOrTagLength");
        return ExitCode::from(2);
    };

    let mut open_buf = exp_ct.clone();
    if let Err(err) =
        chacha20poly1305::open_in_place(&key, &nonce, &[&aad], &mut open_buf, &exp_tag)
    {
        if !open_buf.iter().all(|&b| b == 0) {
            eprintln!(
                "fos-kernel-crypto status=failed primitive=chacha20poly1305 reason=UnwipedBuffer"
            );
            return ExitCode::from(1);
        }
        eprintln!(
            "fos-kernel-crypto status=failed primitive=chacha20poly1305 reason={err} len={}",
            exp_ct.len()
        );
        return ExitCode::from(1);
    }
    if open_buf != pt {
        eprintln!(
            "fos-kernel-crypto status=failed primitive=chacha20poly1305 reason=PlaintextMismatch"
        );
        return ExitCode::from(1);
    }

    let mut seal_buf = pt.clone();
    match chacha20poly1305::seal_in_place(&key, &nonce, &[&aad], &mut seal_buf) {
        Ok(tag) if seal_buf == exp_ct && tag == exp_tag => {
            println!(
                "fos-kernel-crypto status=passed primitive=chacha20poly1305 len={}",
                pt.len()
            );
            ExitCode::SUCCESS
        }
        Ok(_) => {
            eprintln!(
                "fos-kernel-crypto status=failed primitive=chacha20poly1305 reason=CiphertextOrTagMismatch"
            );
            ExitCode::from(1)
        }
        Err(err) => {
            eprintln!("fos-kernel-crypto status=failed primitive=chacha20poly1305 reason={err}");
            ExitCode::from(1)
        }
    }
}

fn run_hpke(args: &[String]) -> ExitCode {
    let mut vector_file: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--vector-file" => {
                i += 1;
                vector_file = args.get(i).map(PathBuf::from);
            }
            _ => {
                eprintln!("fos-kernel-crypto status=unavailable reason=InvalidArguments");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let Some(path) = vector_file else {
        eprintln!("fos-kernel-crypto status=unavailable reason=MissingVectorFile");
        return ExitCode::from(2);
    };
    let pairs = match parse_kv_file(&path) {
        Ok(p) => p,
        Err(reason) => {
            eprintln!("fos-kernel-crypto status=unavailable reason={reason}");
            return ExitCode::from(2);
        }
    };

    let (mut ikm_s, mut skr_s, mut pkr_s, mut info_s, mut aad_s, mut pt_s, mut enc_s, mut cttag_s) =
        (None, None, None, None, None, None, None, None);
    for (k, v) in pairs {
        match k.as_str() {
            "ikm_e" => ikm_s = Some(v),
            "sk_r" => skr_s = Some(v),
            "pk_r" => pkr_s = Some(v),
            "info" => info_s = Some(v),
            "aad" => aad_s = Some(v),
            "plaintext" => pt_s = Some(v),
            "expected_enc" => enc_s = Some(v),
            "expected_ct_tag" => cttag_s = Some(v),
            _ => {
                eprintln!("fos-kernel-crypto status=unavailable reason=MalformedVectorFile");
                return ExitCode::from(2);
            }
        }
    }
    let (
        Some(ikm_s),
        Some(skr_s),
        Some(pkr_s),
        Some(info_s),
        Some(aad_s),
        Some(pt_s),
        Some(enc_s),
        Some(cttag_s),
    ) = (ikm_s, skr_s, pkr_s, info_s, aad_s, pt_s, enc_s, cttag_s)
    else {
        eprintln!("fos-kernel-crypto status=unavailable reason=IncompleteVectorFile");
        return ExitCode::from(2);
    };

    let (Ok(ikm_e), Ok(skr_v), Ok(pkr_v), Ok(info), Ok(aad), Ok(pt), Ok(enc_v), Ok(exp_ct_tag)) = (
        decode_hex(&ikm_s),
        decode_hex(&skr_s),
        decode_hex(&pkr_s),
        decode_hex(&info_s),
        decode_hex(&aad_s),
        decode_hex(&pt_s),
        decode_hex(&enc_s),
        decode_hex(&cttag_s),
    ) else {
        eprintln!("fos-kernel-crypto status=unavailable reason=InvalidHexInput");
        return ExitCode::from(2);
    };
    let (Ok(sk_r), Ok(pk_r), Ok(exp_enc)) = (
        <[u8; 32]>::try_from(skr_v),
        <[u8; 32]>::try_from(pkr_v),
        <[u8; 32]>::try_from(enc_v),
    ) else {
        eprintln!("fos-kernel-crypto status=unavailable reason=InvalidKeyLength");
        return ExitCode::from(2);
    };
    if exp_ct_tag.len() < 16 {
        eprintln!("fos-kernel-crypto status=unavailable reason=InvalidCiphertextLength");
        return ExitCode::from(2);
    }

    if x25519::public_key(&sk_r) != pk_r {
        eprintln!(
            "fos-kernel-crypto status=failed primitive=hpke reason=RecipientPublicKeyMismatch"
        );
        return ExitCode::from(1);
    }
    let (enc, mut sender) = match hpke::setup_base_sender_deterministic(&pk_r, &info, &ikm_e) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("fos-kernel-crypto status=failed primitive=hpke reason={err}");
            return ExitCode::from(1);
        }
    };
    if enc != exp_enc {
        eprintln!("fos-kernel-crypto status=failed primitive=hpke reason=EncapsulationMismatch");
        return ExitCode::from(1);
    }

    let mut sealed = pt.clone();
    let tag = match sender.seal_in_place(&[&aad], &mut sealed) {
        Ok(t) => t,
        Err(err) => {
            eprintln!("fos-kernel-crypto status=failed primitive=hpke reason={err}");
            return ExitCode::from(1);
        }
    };
    let mut combined = sealed.clone();
    combined.extend_from_slice(&tag);
    if combined != exp_ct_tag {
        eprintln!("fos-kernel-crypto status=failed primitive=hpke reason=CiphertextMismatch");
        return ExitCode::from(1);
    }

    let mut receiver = match hpke::setup_base_receiver(&enc, &sk_r, &info) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("fos-kernel-crypto status=failed primitive=hpke reason={err}");
            return ExitCode::from(1);
        }
    };
    if let Err(err) = receiver.open_in_place(&[&aad], &mut sealed, &tag) {
        eprintln!("fos-kernel-crypto status=failed primitive=hpke reason={err}");
        return ExitCode::from(1);
    }
    if sealed != pt {
        eprintln!("fos-kernel-crypto status=failed primitive=hpke reason=PlaintextMismatch");
        return ExitCode::from(1);
    }
    println!(
        "fos-kernel-crypto status=passed primitive=hpke suite=X25519-HKDF-SHA256-ChaCha20Poly1305 len={}",
        pt.len()
    );
    ExitCode::SUCCESS
}

fn parse_mode_and_payload(args: &[String]) -> Result<(String, Vec<u8>), &'static str> {
    let mut mode: Option<String> = None;
    let mut payload_file: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => {
                i += 1;
                mode = args.get(i).cloned();
            }
            "--payload-file" => {
                i += 1;
                payload_file = args.get(i).map(PathBuf::from);
            }
            _ => return Err("InvalidArguments"),
        }
        i += 1;
    }
    let mode = mode.ok_or("MissingMode")?;
    let path = payload_file.ok_or("MissingPayloadFile")?;
    let payload = fs::read(&path).map_err(|_| "MissingPayloadFile")?;
    Ok((mode, payload))
}

fn run_swap_aead(args: &[String]) -> ExitCode {
    let (mode, payload) = match parse_mode_and_payload(args) {
        Ok(v) => v,
        Err(reason) => {
            eprintln!("fos-kernel-crypto status=unavailable reason={reason}");
            return ExitCode::from(2);
        }
    };
    if payload.is_empty() {
        eprintln!("fos-kernel-crypto status=unavailable reason=EmptyPayload");
        return ExitCode::from(2);
    }

    let Ok(payload_len_u32) = u32::try_from(payload.len()) else {
        eprintln!("fos-kernel-crypto status=unavailable reason=PayloadTooLarge");
        return ExitCode::from(2);
    };

    let boot_key = [0x42u8; 32];
    let desc = SwapDescriptor {
        slot_id: 7,
        vmo_id: 101,
        vmo_incarnation: 3,
        page_offset: 4096,
        label_epoch: 19,
        codec: 0,
        raw_len: payload_len_u32,
        encoded_len: payload_len_u32,
    };

    match mode.as_str() {
        "roundtrip" => {
            let mut key = SwapBootKey::new(boot_key, 1).expect("valid boot key");
            let mut buf = payload.clone();
            let rec = match key.seal_in_place(&desc, &mut buf) {
                Ok(r) => r,
                Err(err) => {
                    eprintln!("fos-kernel-crypto status=failed primitive=swap-aead reason={err}");
                    return ExitCode::from(1);
                }
            };
            if payload.len() >= 16 && contains_subslice(&buf, &payload) {
                eprintln!(
                    "fos-kernel-crypto status=failed primitive=swap-aead reason=PlaintextLeakedInCiphertext"
                );
                return ExitCode::from(1);
            }
            if let Err(err) = key.open_in_place(&rec, &mut buf) {
                eprintln!("fos-kernel-crypto status=failed primitive=swap-aead reason={err}");
                return ExitCode::from(1);
            }
            if buf != payload {
                eprintln!(
                    "fos-kernel-crypto status=failed primitive=swap-aead reason=PlaintextMismatch"
                );
                return ExitCode::from(1);
            }
            println!(
                "fos-kernel-crypto status=passed primitive=swap-aead mode=roundtrip len={}",
                payload.len()
            );
            ExitCode::SUCCESS
        }
        "slot-swap" => {
            let mut key = SwapBootKey::new(boot_key, 1).expect("valid boot key");
            let mut buf = payload.clone();
            let mut rec = key.seal_in_place(&desc, &mut buf).expect("seal swap page");
            rec.slot_id += 1;
            match key.open_in_place(&rec, &mut buf) {
                Err(err) => {
                    if !buf.iter().all(|&b| b == 0) {
                        eprintln!(
                            "fos-kernel-crypto status=failed primitive=swap-aead reason=UnwipedBuffer"
                        );
                        return ExitCode::from(1);
                    }
                    eprintln!(
                        "fos-kernel-crypto status=failed primitive=swap-aead mode=slot-swap reason={err}"
                    );
                    ExitCode::from(1)
                }
                Ok(()) => {
                    println!(
                        "fos-kernel-crypto status=passed primitive=swap-aead mode=slot-swap unexpected=ok"
                    );
                    ExitCode::SUCCESS
                }
            }
        }
        "reboot-mismatch" => {
            let mut boot1 = SwapBootKey::new(boot_key, 1).expect("boot 1 key");
            let mut buf = payload.clone();
            let rec = boot1
                .seal_in_place(&desc, &mut buf)
                .expect("seal swap page");
            let boot2 = SwapBootKey::new([0x99u8; 32], 2).expect("boot 2 key");
            match boot2.open_in_place(&rec, &mut buf) {
                Err(err) => {
                    if !buf.iter().all(|&b| b == 0) {
                        eprintln!(
                            "fos-kernel-crypto status=failed primitive=swap-aead reason=UnwipedBuffer"
                        );
                        return ExitCode::from(1);
                    }
                    eprintln!(
                        "fos-kernel-crypto status=failed primitive=swap-aead mode=reboot-mismatch reason={err}"
                    );
                    ExitCode::from(1)
                }
                Ok(()) => {
                    println!(
                        "fos-kernel-crypto status=passed primitive=swap-aead mode=reboot-mismatch unexpected=ok"
                    );
                    ExitCode::SUCCESS
                }
            }
        }
        "gen-exhausted" => {
            let mut key =
                SwapBootKey::with_generation_range(boot_key, 1, MAX_WRITE_GEN, MAX_WRITE_GEN)
                    .expect("valid single-gen range");
            let mut buf1 = payload.clone();
            key.seal_in_place(&desc, &mut buf1).expect("last valid gen");
            let mut buf2 = payload;
            match key.seal_in_place(&desc, &mut buf2) {
                Err(err) => {
                    eprintln!(
                        "fos-kernel-crypto status=failed primitive=swap-aead mode=gen-exhausted reason={err}"
                    );
                    ExitCode::from(1)
                }
                Ok(_) => {
                    println!(
                        "fos-kernel-crypto status=passed primitive=swap-aead mode=gen-exhausted unexpected=ok"
                    );
                    ExitCode::SUCCESS
                }
            }
        }
        _ => {
            eprintln!("fos-kernel-crypto status=unavailable reason=InvalidMode");
            ExitCode::from(2)
        }
    }
}

fn run_crash_seal(args: &[String]) -> ExitCode {
    let (mode, payload) = match parse_mode_and_payload(args) {
        Ok(v) => v,
        Err(reason) => {
            eprintln!("fos-kernel-crypto status=unavailable reason={reason}");
            return ExitCode::from(2);
        }
    };
    let Some(env_size) = envelope_len(payload.len()) else {
        eprintln!("fos-kernel-crypto status=unavailable reason=PayloadTooLarge");
        return ExitCode::from(2);
    };

    let recipient_sk: [u8; 32] = [
        0x80, 0x57, 0x99, 0x1e, 0xef, 0x8f, 0x1f, 0x1a, 0xf1, 0x8f, 0x4a, 0x94, 0x91, 0xd1, 0x6a,
        0x1c, 0xe3, 0x33, 0xf6, 0x95, 0xd4, 0xdb, 0x8e, 0x38, 0xda, 0x75, 0x97, 0x5c, 0x44, 0x78,
        0xe0, 0xfb,
    ];
    let recipient_pk = x25519::public_key(&recipient_sk);
    let outer_mac_key = [0x5au8; 32];
    let ephemeral_ikm: [u8; 32] = [
        0x90, 0x9a, 0x9b, 0x35, 0xd3, 0xdc, 0x47, 0x13, 0xa5, 0xe7, 0x2a, 0x4d, 0xa2, 0x74, 0xb5,
        0x5d, 0x3d, 0x38, 0x21, 0xa3, 0x7e, 0x5d, 0x09, 0x9e, 0x74, 0xa6, 0x47, 0xdb, 0x58, 0x3a,
        0x90, 0x4b,
    ];
    let spec = PrearmedCrashSpec {
        boot_incarnation: 42,
        cpu_id: 3,
        recipient_gen: 2,
        record_id: 9001,
        build_digest: [0x11u8; 32],
        label_join: [0x22u8; 32],
        flags: 0x0001,
    };

    let mut slot = match PrearmedCrashSlot::arm(&recipient_pk, spec, outer_mac_key, &ephemeral_ikm)
    {
        Ok(s) => s,
        Err(err) => {
            eprintln!("fos-kernel-crypto status=failed primitive=crash-seal reason={err}");
            return ExitCode::from(1);
        }
    };

    let mut env_buf = vec![0u8; env_size];
    let written = match slot.seal_into(&payload, &mut env_buf) {
        Ok(n) => n,
        Err(err) => {
            eprintln!("fos-kernel-crypto status=failed primitive=crash-seal reason={err}");
            return ExitCode::from(1);
        }
    };
    if !slot.is_wiped() {
        eprintln!("fos-kernel-crypto status=failed primitive=crash-seal reason=SlotNotWiped");
        return ExitCode::from(1);
    }
    if payload.len() >= 16 && contains_subslice(&env_buf[..written], &payload) {
        eprintln!(
            "fos-kernel-crypto status=failed primitive=crash-seal reason=PlaintextLeakedInEnvelope"
        );
        return ExitCode::from(1);
    }

    match mode.as_str() {
        "roundtrip" => {
            let hdr = match verify_outer_envelope(&env_buf[..written], &outer_mac_key) {
                Ok(h) => h,
                Err(err) => {
                    eprintln!("fos-kernel-crypto status=failed primitive=crash-seal reason={err}");
                    return ExitCode::from(1);
                }
            };
            let mut plain = vec![0u8; payload.len()];
            match open_envelope(
                &env_buf[..written],
                &recipient_sk,
                &outer_mac_key,
                &mut plain,
            ) {
                Ok((open_hdr, n)) if open_hdr == hdr && n == payload.len() && plain == payload => {
                    println!(
                        "fos-kernel-crypto status=passed primitive=crash-seal mode=roundtrip len={} wiped=true record_id={}",
                        n, hdr.record_id
                    );
                    ExitCode::SUCCESS
                }
                Ok(_) => {
                    eprintln!(
                        "fos-kernel-crypto status=failed primitive=crash-seal reason=PlaintextMismatch"
                    );
                    ExitCode::from(1)
                }
                Err(err) => {
                    eprintln!("fos-kernel-crypto status=failed primitive=crash-seal reason={err}");
                    ExitCode::from(1)
                }
            }
        }
        "nested-fault" => {
            let mut second_buf = vec![0u8; env_size];
            match slot.seal_into(&payload, &mut second_buf) {
                Err(err) => {
                    eprintln!(
                        "fos-kernel-crypto status=failed primitive=crash-seal mode=nested-fault reason={err}"
                    );
                    ExitCode::from(1)
                }
                Ok(_) => {
                    println!(
                        "fos-kernel-crypto status=passed primitive=crash-seal mode=nested-fault unexpected=ok"
                    );
                    ExitCode::SUCCESS
                }
            }
        }
        "corrupt-marker" => {
            env_buf[0] ^= 0xff;
            match verify_outer_envelope(&env_buf[..written], &outer_mac_key) {
                Err(err) => {
                    eprintln!(
                        "fos-kernel-crypto status=failed primitive=crash-seal mode=corrupt-marker reason={err}"
                    );
                    ExitCode::from(1)
                }
                Ok(_) => {
                    println!(
                        "fos-kernel-crypto status=passed primitive=crash-seal mode=corrupt-marker unexpected=ok"
                    );
                    ExitCode::SUCCESS
                }
            }
        }
        "incomplete-record" => {
            env_buf[..crash_seal::MARKER_LEN].fill(0);
            match verify_outer_envelope(&env_buf[..written], &outer_mac_key) {
                Err(err) => {
                    eprintln!(
                        "fos-kernel-crypto status=failed primitive=crash-seal mode=incomplete-record reason={err}"
                    );
                    ExitCode::from(1)
                }
                Ok(_) => {
                    println!(
                        "fos-kernel-crypto status=passed primitive=crash-seal mode=incomplete-record unexpected=ok"
                    );
                    ExitCode::SUCCESS
                }
            }
        }
        "tampered-outer-mac" => {
            env_buf[crash_seal::MARKER_LEN + crash_seal::HEADER_LEN + 32] ^= 0x01;
            match verify_outer_envelope(&env_buf[..written], &outer_mac_key) {
                Err(err) => {
                    eprintln!(
                        "fos-kernel-crypto status=failed primitive=crash-seal mode=tampered-outer-mac reason={err}"
                    );
                    ExitCode::from(1)
                }
                Ok(_) => {
                    println!(
                        "fos-kernel-crypto status=passed primitive=crash-seal mode=tampered-outer-mac unexpected=ok"
                    );
                    ExitCode::SUCCESS
                }
            }
        }
        "wrong-recipient" => {
            let mut wrong_sk = recipient_sk;
            wrong_sk[0] ^= 0x08;
            let mut plain = vec![0xaa; payload.len()];
            match open_envelope(&env_buf[..written], &wrong_sk, &outer_mac_key, &mut plain) {
                Err(err) => {
                    if !plain.iter().all(|&b| b == 0) {
                        eprintln!(
                            "fos-kernel-crypto status=failed primitive=crash-seal reason=UnwipedBuffer"
                        );
                        return ExitCode::from(1);
                    }
                    eprintln!(
                        "fos-kernel-crypto status=failed primitive=crash-seal mode=wrong-recipient reason={err}"
                    );
                    ExitCode::from(1)
                }
                Ok(_) => {
                    println!(
                        "fos-kernel-crypto status=passed primitive=crash-seal mode=wrong-recipient unexpected=ok"
                    );
                    ExitCode::SUCCESS
                }
            }
        }
        _ => {
            eprintln!("fos-kernel-crypto status=unavailable reason=InvalidMode");
            ExitCode::from(2)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("blake3") => run_blake3(&args[1..]),
        Some("ed25519") => run_ed25519(&args[1..]),
        Some("chacha20poly1305") => run_chacha20poly1305(&args[1..]),
        Some("hpke") => run_hpke(&args[1..]),
        Some("swap-aead") => run_swap_aead(&args[1..]),
        Some("crash-seal") => run_crash_seal(&args[1..]),
        _ => {
            eprintln!("fos-kernel-crypto status=unavailable reason=InvalidSubcommand");
            ExitCode::from(2)
        }
    }
}
