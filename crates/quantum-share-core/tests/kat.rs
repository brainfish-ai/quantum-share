//! Known-answer tests against published vectors, and frozen vectors for both envelope formats.
//!
//! Sources:
//! - ML-KEM-768: NIST ACVP-Server, FIPS 203 keyGen and encapDecap (see the fixture's `source`).
//! - X-Wing: draft-connolly-cfrg-xwing-kem-06 test vectors (see the fixture's `source`).
//! - XChaCha20-Poly1305: draft-irtf-cfrg-xchacha-03, Appendix A.3.1.
//! - HKDF: RFC 5869, Appendix A.1-A.3 (SHA-256; the HKDF code is generic over the hash).
//! - Argon2id: RFC 9106, Section 5.3.
//! - SHA3-256: FIPS 202, NIST example "abc".
#![allow(deprecated)] // ML-KEM's expanded key form is deprecated but is what ACVP publishes.

use quantum_share_core::*;
use serde_json::Value;
use std::path::PathBuf;

fn vectors(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn arr<const N: usize>(v: &[u8]) -> [u8; N] {
    v.try_into().unwrap()
}

mod ml_kem_768 {
    use super::*;
    use hybrid_array::Array;
    use ml_kem::{
        Decapsulate, DecapsulationKey, EncapsulationKey, ExpandedKeyEncoding, KeyExport, MlKem768,
        TryKeyInit,
    };

    #[test]
    fn key_generation() {
        let v = vectors("ml-kem-768-acvp.json");
        let cases = v["keyGen"].as_array().unwrap();
        assert!(!cases.is_empty());
        for c in cases {
            let mut seed = hx(&c["d"]);
            seed.extend(hx(&c["z"]));
            let dk = DecapsulationKey::<MlKem768>::from_seed(Array::from(arr::<64>(&seed)));
            assert_eq!(dk.encapsulation_key().to_bytes().as_slice(), hx(&c["ek"]));
            assert_eq!(dk.to_expanded_bytes().as_slice(), hx(&c["dk"]));
        }
    }

    #[test]
    fn encapsulation() {
        let v = vectors("ml-kem-768-acvp.json");
        for c in v["encapsulation"].as_array().unwrap() {
            let ek = EncapsulationKey::<MlKem768>::new_from_slice(&hx(&c["ek"])).unwrap();
            let (ct, k) = ek.encapsulate_deterministic(&Array::from(arr::<32>(&hx(&c["m"]))));
            assert_eq!(ct.as_slice(), hx(&c["c"]), "tcId {}", c["tcId"]);
            assert_eq!(k.as_slice(), hx(&c["k"]), "tcId {}", c["tcId"]);
        }
    }

    #[test]
    fn decapsulation_including_implicit_rejection() {
        let v = vectors("ml-kem-768-acvp.json");
        for c in v["decapsulation"].as_array().unwrap() {
            let dk_bytes = hx(&c["dk"]);
            let dk = DecapsulationKey::<MlKem768>::from_expanded_bytes(
                dk_bytes.as_slice().try_into().unwrap(),
            )
            .unwrap();
            let ct = ml_kem::Ciphertext::<MlKem768>::try_from(hx(&c["c"]).as_slice()).unwrap();
            assert_eq!(
                dk.decapsulate(&ct).as_slice(),
                hx(&c["k"]),
                "tcId {} ({})",
                c["tcId"],
                c["reason"]
            );
        }
    }
}

mod x_wing_draft_06 {
    use super::*;
    use hybrid_array::Array;
    use x_wing::{Decapsulate, DecapsulationKey, Decapsulator, KeyExport, TryKeyInit};

    #[test]
    fn official_vectors() {
        let v = vectors("xwing-draft-06.json");
        let cases = v["vectors"].as_array().unwrap();
        assert_eq!(cases.len(), 3);
        for c in cases {
            let seed = arr::<32>(&hx(&c["seed"]));
            assert_eq!(hx(&c["sk"]), seed);

            let dk = DecapsulationKey::from(seed);
            assert_eq!(dk.encapsulation_key().to_bytes().as_slice(), hx(&c["pk"]));
            // Our wrapper expands the seed the same way.
            assert_eq!(
                RequestKey::from_seed(&seed).unwrap().public_key(),
                hx(&c["pk"])
            );

            let ek = x_wing::EncapsulationKey::new_from_slice(&hx(&c["pk"])).unwrap();
            let (ct, ss) = ek.encapsulate_deterministic(&Array::from(arr::<64>(&hx(&c["eseed"]))));
            assert_eq!(ct.as_slice(), hx(&c["ct"]));
            assert_eq!(ss.as_slice(), hx(&c["ss"]));

            let ct = x_wing::Ciphertext::try_from(hx(&c["ct"]).as_slice()).unwrap();
            assert_eq!(dk.decapsulate(&ct).as_slice(), hx(&c["ss"]));
        }
    }
}

#[test]
fn xchacha20_poly1305_draft_03_a_3_1() {
    use chacha20poly1305::{
        aead::{Aead, KeyInit, Payload},
        XChaCha20Poly1305, XNonce,
    };
    let pt = hex::decode(concat!(
        "4c616469657320616e642047656e746c656d656e206f662074686520636c6173",
        "73206f66202739393a204966204920636f756c64206f6666657220796f75206f",
        "6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73",
        "637265656e20776f756c642062652069742e"
    ))
    .unwrap();
    let aad = hex::decode("50515253c0c1c2c3c4c5c6c7").unwrap();
    let key =
        hex::decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f").unwrap();
    let iv = hex::decode("404142434445464748494a4b4c4d4e4f5051525354555657").unwrap();
    let expected = hex::decode(concat!(
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb",
        "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452",
        "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9",
        "21f9664c97637da9768812f615c68b13b52e",
        // tag
        "c0875924c1c7987947deafd8780acf49"
    ))
    .unwrap();

    let cipher = XChaCha20Poly1305::new_from_slice(&key).unwrap();
    let nonce = XNonce::from_slice(&iv);
    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: &pt,
                aad: &aad,
            },
        )
        .unwrap();
    assert_eq!(ct, expected);
    let back = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &ct,
                aad: &aad,
            },
        )
        .unwrap();
    assert_eq!(back, pt);
}

#[test]
fn hkdf_rfc5869() {
    use hkdf::Hkdf;
    use sha2::Sha256;

    let a2_ikm: Vec<u8> = (0x00..=0x4f).collect();
    let a2_salt: Vec<u8> = (0x60..=0xaf).collect();
    let a2_info: Vec<u8> = (0xb0..=0xff).collect();
    // (IKM, salt, info, PRK, OKM)
    type Case<'a> = (&'a [u8], &'a [u8], &'a [u8], &'a str, &'a str);
    let cases: [Case; 3] = [
        (
            &[0x0b; 22],
            &hex::decode("000102030405060708090a0b0c").unwrap(),
            &hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap(),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        ),
        (
            &a2_ikm,
            &a2_salt,
            &a2_info,
            "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
            concat!(
                "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c",
                "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71",
                "cc30c58179ec3e87c14c01d5c1f3434f1d87"
            ),
        ),
        (
            &[0x0b; 22],
            &[],
            &[],
            "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
        ),
    ];
    for (i, (ikm, salt, info, prk, okm)) in cases.into_iter().enumerate() {
        let salt = (!salt.is_empty()).then_some(salt);
        let (got_prk, hk) = Hkdf::<Sha256>::extract(salt, ikm);
        assert_eq!(hex::encode(got_prk), prk, "A.{}", i + 1);
        let mut out = vec![0u8; okm.len() / 2];
        hk.expand(info, &mut out).unwrap();
        assert_eq!(hex::encode(out), okm, "A.{}", i + 1);
    }
}

#[test]
fn argon2id_rfc9106_5_3() {
    use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};

    let params = ParamsBuilder::new()
        .m_cost(32)
        .t_cost(3)
        .p_cost(4)
        .output_len(32)
        .data(AssociatedData::new(&[0x04; 12]).unwrap())
        .build()
        .unwrap();
    let argon2 =
        Argon2::new_with_secret(&[0x03; 8], Algorithm::Argon2id, Version::V0x13, params).unwrap();
    let mut tag = [0u8; 32];
    argon2
        .hash_password_into(&[0x01; 32], &[0x02; 16], &mut tag)
        .unwrap();
    assert_eq!(
        hex::encode(tag),
        "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
    );
}

#[test]
fn sha3_256_fips202_abc() {
    use sha3::{Digest, Sha3_256};
    assert_eq!(
        hex::encode(Sha3_256::digest(b"abc")),
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    );
}

/// Envelopes written by the v1 code (commit cb764f60) must keep opening until they expire.
mod frozen_v1 {
    use super::*;

    const UNUSED: SecretContext = SecretContext {
        id: "AAAAAAAAAAAAAAAAAAAAAA",
        ttl_seconds: 0,
        one_time: true,
        is_file: false,
    };

    fn classic(case: &Value) -> ClassicEncrypted {
        match serde_json::from_value::<EncryptedData>(case["envelope"].clone()).unwrap() {
            EncryptedData::Classic(c) => c,
            _ => panic!("expected a classic envelope"),
        }
    }

    #[test]
    fn link_secrets_open() {
        let v = vectors("format-v1.json");
        for name in ["classic", "classic_passphrase"] {
            let case = &v[name];
            let env = classic(case);
            assert_eq!(env.v, FORMAT_V1, "{name}");
            let key = base64_to_array::<32>(case["key"].as_str().unwrap()).unwrap();
            let text =
                decrypt_secret_string(&env, &key, &UNUSED, case["passphrase"].as_str()).unwrap();
            assert_eq!(text, case["plaintext"].as_str().unwrap(), "{name}");
        }
        let case = &v["classic_passphrase"];
        let key = base64_to_array::<32>(case["key"].as_str().unwrap()).unwrap();
        assert!(decrypt_secret(&classic(case), &key, &UNUSED, Some("wrong")).is_err());
    }

    #[test]
    fn request_replies_open() {
        let v = vectors("format-v1.json");
        let case = &v["request_reply"];
        let env = match serde_json::from_value::<EncryptedData>(case["envelope"].clone()).unwrap() {
            EncryptedData::Pqc(p) => p,
            _ => panic!("expected a pqc envelope"),
        };
        assert_eq!(env.v, FORMAT_V1);
        assert!(is_legacy_fingerprint(case["fingerprint"].as_str().unwrap()));
        let key = LegacyRequestKey::from_base64(
            case["ml_kem_seed"].as_str().unwrap(),
            case["x25519_secret"].as_str().unwrap(),
        )
        .unwrap();
        let ctx = ReplyContext {
            request_id: "AAAAAAAAAAAAAAAAAAAAAA",
            is_file: false,
        };
        let out = decrypt_reply(
            &env,
            ReplyKey::Legacy(&key),
            &ctx,
            case["passphrase"].as_str(),
        )
        .unwrap();
        assert_eq!(
            out.as_slice(),
            case["plaintext"].as_str().unwrap().as_bytes()
        );
    }
}

/// Format v2 frozen: any change to the KDF labels, associated data or envelope shape breaks
/// these. Regenerate only for a deliberate format change, with
/// `QS_WRITE_VECTORS=1 cargo test -p quantum-share-core --test kat frozen_v2`.
mod frozen_v2 {
    use super::*;
    use serde_json::json;

    const ID: &str = "cXVhbnR1bS1zaGFyZS12Mg";
    const REQUEST_ID: &str = "cmVxdWVzdC1mb3ItdjIhIQ";

    fn ctx(ttl: u32, one_time: bool, is_file: bool) -> SecretContext<'static> {
        SecretContext {
            id: ID,
            ttl_seconds: ttl,
            one_time,
            is_file,
        }
    }

    fn generate() -> Value {
        let link_key = [0x11u8; 32];
        let nonce = [0x22u8; 24];
        let salt = [0x33u8; 16];
        let plain = encrypt_secret_deterministic(
            b"v2 link secret",
            &ctx(3600, true, false),
            &link_key,
            &nonce,
            &salt,
            None,
        )
        .unwrap();
        let pass = encrypt_secret_deterministic(
            b"v2 link secret with passphrase",
            &ctx(604_800, false, true),
            &link_key,
            &nonce,
            &salt,
            Some("correct horse"),
        )
        .unwrap();

        let request = RequestKey::from_seed(&[0x44u8; 32]).unwrap();
        let pk = request.public_key();
        let reply = encrypt_reply_deterministic(
            b"v2 request reply",
            &pk,
            &ReplyContext {
                request_id: REQUEST_ID,
                is_file: false,
            },
            &[0x55u8; 64],
            &[0x66u8; 24],
            &[0x77u8; 16],
            Some("battery staple"),
        )
        .unwrap();

        json!({
            "note": "Format v2 frozen vectors. Fixed randomness: never reuse these values in real use.",
            "link": {
                "id": ID,
                "link_key": bytes_to_base64(&link_key),
                "retrieval_token": plain.retrieval_token,
                "retrieval_token_hash": plain.retrieval_token_hash,
                "plain": {
                    "ttl_seconds": 3600, "one_time": true, "is_file": false,
                    "plaintext": "v2 link secret",
                    "envelope": EncryptedData::Classic(plain.encrypted),
                },
                "passphrase": {
                    "ttl_seconds": 604800, "one_time": false, "is_file": true,
                    "passphrase": "correct horse",
                    "plaintext": "v2 link secret with passphrase",
                    "envelope": EncryptedData::Classic(pass.encrypted),
                },
            },
            "request": {
                "id": REQUEST_ID,
                "seed": bytes_to_base64(request.seed()),
                "public_key_sha3_256": hex::encode(<sha3::Sha3_256 as sha3::Digest>::digest(&pk)),
                "fingerprint": fingerprint(&pk),
                "collect_token": request.collect_token(),
                "reply_token": reply_token(&fingerprint(&pk)).unwrap(),
                "passphrase": "battery staple",
                "plaintext": "v2 request reply",
                "envelope": EncryptedData::Pqc(reply),
            },
        })
    }

    #[test]
    fn matches_frozen_file() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/format-v2.json");
        let generated = generate();
        if std::env::var_os("QS_WRITE_VECTORS").is_some() {
            let mut s = serde_json::to_string_pretty(&generated).unwrap();
            s.push('\n');
            std::fs::write(&path, s).unwrap();
        }
        let frozen = vectors("format-v2.json");
        assert_eq!(generated, frozen, "format v2 output changed");
    }

    #[test]
    fn frozen_envelopes_open() {
        let v = vectors("format-v2.json");
        let key = base64_to_array::<32>(v["link"]["link_key"].as_str().unwrap()).unwrap();
        for name in ["plain", "passphrase"] {
            let case = &v["link"][name];
            let EncryptedData::Classic(env) =
                serde_json::from_value(case["envelope"].clone()).unwrap()
            else {
                panic!()
            };
            let c = ctx(
                case["ttl_seconds"].as_u64().unwrap() as u32,
                case["one_time"].as_bool().unwrap(),
                case["is_file"].as_bool().unwrap(),
            );
            let out = decrypt_secret(&env, &key, &c, case["passphrase"].as_str()).unwrap();
            assert_eq!(
                out.as_slice(),
                case["plaintext"].as_str().unwrap().as_bytes()
            );
        }

        let r = &v["request"];
        let EncryptedData::Pqc(env) = serde_json::from_value(r["envelope"].clone()).unwrap() else {
            panic!()
        };
        let key = RequestKey::from_base64(r["seed"].as_str().unwrap()).unwrap();
        let out = decrypt_reply(
            &env,
            ReplyKey::XWing(&key),
            &ReplyContext {
                request_id: REQUEST_ID,
                is_file: false,
            },
            r["passphrase"].as_str(),
        )
        .unwrap();
        assert_eq!(out.as_slice(), b"v2 request reply");
        assert_eq!(
            reply_token_for_public_key(&key.public_key()),
            r["reply_token"].as_str().unwrap()
        );
    }
}
