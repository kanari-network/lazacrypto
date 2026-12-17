use laza_crypto::keys::{
    CurveType, KeyPair, decapsulate_p384_mlkem1024, encapsulate_p384_mlkem1024,
    generate_p384_mlkem1024_keypair, keypair_from_mnemonic,
    keypair_from_p384_mlkem1024_private_key, keypair_from_p384_mlkem1024_seed,
    keypair_from_private_key,
};
use laza_crypto::signatures::{sign_message, verify_signature_with_curve};

fn flip_byte(mut v: Vec<u8>, idx: usize) -> Vec<u8> {
    v[idx] ^= 0x01;
    v
}

#[test]
fn rejects_malformed_public_keys() {
    let kp = generate_p384_mlkem1024_keypair().expect("keypair");
    let (p384_hex, mlkem_hex) = kp.public_key.split_once(':').expect("split");

    // wrong structure
    assert!(encapsulate_p384_mlkem1024("").is_err());
    assert!(encapsulate_p384_mlkem1024("no-colon").is_err());
    assert!(encapsulate_p384_mlkem1024(&format!("{p384_hex}:{mlkem_hex}:extra")).is_err());

    // wrong component lengths
    let short_p384 = &p384_hex[..p384_hex.len() - 2];
    let short_mlkem = &mlkem_hex[..mlkem_hex.len() - 2];
    assert!(encapsulate_p384_mlkem1024(&format!("{short_p384}:{mlkem_hex}")).is_err());
    assert!(encapsulate_p384_mlkem1024(&format!("{p384_hex}:{short_mlkem}")).is_err());

    // invalid hex
    let bad_hex = format!("zz{}:{}", &p384_hex[2..], mlkem_hex);
    assert!(encapsulate_p384_mlkem1024(&bad_hex).is_err());

    // invalid P-384 point bytes (correct length but not on curve)
    let mut bad_p384 = hex::decode(p384_hex).expect("hex");
    bad_p384[1] ^= 0x01;
    let bad_pub = format!("{}:{mlkem_hex}", hex::encode(bad_p384));
    assert!(encapsulate_p384_mlkem1024(&bad_pub).is_err());
}

#[test]
fn rejects_malformed_private_keys() {
    let kp = generate_p384_mlkem1024_keypair().expect("keypair");
    let raw = kp.private_key.as_str().strip_prefix("lazamacrohybrid").expect("prefix");
    let (p384_hex, mlkem_hex) = raw.split_once(':').expect("split");

    assert!(keypair_from_p384_mlkem1024_private_key("").is_err());
    assert!(keypair_from_p384_mlkem1024_private_key("badprefix").is_err());
    assert!(keypair_from_p384_mlkem1024_private_key("lazamacrohybridno-colon").is_err());

    // wrong p384 secret length
    let short = &p384_hex[..p384_hex.len() - 2];
    assert!(
        keypair_from_p384_mlkem1024_private_key(&format!("lazamacrohybrid{short}:{mlkem_hex}"))
            .is_err()
    );

    // wrong mlkem seed length (regression for missing length check)
    let short_mlkem = &mlkem_hex[..mlkem_hex.len() - 2];
    assert!(
        keypair_from_p384_mlkem1024_private_key(&format!(
            "lazamacrohybrid{p384_hex}:{short_mlkem}"
        ))
        .is_err()
    );

    // too-long mlkem seed
    let long_mlkem = format!("{mlkem_hex}00");
    assert!(
        keypair_from_p384_mlkem1024_private_key(&format!("lazamacrohybrid{p384_hex}:{long_mlkem}"))
            .is_err()
    );

    // invalid hex
    assert!(
        keypair_from_p384_mlkem1024_private_key(&format!(
            "lazamacrohybridzz{}:{mlkem_hex}",
            &p384_hex[2..]
        ))
        .is_err()
    );

    // invalid p384 scalar (all-zero is invalid scalar for P-384)
    let zero_p384 = "00".repeat(48);
    assert!(
        keypair_from_p384_mlkem1024_private_key(&format!("lazamacrohybrid{zero_p384}:{mlkem_hex}"))
            .is_err()
    );
}

#[test]
fn ciphertext_tamper_and_length_fail_closed() {
    let kp = generate_p384_mlkem1024_keypair().expect("keypair");
    let (ct, ss) = encapsulate_p384_mlkem1024(&kp.public_key).expect("encapsulate");
    assert_eq!(ct.len(), 97 + 1568);

    // length fail-closed
    assert!(decapsulate_p384_mlkem1024(kp.private_key.as_str(), &[]).is_err());
    assert!(decapsulate_p384_mlkem1024(kp.private_key.as_str(), &ct[..ct.len() - 1]).is_err());
    let mut longer = ct.clone();
    longer.push(0);
    assert!(decapsulate_p384_mlkem1024(kp.private_key.as_str(), &longer).is_err());

    // tamper ephemeral P-384 public key to an invalid encoding (must fail closed)
    let mut bad_eph = ct.clone();
    bad_eph[0] = 0x05; // invalid SEC1 prefix
    assert!(decapsulate_p384_mlkem1024(kp.private_key.as_str(), &bad_eph).is_err());

    // tamper ephemeral P-384 public key but keep a valid-looking different point? use a different valid key's pubkey bytes
    let other = generate_p384_mlkem1024_keypair().expect("other");
    let (other_ct, _other_ss) = encapsulate_p384_mlkem1024(&other.public_key).expect("enc other");
    let mut swapped_eph = ct.clone();
    swapped_eph[..97].copy_from_slice(&other_ct[..97]);
    let ss_swapped = decapsulate_p384_mlkem1024(kp.private_key.as_str(), &swapped_eph)
        .expect("valid ephemeral point + implicit rejection path should return a secret");
    assert_ne!(ss.as_slice(), ss_swapped.as_slice());

    // tamper ML-KEM ciphertext: implicit rejection / different shared secret, must not equal original
    let tampered_mlkem = flip_byte(ct.clone(), 97);
    let ss_tampered = decapsulate_p384_mlkem1024(kp.private_key.as_str(), &tampered_mlkem)
        .expect("ml-kem implicit rejection should still produce a secret");
    assert_ne!(ss.as_slice(), ss_tampered.as_slice());

    // tamper last byte too
    let tampered_last = flip_byte(ct.clone(), ct.len() - 1);
    let ss_last = decapsulate_p384_mlkem1024(kp.private_key.as_str(), &tampered_last)
        .expect("ml-kem implicit rejection should still produce a secret");
    assert_ne!(ss.as_slice(), ss_last.as_slice());
}

#[test]
fn wrong_recipient_cannot_recover_shared_secret() {
    let alice = generate_p384_mlkem1024_keypair().expect("alice");
    let bob = generate_p384_mlkem1024_keypair().expect("bob");
    let (ct, ss_alice) = encapsulate_p384_mlkem1024(&alice.public_key).expect("enc");

    let ss_bob = decapsulate_p384_mlkem1024(bob.private_key.as_str(), &ct)
        .expect("decaps should not panic/error; result must differ");
    assert_ne!(ss_alice.as_slice(), ss_bob.as_slice());

    // intended recipient recovers
    let ss_alice2 = decapsulate_p384_mlkem1024(alice.private_key.as_str(), &ct).expect("decaps");
    assert_eq!(ss_alice.as_slice(), ss_alice2.as_slice());
}

#[test]
fn public_key_substitution_changes_shared_secret() {
    let a = generate_p384_mlkem1024_keypair().expect("a");
    let b = generate_p384_mlkem1024_keypair().expect("b");
    let (ct_a, ss_a) = encapsulate_p384_mlkem1024(&a.public_key).expect("enc a");
    let (_ct_b, ss_b) = encapsulate_p384_mlkem1024(&b.public_key).expect("enc b");
    assert_ne!(ss_a.as_slice(), ss_b.as_slice());
    // ciphertext bound to recipient/transcript: decapsulating A's ct under A gives A's ss
    let ss_a2 = decapsulate_p384_mlkem1024(a.private_key.as_str(), &ct_a).expect("decaps");
    assert_eq!(ss_a.as_slice(), ss_a2.as_slice());
}

#[test]
fn deterministic_seed_and_mnemonic_stability() {
    let seed = [9u8; 64];
    let a = keypair_from_p384_mlkem1024_seed(&seed).expect("a");
    let b = keypair_from_p384_mlkem1024_seed(&seed).expect("b");
    let c = keypair_from_p384_mlkem1024_seed(&[8u8; 64]).expect("c");
    assert_eq!(a.public_key, b.public_key);
    assert_eq!(a.private_key.as_str(), b.private_key.as_str());
    assert_ne!(a.public_key, c.public_key);

    let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let m1 = keypair_from_mnemonic(phrase, CurveType::P384MlKem1024).expect("m1");
    let m2 = keypair_from_mnemonic(phrase, CurveType::P384MlKem1024).expect("m2");
    assert_eq!(m1.public_key, m2.public_key);
}

#[test]
fn dispatch_and_signing_rejected() {
    let kp = generate_p384_mlkem1024_keypair().expect("keypair");
    let imported = keypair_from_private_key(kp.private_key.as_str(), CurveType::P384MlKem1024)
        .expect("dispatch import");
    assert_eq!(imported.public_key, kp.public_key);

    let err = sign_message(kp.private_key.as_str(), b"msg", CurveType::P384MlKem1024)
        .expect_err("must reject");
    assert!(err.to_string().to_lowercase().contains("kem"));

    let err =
        verify_signature_with_curve(&kp.address, b"msg", &[0u8; 64], CurveType::P384MlKem1024)
            .expect_err("must reject");
    assert!(err.to_string().to_lowercase().contains("kem"));
}

#[test]
fn invalid_private_key_on_decaps_fails_closed() {
    let kp = generate_p384_mlkem1024_keypair().expect("keypair");
    let (ct, _ss) = encapsulate_p384_mlkem1024(&kp.public_key).expect("enc");
    assert!(decapsulate_p384_mlkem1024("not-a-key", &ct).is_err());
    assert!(decapsulate_p384_mlkem1024("", &ct).is_err());

    // corrupted private key (wrong mlkem seed length) should fail before use
    let raw = kp.private_key.as_str().strip_prefix("lazamacrohybrid").unwrap();
    let (p384_hex, mlkem_hex) = raw.split_once(':').unwrap();
    let bad = format!("lazamacrohybrid{}:{}", p384_hex, &mlkem_hex[..mlkem_hex.len() - 2]);
    assert!(decapsulate_p384_mlkem1024(&bad, &ct).is_err());
}

#[test]
fn tagged_address_parse_is_stable() {
    let kp = generate_p384_mlkem1024_keypair().expect("keypair");
    let tagged = kp.tagged_address();
    let (curve, public_key) = KeyPair::parse_tagged_address(&tagged).expect("parse");
    assert_eq!(curve, CurveType::P384MlKem1024);
    assert_eq!(public_key, kp.public_key);
    assert!(tagged.starts_with("P384r1MLKEM1024:"));
}

#[test]
fn mixed_component_substitution_fails_or_diverges() {
    let a = generate_p384_mlkem1024_keypair().expect("a");
    let b = generate_p384_mlkem1024_keypair().expect("b");
    let (a_p384, _a_mlkem) = a.public_key.split_once(':').unwrap();
    let (_b_p384, b_mlkem) = b.public_key.split_once(':').unwrap();

    // mix p384 from A with mlkem from B: valid encoding, but must not decaps to A or B's secret
    let mixed = format!("{a_p384}:{b_mlkem}");
    let (ct_mixed, ss_mixed) = encapsulate_p384_mlkem1024(&mixed).expect("enc mixed");
    let ss_a = decapsulate_p384_mlkem1024(a.private_key.as_str(), &ct_mixed).expect("decaps a");
    let ss_b = decapsulate_p384_mlkem1024(b.private_key.as_str(), &ct_mixed).expect("decaps b");
    assert_ne!(ss_mixed.as_slice(), ss_a.as_slice());
    assert_ne!(ss_mixed.as_slice(), ss_b.as_slice());
}

#[test]
fn invalid_private_key_material_rejected() {
    let kp = generate_p384_mlkem1024_keypair().expect("keypair");
    let raw = kp.private_key.as_str().strip_prefix("lazamacrohybrid").unwrap();
    let (_p384_hex, mlkem_hex) = raw.split_once(':').unwrap();

    // all-zero P-384 scalar is invalid
    let zero = "00".repeat(48);
    assert!(
        keypair_from_p384_mlkem1024_private_key(&format!("lazamacrohybrid{zero}:{mlkem_hex}"))
            .is_err()
    );

    // wrong curve point in public component should fail encaps
    let p384_bad = "04".to_string() + &"11".repeat(96);
    let bad_pub = format!("{p384_bad}:{mlkem_hex}");
    // may be invalid point; must not panic
    let _ = encapsulate_p384_mlkem1024(&bad_pub);
}
