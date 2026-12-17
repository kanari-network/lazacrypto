use laza_crypto::keys::{
    CurveType, KeyPair, decapsulate_p384_mlkem1024, encapsulate_p384_mlkem1024,
    generate_p384_mlkem1024_keypair, keypair_from_mnemonic,
    keypair_from_p384_mlkem1024_private_key, keypair_from_p384_mlkem1024_seed,
};
use laza_crypto::signatures::{sign_message, verify_signature_with_curve};

#[test]
fn p384_mlkem1024_keypair_roundtrip_and_kem() {
    let kp = generate_p384_mlkem1024_keypair().expect("keypair");
    assert_eq!(kp.curve_type, CurveType::P384MlKem1024);
    assert!(kp.public_key.contains(':'));
    assert!(kp.private_key.as_str().starts_with("lazamacrohybrid"));

    let (ct, ss1) = encapsulate_p384_mlkem1024(&kp.public_key).expect("encapsulate");
    let ss2 = decapsulate_p384_mlkem1024(kp.private_key.as_str(), &ct).expect("decapsulate");
    assert_eq!(ss1.as_slice(), ss2.as_slice());
    assert_eq!(ct.len(), 97 + 1568);
}

#[test]
fn p384_mlkem1024_import_private_key() {
    let kp = generate_p384_mlkem1024_keypair().expect("keypair");
    let imported =
        keypair_from_p384_mlkem1024_private_key(kp.private_key.as_str()).expect("import");
    assert_eq!(imported.public_key, kp.public_key);
    assert_eq!(imported.address, kp.address);
    assert_eq!(imported.curve_type, CurveType::P384MlKem1024);
}

#[test]
fn p384_mlkem1024_seed_and_mnemonic_are_deterministic() {
    let seed = [7u8; 64];
    let a = keypair_from_p384_mlkem1024_seed(&seed).expect("seed a");
    let b = keypair_from_p384_mlkem1024_seed(&seed).expect("seed b");
    assert_eq!(a.public_key, b.public_key);
    assert_eq!(a.private_key.as_str(), b.private_key.as_str());

    let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let m1 = keypair_from_mnemonic(phrase, CurveType::P384MlKem1024).expect("mnemonic a");
    let m2 = keypair_from_mnemonic(phrase, CurveType::P384MlKem1024).expect("mnemonic b");
    assert_eq!(m1.public_key, m2.public_key);
}

#[test]
fn p384_mlkem1024_rejects_signing() {
    let kp = generate_p384_mlkem1024_keypair().expect("keypair");
    let err = sign_message(kp.private_key.as_str(), b"hello", CurveType::P384MlKem1024)
        .expect_err("signing must fail");
    let msg = err.to_string();
    assert!(msg.to_lowercase().contains("kem"));

    let err =
        verify_signature_with_curve(&kp.address, b"hello", &[0u8; 64], CurveType::P384MlKem1024)
            .expect_err("verify fail");
    assert!(err.to_string().to_lowercase().contains("kem"));
}

#[test]
fn p384_mlkem1024_wrong_ciphertext_length_fails_closed() {
    let kp = generate_p384_mlkem1024_keypair().expect("keypair");
    let err = decapsulate_p384_mlkem1024(kp.private_key.as_str(), &[0u8; 10]).expect_err("len");
    let _ = err;
}

#[test]
fn p384_mlkem1024_tagged_address_roundtrip() {
    let kp = generate_p384_mlkem1024_keypair().expect("keypair");
    let tagged = kp.tagged_address();
    let (curve, public_key) = KeyPair::parse_tagged_address(&tagged).expect("parse");
    assert_eq!(curve, CurveType::P384MlKem1024);
    assert_eq!(public_key, kp.public_key);
}
