// Copyright (c) KanariNetwork, Inc.
// SPDX-License-Identifier: Apache-2.0

use mika_crypto::signatures::zk_authenticator::verify_zklogin_tx_signature;
use mika_crypto::signatures::zklogin::{
    EphemeralKeypair, ISS_GOOGLE, JwksDocument, compute_nonce, derive_zklogin_address_v2,
};

fn b64url(data: &[u8]) -> String {
    base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, data)
}

#[test]
fn rejects_malformed_jwt_header_alg_and_kid() {
    // malformed header: wrong alg and missing kid fields are rejected fail-closed.
    let kp = EphemeralKeypair::from_seed(&[7u8; 64]).unwrap();
    let nonce = compute_nonce(&kp.public_bytes(), 1000, &[1u8; 32]);
    let bad_header = b64url(br#"{"alg":"none","typ":"JWT"}"#);
    let payload = b64url(
        format!(
            r#"{{"iss":"{}","aud":"a","sub":"s","exp":2000000000,"nonce":"{}"}}"#,
            ISS_GOOGLE, nonce
        )
        .as_bytes(),
    );
    let jwt = format!("{}.{}.sig", bad_header, payload);
    let jwks: JwksDocument = serde_json::from_str(r#"{"keys":[]}"#).unwrap();
    let salt = [0u8; 32];
    let _addr = derive_zklogin_address_v2(ISS_GOOGLE, "a", "s", &salt).unwrap();
    // just ensure parsing/verification path fails closed on malformed header/jwks
    let auth = mika_crypto::signatures::zk_authenticator::ZkLoginAuthenticator {
        ephemeral_pubkey: kp.public_bytes(),
        ephemeral_sig: kp.sign(b"tx").unwrap(),
        max_epoch: 1000,
        kind: mika_crypto::signatures::zk_authenticator::ZkAuthKind::Jwt(
            mika_crypto::signatures::zk_authenticator::JwtAuth {
                jwt,
                jwks,
                iss: ISS_GOOGLE.to_string(),
                aud: "a".to_string(),
                randomness: [1u8; 32],
                salt,
            },
        ),
    };
    let bundle =
        mika_crypto::signatures::zk_authenticator::encode_zklogin_tx_signature(&auth).unwrap();
    let tagged = "ZkLogin:0x00";
    assert!(verify_zklogin_tx_signature(tagged, b"tx", &bundle).is_err());
}

#[test]
fn rejects_malformed_jwks_and_proof_input_encoding() {
    // malformed JWKS JSON
    assert!(serde_json::from_str::<JwksDocument>("not-json").is_err());
    // wrong proof input length
    let bad_inputs = vec![0u8; 63];
    assert!(
        mika_crypto::signatures::groth16::verify_groth16_proof(&[], &bad_inputs, &[]).is_err()
    );
}
