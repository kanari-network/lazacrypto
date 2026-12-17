use laza_crypto::keys::{CurveType, generate_keypair};
use std::str::FromStr;

#[test]
fn every_curve_type_has_parse_display_and_basic_behavior() {
    let all = [
        CurveType::K256,
        CurveType::P256,
        CurveType::P384,
        CurveType::P521,
        CurveType::Ed25519,
        CurveType::Dilithium2,
        CurveType::Dilithium3,
        CurveType::Dilithium5,
        CurveType::SphincsPlusSha256Robust,
        CurveType::FnDsa512,
        CurveType::FnDsa1024,
        CurveType::MlKem512,
        CurveType::MlKem768,
        CurveType::MlKem1024,
        CurveType::Ed25519Dilithium3,
        CurveType::K256Dilithium3,
        CurveType::P384MlKem1024,
        CurveType::ZkLogin,
    ];

    for curve in all {
        let name = curve.to_string();
        let parsed = CurveType::from_str(&name).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(parsed, curve);

        match curve {
            CurveType::ZkLogin => {
                assert!(generate_keypair(curve).is_err());
            }
            _ => {
                let kp = generate_keypair(curve).unwrap_or_else(|e| panic!("{name}: {e:?}"));
                assert_eq!(kp.curve_type, curve);
                assert!(!kp.address.is_empty());
                assert!(!kp.public_key.is_empty());
            }
        }
    }
}
