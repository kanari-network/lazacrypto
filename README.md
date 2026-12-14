# mika-crypto

Cryptographic primitives split out of `kanari-crypto`:

- `hashs` — SHA2/SHA3/SHAKE, BLAKE2/3, Keccak, RIPEMD, Argon2id password hashing/KDF
- `keys` — classical/PQC/hybrid key generation, formats & prefixes, mnemonic handling, KEM types
- `signatures` — Ed25519, secp256k1, P-256, RSA, ML-DSA, SLH-DSA, FN-DSA, ML-KEM providers, hybrid schemes, batch verification, Groth16 public inputs, zkLogin (JWT/JWKS parsing, address derivation, authenticator)

`kanari-crypto` re-exports these modules (`kanari_crypto::{hashs, keys, signatures}`) and layers product concerns on top: keystore, wallet, backup, audit log, encryption, HD wallet, key rotation.

Dependency versions are pinned directly in this crate's `Cargo.toml`
(no workspace inheritance), matching the versions previously resolved
through the root workspace.
