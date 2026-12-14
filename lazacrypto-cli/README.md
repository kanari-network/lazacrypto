# lazacrypto-cli

Command-line interface for `laza-crypto` (and `lazacrypto-derive`),
built with `clap` (derive API) for argument parsing.

Build/run (from the repository root):

```bash
cargo run -p lazacrypto-cli -- --help
```

## Commands

```bash
# Hash text or a file (default algo: sha3-256)
lazacrypto-cli hash "hello"
lazacrypto-cli hash --algo blake3 --file Cargo.toml
lazacrypto-cli hash --file - < Cargo.toml

# Generate a keypair (default curve: K256)
lazacrypto-cli keygen
lazacrypto-cli keygen --curve Ed25519Dilithium3

# Mnemonic: generate, or derive a keypair from one
lazacrypto-cli mnemonic --words 24
lazacrypto-cli from-mnemonic --curve K256 abandon abandon ... about

# Address from a private key
lazacrypto-cli address --curve K256 <private-key>

# Sign / verify (verify needs a tagged address, e.g. K256:0x...)
lazacrypto-cli sign --curve K256 --private-key <key> "hello world"
lazacrypto-cli verify --address K256:0x... --signature <hex> "hello world"

# Domain-separated seed derivation (lazacrypto-derive, SHAKE256)
lazacrypto-cli derive-seed --label K256 <bip39-seed-hex>
```

Exit codes: `0` success (for `verify`: signature valid), `1` invalid
signature, `2` usage/runtime error. Run with `--help` for the full list
of curves and hash algorithms.
