# lazacrypto-wasm

WebAssembly (`wasm-bindgen`) bindings for `laza-crypto` and `lazacrypto-derive`,
for use from JavaScript / Web apps.

## Build

```bash
wasm-pack build lazacrypto-wasm --target web      # or: --target bundler / --target nodejs
```

This produces `lazacrypto-wasm/pkg/` with the JS glue and `.wasm` binary.
A plain `cargo build -p lazacrypto-wasm --target wasm32-unknown-unknown`
also works (raw `.wasm` without JS glue — use wasm-pack for JS consumption).

Randomness (`keygenJson`) uses the browser's `Crypto.getRandomValues`
via getrandom's wasm backend, so pages must run in a secure context
(HTTPS or localhost).

## Usage (target: web)

```js
import init, {
  hashHex, keygenJson, keypairFromMnemonicJson,
  signHex, verifyBool, deriveSeedHex, version,
} from "./pkg/lazacrypto_wasm.js";

await init();
console.log(version());

const digest = hashHex(new TextEncoder().encode("hello"), "sha3-256");

const kp = JSON.parse(keygenJson()); // default curve: K256Dilithium3 (hybrid)
// { curve, private_key, public_key, address, tagged_address }

const msg = new TextEncoder().encode("hello world");
const sig = signHex(kp.private_key, undefined, msg); // curve defaults to K256Dilithium3
const ok = verifyBool(kp.tagged_address, sig, msg); // true
```

## Web demo

Prerequisite: build the web target once (produces `pkg-web/`):

```bash
wasm-pack build lazacrypto-wasm --target web --out-dir pkg-web
```

Serve the repository root over HTTP (opening via `file://` will fail —
the `.wasm` file is fetched):

```bash
python -m http.server 8000
# then open http://localhost:8000/lazacrypto-wasm/web-demo.html
```

The demo page covers every command: `hashHex` (all algorithms),
`keygenJson` (all curves, default `K256Dilithium3`), `generateMnemonic`,
`keypairFromMnemonicJson`, `keypairFromPrivateKeyJson`,
`signHex`/`verifyBool`, and `deriveSeedHex`.
Localhost counts as a secure context, so key generation works there.

## API

| JS function | Description |
|---|---|
| `version()` | Package version string |
| `hashHex(data, algo?)` | Hash bytes → hex digest (algo default `sha3-256`) |
| `keygenJson(curve?)` | Random keypair → JSON string (default curve: `K256Dilithium3`) |
| `keypairFromMnemonicJson(phrase, curve?)` | Keypair from BIP39 phrase → JSON string (default: `K256Dilithium3`) |
| `signHex(privateKey, curve?, message)` | Sign → hex signature (curve optional, default `K256Dilithium3`) |
| `verifyBool(address, signatureHex, message)` | Verify against tagged address → boolean |
| `encapsulateJson(publicKey, curve?)` | ML-KEM encapsulate → JSON `{ciphertext, shared_secret}` (default `MlKem768`) |
| `decapsulateHex(privateKey, ciphertextHex, curve?)` | ML-KEM decapsulate → shared secret hex (default `MlKem768`) |
| `generateMnemonic(words?)` | New BIP39 phrase (12 words default, or 24) |
| `keypairFromPrivateKeyJson(privateKey, curve?)` | Keypair/address from a private key → JSON string |
| `deriveSeedHex(seedHex, label, outLen?)` | `lazacrypto-derive` sub-seed derivation → hex |

## Known limitation

The secp256k1 recovery / BIP-340 Schnorr helpers
(`signatures::secp256k1_helpers`) depend on the C `secp256k1-sys` FFI and
are stubbed (return errors) on wasm32. Everything else — hashing, key
generation, signing/verifying incl. post-quantum and hybrid schemes —
works on wasm.
