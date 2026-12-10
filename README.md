# RustTokenization

Rust port of the Java JTokenisation library (`~/Dev/Java/JTokenisation1`).
With the same key, its tokens are byte-for-byte identical to the Java and Go (`gotokenization`) implementations.
A value tokenized in one language can be detokenized in another.

| Type | Algorithm | Deterministic |
|---|---|---|
| `data` | 31-round Feistel (HMAC-SHA512, modular add) over a 128-symbol alphabet, in 128-symbol blocks | yes |
| `number` | 3 rounds of keyed S-boxes over digit pairs (`java.util.Random` shuffle emulation) | yes |
| `longdata` | AES-128-CBC, zero IV, PKCS7, Base64 | yes |
| `encrypt` | AES-128-CTR, random IV, per-token key derived from the IV, Base64(IV ‖ ciphertext) | no |

## Build

```sh
make build      # cargo build --release
make test
make demo
```

## CLI

The flags are the same as the Go/Zig/Odin tools:

```sh
rtokenization -p policy.json -i input.txt -m TOKENIZE -o tokens.txt
rtokenization -p policy.json -i tokens.txt -m DETOKENIZE -c
rtokenization -p policies.json --policy-name ssn -i input.txt   # ROUNDTRIP check
```

Raw mode is for cross-language testing. It reads hex-encoded values from stdin, one per line, and writes hex-encoded results (or `ERR`):

```sh
printf '4111111111111111' | xxd -p | rtokenization raw NUMBER TOKENIZE <hexkey>
```

## Library

```rust
use rtokenization::{DataTokenProcessor, Tokenizer, PolicyLoader};

let t = DataTokenProcessor::new(&key);
let token = t.tokenize(b"George@acme.com")?;
assert_eq!(t.detokenize(&token)?, b"George@acme.com");

let policy = PolicyLoader::load_file("policy.json")?.remove(0);
let tokenizer = policy.create_tokenizer()?;   // applies symbol_table filter and offsets
```

## Compatibility notes

- **Bytes, not strings.**
  - Tokenizers work on bytes. Text is treated as ISO-8859-1, as the Java CLI reads and writes it, so one character is one byte.
  - Data tokens can contain bytes 0xA1–0xC2 (the extended Latin symbols). These are not valid UTF-8, so store tokens as bytes or Latin-1 text.
- **Keys are used as given, like Java and Go.**
  - Zig and Odin zero-pad the key to 32 bytes first, so `data` tokens only match them when the key is 32 bytes.
  - `encrypt` uses the Java/Go scheme. Zig and Odin use a different key derivation, so their `encrypt` tokens are not interchangeable with these.
- **Characters outside the alphabet** are encoded as symbol 0 in `data`, matching Java and Go. They do not survive a round trip.
- **`number` rejects non-digits** with an error, as Java does. Go silently produces garbage.
- **Java CLI quirk.** For `longdata` and `encrypt`, the Java CLI reads files as Latin-1 and then encrypts the string's UTF-8 bytes.
  - Non-ASCII input therefore gets double-encoded there.
  - Rust and Go encrypt the raw bytes. For ASCII input all three agree.
