# C++ crypto algorithm samples (EncryptionAlgorithm)

One directory per LIM `EncryptionAlgorithm` label. Each has a `RESEARCH.md` (libraries, exact detection facts, traps,
rule sketches, what was compile-checked) and one sample directory per library. Every sample file starts with an
`Expected EncryptionAlgorithm usages` / `Expected NOT detected` block; `not_*.cpp` files hold the false-positive traps.

| Label | Directory | Label | Directory |
|---|---|---|---|
| AES | `aes/` | MD5 | `md5/` |
| ChaCha20 | `chacha20/` | SHA-1 | `sha-1/` |
| ChaCha20-Poly1305 | `chacha20-poly1305/` | SHA-256 | `sha-256/` |
| DES | `des/` | SHA-384 | `sha-384/` |
| DESede (also covers Dotnet's TripleDES) | `desede/` | SHA-512 | `sha-512/` |
| Blowfish | `blowfish/` | SHA-512/256 | `sha-512-256/` |
| RC2 | `rc2/` | SHA3-256 (SHA-3 family-wide facts) | `sha3-256/` |
| RC4 | `rc4/` | SHA3-384 | `sha3-384/` |
| RC5 | `rc5/` | SHA3-512 | `sha3-512/` |
| CAST | `cast/` | SHAKE128 (SHAKE family-wide facts) | `shake128/` |
| Salsa20 | `salsa20/` | SHAKE256 | `shake256/` |
| RSA | `rsa/` | BLAKE3 | `blake3/` |
| EC | `ec/` | ML-KEM | `ml-kem/` |
| DH | `dh/` | Hybrid-ML-KEM | `hybrid-ml-kem/` |

## Engine capabilities the C++ extractor needs (found across several labels)

- Method rules at all: every existing `Cpp.*.json` config matches on includes only.
- Identifier references that are not calls: function pointers (`= EVP_aes_256_ctr;`), constants in struct/array
  initializers (`CALG_RC4`, `CKM_RC5_*`, TLS group ids), enum arguments (`QCryptographicHash::Md5`).
- String-argument regexes, anchored at both ends: names are prefixes of each other (`ChaCha20` / `ChaCha20-Poly1305`,
  `SHA-512` / `SHA512-256`, `MLKEM768` / `X25519MLKEM768`, `SHA-384` / `SHA3-384`). Case rules differ per library
  (OpenSSL 3 case-insensitive; Botan, Mbed TLS, BoringSSL case-sensitive).
- Argument-value checks on shared calls: `mbedtls_sha512_starts(ctx, 1)` is SHA-384, `mbedtls_sha256(.., 1)` is
  SHA-224, Mbed TLS / PSA key types shared by DES/3DES and ChaCha20/ChaCha20-Poly1305.
- Same-function context: `EVP_PKEY_derive` is EC only with an EC marker in the function (`ec/`); tiny_sha3 SHAKE needs
  `shake_xof` next to `sha3_init` (`shake*/`).
- Matching inside `#ifdef` blocks (`OPENSSL_NO_RC5` and similar guards around legacy ciphers).
- Include gating by library directory, not the exact header: C headers arrive indirectly (`openssl/ssl.h`, `sodium.h`).

## Open decisions for the owner

- ChaCha8/ChaCha12 under the ChaCha20 label (samples count them, as Node does).
- libsodium `secretbox_xchacha20poly1305_*` / `box_curve25519xchacha20poly1305_*` as ChaCha20-Poly1305 (samples count them; Node does not).
- XSalsa20-Poly1305 secretbox: not Salsa20 in the samples; would need a new label.
- CAST-256 under CAST with `ParameterSet=CAST-256`.
- Pure ML-KEM TLS group strings (`"MLKEM768"`): `ml-kem/` treats them as TLS `TlsGroups`, not the ML-KEM label.
- EC scope follows the newer configs (ECDH/X25519/X448/ECIES/HPKE); ECDSA/EdDSA are negatives, unlike Go/.NET.
