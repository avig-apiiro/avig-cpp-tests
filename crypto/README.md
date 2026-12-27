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
| XSalsa20-Poly1305 (NaCl secretbox/box) | `xsalsa20-poly1305/` | | |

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

## Decisions

- ChaCha8/ChaCha12 stay under ChaCha20: LIM derives symmetric strength from key length only, so splitting changes nothing.
- libsodium `secretbox_xchacha20poly1305_*` / `box_curve25519xchacha20poly1305_*` count as ChaCha20-Poly1305.
- NaCl/libsodium secretbox and box get the new `XSalsa20-Poly1305` label (`xsalsa20-poly1305/` lists the LIM-side
  registration it needs). Box encrypt/decrypt calls carry both the AEAD label and EC; keypair/beforenm calls are EC only
  (same split for the xchacha box in `chacha20-poly1305/`).
- EC follows Go/.NET: ECDSA keygen/sign/verify, ECDH, bare EC keygen, X25519/X448. EdDSA is not EC.
- C++ uses the `DESede` label, not .NET's `TripleDES`.
- CAST-256 uses the `CAST` label, with `ParameterSet=CAST-256` where the call names the variant.
- ECDSA also gets a C++ DigitalSignature "Elliptic Curve" usage, as Go and Python do (see `ec/RESEARCH.md`).
- A pure ML-KEM name (`"MLKEM768"`) is ML-KEM unless there is proof of TLS: it is a direct argument of a TLS group setter,
  or the symbol is TLS-only (`SSL_GROUP_MLKEM*`, `WOLFSSL_ML_KEM_*`, Botan `TLS::Group_Params`). See `ml-kem/RESEARCH.md`.

