# ChaCha20-Poly1305 in C++ - detection research

## Summary

ChaCha20-Poly1305 is the AEAD that combines the ChaCha20 stream cipher with the Poly1305 one-time MAC (RFC 8439,
formerly RFC 7539). It always uses a 256-bit key and a 128-bit tag. Three nonce variants exist: the original
(DJB/"legacy", 64-bit nonce), the IETF one (96-bit nonce, the RFC 8439 one and the one TLS uses) and XChaCha20-Poly1305
(192-bit nonce, draft-irtf-cfrg-xchacha). All three map to the single LIM label **`ChaCha20-Poly1305`** with
`KeyLength=256`, which is what every existing config does (Java, Go, Rust, Python, Node, .NET, Kotlin, Scala). No
existing config records the nonce variant; the samples note it as `Variant=` only for information. Plain ChaCha20 (no
Poly1305) is the separate label `ChaCha20`, researched by another agent; the shared symbols are listed under
[Overlap with plain ChaCha20](#overlap-with-plain-chacha20).

Parity reference (existing non-C++ configs): Node maps libsodium `crypto_aead_chacha20poly1305_*`,
`crypto_aead_chacha20poly1305_ietf_*`, `crypto_aead_xchacha20poly1305_ietf_*` and `crypto_secretstream_xchacha20poly1305_*`
to this label, and Node `createCipheriv("chacha20-poly1305")` (OpenSSL name). Rust maps `openssl::Cipher::chacha20_poly1305`
and ring `CHACHA20_POLY1305`. Java maps `Cipher.getInstance("ChaCha20-Poly1305")` via `ArgumentParsing: CryptoRecipe`.

## Libraries chosen

| Library | Version checked | Headers to include | Why chosen |
|---|---|---|---|
| OpenSSL 3.x (+ BoringSSL / LibreSSL `EVP_AEAD`) | OpenSSL 3.5.2 local, master (4.2-dev) names.h; BoringSSL main; LibreSSL master | `openssl/evp.h`, `openssl/obj_mac.h`, `openssl/hpke.h`; BoringSSL `openssl/aead.h`; LibreSSL `openssl/evp.h` | Default crypto library on every distro; BoringSSL ships in Chromium/gRPC/Envoy and has a different (EVP_AEAD) API for this algorithm |
| libsodium | 1.0.18 local headers, upstream 1.0.24 | `sodium.h` (or `sodium/crypto_aead_*.h`) | The most common way to get ChaCha20-Poly1305 / XChaCha20-Poly1305 outside TLS; packaged everywhere, used by many C++ apps |
| Crypto++ | 8.9.0 (master) | `cryptopp/chachapoly.h` | Most widely used C++-native crypto library; named class templates |
| Botan | 3.14.1 (master), 2.19.5 | `botan/aead.h`, `botan/cipher_mode.h`, `botan/filters.h`, `botan/ffi.h`; Botan 2 also `botan/chacha20poly1305.h` | Second C++-native library; string-named only in Botan 3 |
| Mbed TLS | 3.6.8 LTS, 4.x / TF-PSA-Crypto development | `mbedtls/chachapoly.h`, `mbedtls/cipher.h`, `psa/crypto.h` | Dominant embedded/IoT TLS stack, common in C++ firmware; API changed in 4.x |

Not sampled, but implement it and are worth a rule (verified against upstream headers, see [Other libraries](#other-libraries)):
wolfSSL, libgcrypt, Nettle, Monocypher, Windows CNG.

## Per-library detection facts

### OpenSSL 3.x / 1.1.x (`openssl/evp`)

Named by symbol:
- `EVP_chacha20_poly1305()` -> `const EVP_CIPHER*`. Present since 1.1.0, not deprecated, no `OPENSSL_NO_DEPRECATED`
  guard. Also used as a function pointer (`const EVP_CIPHER* (*)(void) = EVP_chacha20_poly1305;`) without a call.
- `EVP_get_cipherbynid(NID_chacha20_poly1305)` - `NID_chacha20_poly1305` (1018) is in `openssl/obj_mac`.
- `SN_chacha20_poly1305` = `"ChaCha20-Poly1305"`, `LN_chacha20_poly1305` = `"chacha20-poly1305"` (macros in
  `openssl/obj_mac`), usually passed to `EVP_get_cipherbyname`.

Named by string:
- `EVP_CIPHER_fetch(OSSL_LIB_CTX*, const char* algorithm, const char* properties)` (3.0+), argument index 1.
- `EVP_get_cipherbyname(const char*)` (all versions), argument index 0.
- Accepted names: provider name `"ChaCha20-Poly1305"` (`PROV_NAMES_ChaCha20_Poly1305`) and the object long name
  `"chacha20-poly1305"`. OpenSSL 3 name lookup is **case-insensitive** (run-checked on 3.5.2: `ChaCha20-Poly1305`,
  `chacha20-poly1305`, `CHACHA20-POLY1305` all resolve for both functions; Botan's `ChaCha20Poly1305` does not). No OID alias.
  Suggested regex: `(?i)^chacha20-poly1305$`.
- `OSSL_HPKE_str2suite("x25519,hkdf-sha256,chacha20-poly1305", &suite)` (3.2+): the AEAD is the third comma
  separated field; `OSSL_HPKE_AEADSTR_CP` = `"chacha20-poly1305"`. Optional rule.
- `OSSL_HPKE_AEAD_ID_CHACHA_POLY1305` (0x0003) inside an `OSSL_HPKE_SUITE` aggregate initializer - not a call; optional.

Properties: `KeyLength=256` is fixed. The IV length (12) can be set with `EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, ...)`
- not a property LIM records. There is no XChaCha variant in OpenSSL.

Deprecated/low-level API: none. OpenSSL never exported a public low-level ChaCha20-Poly1305 API (its `crypto/chacha.h`
is internal and not installed). Only `EVP_*` matters.

### BoringSSL / LibreSSL (`openssl/aead` in BoringSSL, `openssl/evp` in LibreSSL)

- `EVP_aead_chacha20_poly1305()` and `EVP_aead_xchacha20_poly1305()` -> `const EVP_AEAD*`, passed to
  `EVP_AEAD_CTX_init`, `EVP_AEAD_CTX_new`, `EVP_AEAD_key_length`, ... Named by symbol.
- BoringSSL has **no** `EVP_chacha20_poly1305()` `EVP_CIPHER` and its `EVP_get_cipherbyname` does not know the name;
  LibreSSL has both `EVP_chacha20_poly1305()` (EVP_CIPHER) and the `EVP_aead_*` getters, all in `openssl/evp.h`.
- C++ wrappers (BoringSSL only): `bssl::ScopedEVP_AEAD_CTX` (stack RAII), `bssl::UniquePtr<EVP_AEAD_CTX>`. They do not
  name the algorithm; the `EVP_aead_*` getter beside them does.

### libsodium (`sodium`, or `sodium/<name>` when a sub-header is included directly)

All named by symbol (C functions, no namespace). Each prefix covers the listed suffixes:

| Prefix | Functions | Variant |
|---|---|---|
| `crypto_aead_chacha20poly1305_ietf_` | `keygen`, `encrypt`, `decrypt`, `encrypt_detached`, `decrypt_detached` | IETF, 96-bit nonce |
| `crypto_aead_chacha20poly1305_` | `keygen`, `encrypt`, `decrypt`, `encrypt_detached`, `decrypt_detached` | original, 64-bit nonce |
| `crypto_aead_xchacha20poly1305_ietf_` | `keygen`, `encrypt`, `decrypt`, `encrypt_detached`, `decrypt_detached` | XChaCha, 192-bit nonce |
| `crypto_secretstream_xchacha20poly1305_` | `keygen`, `init_push`, `push`, `init_pull`, `pull`, `rekey` | XChaCha-based stream |
| `crypto_secretbox_xchacha20poly1305_` | `easy`, `open_easy`, `detached`, `open_detached` | XChaCha secretbox (not in `--enable-minimal` builds) |
| `crypto_box_curve25519xchacha20poly1305_` | `keypair`, `seed_keypair`, `easy`, `open_easy`, `detached`, `open_detached`, `beforenm`, `easy_afternm`, `open_easy_afternm`, `detached_afternm`, `open_detached_afternm`, `seal`, `seal_open` | X25519 + XChaCha box (not in minimal builds) |

- Size getters/constants (`*_keybytes()`, `*_npubbytes()`, `*_abytes()`, `*_KEYBYTES`, `*_IETF_NPUBBYTES`, `*_ABYTES`,
  `*_messagebytes_max`, secretstream `*_TAG_*`, `*_HEADERBYTES`) and the type `crypto_secretstream_xchacha20poly1305_state`
  only accompany a real call; do not report them alone.
- Header files (for `Imports` when included directly): `sodium/crypto_aead_chacha20poly1305`,
  `sodium/crypto_aead_xchacha20poly1305`, `sodium/crypto_secretstream_xchacha20poly1305`,
  `sodium/crypto_secretbox_xchacha20poly1305`, `sodium/crypto_box_curve25519xchacha20poly1305`. Real code includes
  `<sodium.h>` almost always, which is not specific.
- Properties: `KeyLength=256` fixed. Variant is in the function name.
- Decision (owner): `secretbox_xchacha20poly1305_*` and `box_curve25519xchacha20poly1305_*` count as ChaCha20-Poly1305
  (XChaCha20-Poly1305 with the secretbox construction; box adds X25519). This goes beyond the Node config, which covers
  `aead_*` and `secretstream_*` only.
  Key-only box calls (`*_keypair`, `*_seed_keypair`, `*_beforenm`) are EC (X25519) only; the encrypt/decrypt box calls
  carry both ChaCha20-Poly1305 and EC. This is the same split `xsalsa20-poly1305/` uses for `crypto_box_*`.
- C++ shapes: function pointer to an `encrypt` (`AeadSealFn seal = &crypto_aead_xchacha20poly1305_ietf_encrypt;`),
  `using StreamState = crypto_secretstream_xchacha20poly1305_state;`.

### Crypto++ (`cryptopp/chachapoly`, Debian/Ubuntu also `crypto++/chachapoly`)

Named by type (namespace `CryptoPP`), since Crypto++ 8.1:
- `CryptoPP::ChaCha20Poly1305::Encryption`, `CryptoPP::ChaCha20Poly1305::Decryption` (IETF, 96-bit nonce).
- `CryptoPP::XChaCha20Poly1305::Encryption`, `CryptoPP::XChaCha20Poly1305::Decryption` (192-bit nonce).
- `ChaCha20Poly1305` / `XChaCha20Poly1305` are structs whose nested `Encryption`/`Decryption` are typedefs of
  `ChaCha20Poly1305_Final<true|false>` / `XChaCha20Poly1305_Final<true|false>` (base classes `ChaCha20Poly1305_Base`,
  `XChaCha20Poly1305_Base`). Direct use of `_Final<bool>` is rare but legal.
- Usage pattern: declare a variable of that type (default constructor), then `SetKeyWithIV`, `EncryptAndAuthenticate` /
  `DecryptAndVerify`, or wrap it in `AuthenticatedEncryptionFilter` / `AuthenticatedDecryptionFilter`. The **type of a
  declaration** is the signal; method calls are generic.
- C++ shapes in the sample: `using namespace CryptoPP;` + unqualified `ChaCha20Poly1305::Encryption`; `using AeadEnc =
  CryptoPP::ChaCha20Poly1305::Encryption;`; `auto dec = CryptoPP::XChaCha20Poly1305::Decryption();`;
  `std::make_unique<CryptoPP::XChaCha20Poly1305::Encryption>()`; the scheme as a template argument
  (`SealWith<CryptoPP::ChaCha20Poly1305>(...)` with `typename Scheme::Encryption` inside).
- `AlgorithmName()` returns `"ChaCha20/Poly1305"` / `"XChaCha20/Poly1305"`; there is no string factory, so strings never
  select this cipher.
- Properties: `KeyLength=256` fixed (`MinKeyLength == MaxKeyLength == 32`).

### Botan (`botan/aead`, `botan/cipher_mode`, `botan/filters`, `botan/ffi`)

Botan 3 - named only by string, exactly `"ChaCha20Poly1305"` (case-sensitive `==` compare in `AEAD_Mode::create`; no
hyphen, no alias):
- `Botan::AEAD_Mode::create(algo, Botan::Cipher_Dir, provider = "")`, `Botan::AEAD_Mode::create_or_throw(...)` - arg 0.
- `Botan::Cipher_Mode::create(...)`, `Botan::Cipher_Mode::create_or_throw(...)` - arg 0 (delegates to `AEAD_Mode::create`).
- Deprecated free functions `Botan::get_aead(name, dir)`, `Botan::get_cipher_mode(name, dir, provider)` - arg 0.
- Pipe filters: `Botan::get_cipher(algo_spec, [key, [iv,]] dir)` in `botan/filters` - arg 0.
- C FFI: `botan_cipher_init(botan_cipher_t*, const char* name, uint32_t flags)` in `botan/ffi` - arg 1.
- Direction: `Botan::Cipher_Dir::Encryption` / `Decryption` (Botan 3), `Botan::ENCRYPTION` / `DECRYPTION` (Botan 2).
- XChaCha20-Poly1305 is the same string with a 24-byte nonce passed to `start()`; 8/12-byte nonces give
  original/IETF. Variant is runtime only.
- Botan 3 moved `chacha20poly1305.h` to `botan/internal/`, so the concrete classes are unreachable from applications.

Botan 2 (`botan/chacha20poly1305`): additionally the public classes `Botan::ChaCha20Poly1305_Encryption` and
`Botan::ChaCha20Poly1305_Decryption` (named by type). Same string factories with `const std::string&`.

Suggested regex for the string argument: `^ChaCha20Poly1305$`. Anchor it: Botan's plain stream cipher accepts
`"ChaCha20"` and `"ChaCha(20)"`, which share the prefix.

### Mbed TLS

3.6 LTS (and 2.16+/3.x) - module API `mbedtls/chachapoly`, named by symbol:
- `mbedtls_chachapoly_context` (type), `mbedtls_chachapoly_init`, `mbedtls_chachapoly_free`, `mbedtls_chachapoly_setkey`,
  `mbedtls_chachapoly_starts`, `mbedtls_chachapoly_update_aad`, `mbedtls_chachapoly_update`, `mbedtls_chachapoly_finish`,
  `mbedtls_chachapoly_encrypt_and_tag`, `mbedtls_chachapoly_auth_decrypt`. (`mbedtls_chachapoly_self_test`: exclude.)
  Enum `MBEDTLS_CHACHAPOLY_ENCRYPT` / `MBEDTLS_CHACHAPOLY_DECRYPT`.

Generic cipher layer `mbedtls/cipher` (3.x):
- `mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_CHACHA20_POLY1305)` - enum value is the signal.
- `mbedtls_cipher_info_from_string("CHACHA20-POLY1305")` - exact `strcmp`, case-sensitive, only this spelling.
- `mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_CHACHA20, 256, MBEDTLS_MODE_CHACHAPOLY)` - the cipher id is
  shared with plain ChaCha20; only the mode `MBEDTLS_MODE_CHACHAPOLY` decides. Simplest rule: the identifier
  `MBEDTLS_MODE_CHACHAPOLY` as any argument.

PSA Crypto (`psa/crypto`, Mbed TLS 3.x and the only public API in Mbed TLS 4.x / TF-PSA-Crypto):
- Macro `PSA_ALG_CHACHA20_POLY1305` (0x05100500) passed to `psa_set_key_algorithm`, `psa_aead_encrypt`,
  `psa_aead_decrypt`, `psa_aead_encrypt_setup`, `psa_aead_decrypt_setup`, or wrapped in
  `PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CHACHA20_POLY1305, n)` / `PSA_ALG_AEAD_WITH_AT_LEAST_THIS_LENGTH_TAG(...)`.
  Key type `PSA_KEY_TYPE_CHACHA20` (shared with plain ChaCha20, so not a signal alone).
- Mbed TLS 4.x: `include/mbedtls/` keeps only TLS/X.509 headers; `chachapoly.h` became
  `drivers/builtin/include/mbedtls/private/chachapoly.h` in TF-PSA-Crypto. New 4.x code uses only PSA.

## Other libraries

Verified against upstream headers, not sampled:
- **wolfSSL** (`wolfssl/wolfcrypt/chacha20_poly1305`): `wc_ChaCha20Poly1305_Encrypt`, `wc_ChaCha20Poly1305_Decrypt`,
  `wc_ChaCha20Poly1305_Encrypt_ex`, `wc_ChaCha20Poly1305_Decrypt_ex`, `wc_ChaCha20Poly1305_CheckTag`,
  `wc_ChaCha20Poly1305_Init`, `wc_ChaCha20Poly1305_Init_ex`, `wc_ChaCha20Poly1305_UpdateAad`,
  `wc_ChaCha20Poly1305_UpdateData`, `wc_ChaCha20Poly1305_Final`, `wc_XChaCha20Poly1305_Init`,
  `wc_XChaCha20Poly1305_Encrypt`, `wc_XChaCha20Poly1305_Decrypt`; type `ChaChaPoly_Aead`. Its OpenSSL compatibility
  layer (`wolfssl/openssl/evp`) declares `wolfSSL_EVP_chacha20_poly1305`, which OpenSSL-style code reaches as
  `EVP_chacha20_poly1305`.
- **libgcrypt** 1.12.2 (`gcrypt`): `gcry_cipher_open(&h, GCRY_CIPHER_CHACHA20, GCRY_CIPHER_MODE_POLY1305, 0)`. Same
  algorithm id as plain ChaCha20 (`GCRY_CIPHER_MODE_STREAM`); only the **mode** argument (index 2) makes it the AEAD.
- **Nettle** 4.0 (`nettle/chacha-poly1305`): `chacha_poly1305_set_key`, `chacha_poly1305_set_nonce`,
  `chacha_poly1305_update`, `chacha_poly1305_encrypt`, `chacha_poly1305_decrypt`, `chacha_poly1305_digest` (macros for
  `nettle_chacha_poly1305_*`), type `struct chacha_poly1305_ctx`, AEAD descriptor `nettle_chacha_poly1305`.
  The include alone is specific.
- **Monocypher** 4.x (`monocypher`): `crypto_aead_lock` / `crypto_aead_unlock` are XChaCha20-Poly1305;
  `crypto_aead_init_x`, `crypto_aead_init_djb`, `crypto_aead_init_ietf`, `crypto_aead_write`, `crypto_aead_read`.
  Generic names (`crypto_aead_*`) - require `Import: monocypher`.
- **Windows CNG** (`bcrypt`): `BCryptOpenAlgorithmProvider(&h, BCRYPT_CHACHA20_POLY1305_ALGORITHM, ...)`, macro value
  `L"CHACHA20_POLY1305"` (Windows 10+). Verified from Microsoft docs and Wine's `bcrypt.h`, not the SDK header.
- Apple CommonCrypto has no ChaCha20-Poly1305 (CryptoKit's `ChaChaPoly` is Swift-only). Qt has none
  (`QCryptographicHash` is hashing only). Poco::Crypto passes OpenSSL cipher names through; not researched further.

## Overlap with plain ChaCha20

| Library | Shared with plain ChaCha20 | What decides |
|---|---|---|
| OpenSSL | `"ChaCha20"` is a prefix of `"ChaCha20-Poly1305"`; `EVP_chacha20` is a prefix of `EVP_chacha20_poly1305`; `SN_chacha20`/`NID_chacha20` likewise | Anchored regex / exact symbol name |
| libsodium | `crypto_stream_chacha20*`, `crypto_stream_xchacha20*`, `crypto_core_hchacha20` belong to ChaCha20; `crypto_aead_*chacha20poly1305*` to this label | Name prefix `crypto_stream_` vs `crypto_aead_` / `crypto_secretstream_` |
| Crypto++ | `cryptopp/chacha` (`ChaCha`, `ChaChaTLS`, `XChaCha20`) is included by `cryptopp/chachapoly` | Type name; do not infer ChaCha20 from the `chachapoly` include |
| Botan | `"ChaCha20"`, `"ChaCha(20)"` for StreamCipher (and `Cipher_Mode::create("ChaCha(20)")`) | Exact string `ChaCha20Poly1305` |
| Mbed TLS | `MBEDTLS_CIPHER_ID_CHACHA20`, `PSA_KEY_TYPE_CHACHA20`; `MBEDTLS_CIPHER_CHACHA20` is a prefix of `MBEDTLS_CIPHER_CHACHA20_POLY1305` | `MBEDTLS_MODE_CHACHAPOLY`, `MBEDTLS_CIPHER_CHACHA20_POLY1305`, `PSA_ALG_CHACHA20_POLY1305` vs `PSA_ALG_STREAM_CIPHER` |
| libgcrypt | `GCRY_CIPHER_CHACHA20` | Mode `GCRY_CIPHER_MODE_POLY1305` vs `GCRY_CIPHER_MODE_STREAM` |
| wolfSSL | `wc_Chacha_*` (`wolfssl/wolfcrypt/chacha`) is plain ChaCha20 | `wc_ChaCha20Poly1305_*` / `wc_XChaCha20Poly1305_*` |

A `ChaCha20` rule must never be a substring/prefix match, or every ChaCha20-Poly1305 use will also be reported as
plain ChaCha20 (and vice versa with a `Poly1305` substring rule).

## False-positive traps

- TLS cipher suites: `SSL_CTX_set_ciphersuites("TLS_CHACHA20_POLY1305_SHA256")`, `SSL_CTX_set_cipher_list("ECDHE-ECDSA-CHACHA20-POLY1305")`,
  `TLS1_3_RFC_CHACHA20_POLY1305_SHA256`, `MBEDTLS_TLS1_3_CHACHA20_POLY1305_SHA256`, Botan `TLS::Policy::allowed_ciphers()`
  returning `"ChaCha20Poly1305"`. These are TLS configuration (TLS detection), not EncryptionAlgorithm. A loose regex
  on `CHACHA20.POLY1305` would catch them.
- Standalone Poly1305 MAC: `EVP_MAC_fetch(_, "POLY1305", _)`, `crypto_onetimeauth_poly1305`, `CryptoPP::Poly1305TLS`,
  Botan `MessageAuthenticationCode::create("Poly1305")`, `mbedtls_poly1305_mac`.
- libsodium defaults that are **not** ChaCha: `crypto_secretbox_easy` (XSalsa20-Poly1305), `crypto_box_easy`
  (curve25519xsalsa20poly1305), `crypto_aead_aes256gcm_*`.
- Name checks that are not uses: `EVP_CIPHER_is_a(cipher, "ChaCha20-Poly1305")`, `AlgorithmName()` results.
- Wrong spellings that fail at runtime: Botan `"ChaCha20-Poly1305"` returns `nullptr`; Mbed TLS
  `mbedtls_cipher_info_from_string("ChaCha20-Poly1305")` returns `NULL`. The samples treat them as not detected; a
  lenient case-insensitive regex across libraries would report them (acceptable if one shared regex is preferred).
- Generic AEAD plumbing that names no algorithm: `EVP_EncryptInit_ex`, `EVP_CTRL_AEAD_*`, `EVP_AEAD_CTX_*`,
  `mbedtls_cipher_setup`, `mbedtls_cipher_auth_encrypt_ext`, `psa_aead_*` without the algorithm macro,
  `CryptoPP::AuthenticatedEncryptionFilter`, Botan `set_key`/`start`/`finish`.

## Suggested LIM rule sketch

All configs: `Language: "CPlusPlus"`, `Types: ["EncryptionAlgorithm"]`,
`AdditionalProperties: {"algorithm": "ChaCha20-Poly1305", "KeyLength": "256"}`.

Caveat: today no `Cpp.*.json` config uses `Methods` or `MethodsWithArguments` - all 138 are `Imports`-only. Check what
the C++ extractor emits for calls to free functions, for declarations of a class-typed variable, for macro identifiers
used as arguments, and for function references, before relying on the sketches below.

| Library | Imports (include alone is specific) | Methods (symbol-named) | MethodsWithArguments (string/enum-named) |
|---|---|---|---|
| OpenSSL | none (`openssl/evp` is generic) | `Import: openssl/evp`, `Name: EVP_chacha20_poly1305` | `EVP_CIPHER_fetch` arg 1 and `EVP_get_cipherbyname` arg 0 matching `(?i)^chacha20-poly1305$` or the identifiers `SN_chacha20_poly1305` / `LN_chacha20_poly1305`; `EVP_get_cipherbynid` arg `NID_chacha20_poly1305`; optional `OSSL_HPKE_str2suite` arg 0 matching `(?i)(^|,)chacha20-poly1305$` |
| BoringSSL/LibreSSL | none | `Import: openssl/aead` (BoringSSL) and `openssl/evp` (LibreSSL), `Name: EVP_aead_chacha20_poly1305` / `EVP_aead_xchacha20_poly1305` | - |
| libsodium | `sodium/crypto_aead_chacha20poly1305`, `sodium/crypto_aead_xchacha20poly1305`, `sodium/crypto_secretstream_xchacha20poly1305` (+ secretbox/box headers if kept) | `Import: sodium`, every function in the libsodium table (Node config is the template) | - |
| Crypto++ | `cryptopp/chachapoly`, `crypto++/chachapoly` | `Import: cryptopp/chachapoly`, `Class: CryptoPP` (namespace), `Name: ChaCha20Poly1305` / `XChaCha20Poly1305` (the nested `::Encryption`/`::Decryption` is a typedef; match the outer struct), plus `ChaCha20Poly1305_Final` / `XChaCha20Poly1305_Final` | - |
| Botan 3 | none | - | `Import: botan/aead`, `Class: AEAD_Mode`, `Name: create` / `create_or_throw`; `Import: botan/cipher_mode`, `Class: Cipher_Mode`, same names, plus free `get_aead` / `get_cipher_mode`; `Import: botan/filters`, `Name: get_cipher`; `Import: botan/ffi`, `Name: botan_cipher_init` arg 1. Regex `^ChaCha20Poly1305$` |
| Botan 2 | `botan/chacha20poly1305` | `Class: ChaCha20Poly1305_Encryption` / `ChaCha20Poly1305_Decryption` | as Botan 3 |
| Mbed TLS 3.x | `mbedtls/chachapoly` | `Import: mbedtls/chachapoly`, `Name: mbedtls_chachapoly_setkey`, `mbedtls_chachapoly_encrypt_and_tag`, `mbedtls_chachapoly_auth_decrypt`, `mbedtls_chachapoly_starts`, `mbedtls_chachapoly_init` | `Import: mbedtls/cipher`, `mbedtls_cipher_info_from_type` arg `MBEDTLS_CIPHER_CHACHA20_POLY1305`; `mbedtls_cipher_info_from_string` arg `^CHACHA20-POLY1305$`; `mbedtls_cipher_info_from_values` arg 2 `MBEDTLS_MODE_CHACHAPOLY` |
| PSA (Mbed TLS 3/4) | none (`psa/crypto` is generic) | - | `Import: psa/crypto`, any of `psa_set_key_algorithm` (arg 1), `psa_aead_encrypt` / `psa_aead_decrypt` (arg 1), `psa_aead_encrypt_setup` / `psa_aead_decrypt_setup` (arg 2) with an argument matching `(^|\()PSA_ALG_CHACHA20_POLY1305(\)|,|$)` (also inside `PSA_ALG_AEAD_WITH_SHORTENED_TAG(...)`) |
| wolfSSL | `wolfssl/wolfcrypt/chacha20_poly1305` | `Name: wc_ChaCha20Poly1305_*`, `wc_XChaCha20Poly1305_*` | - |
| libgcrypt | none | - | `Import: gcrypt`, `gcry_cipher_open` arg 2 `GCRY_CIPHER_MODE_POLY1305` (arg 1 is `GCRY_CIPHER_CHACHA20`) |
| Nettle | `nettle/chacha-poly1305` | `Name: chacha_poly1305_set_key`, `nettle_chacha_poly1305_set_key`, ... | - |

Where a sample says "needs constant resolution" (`constexpr const char* kName = "ChaCha20-Poly1305";` then
`EVP_CIPHER_fetch(_, kName, _)`, or `constexpr psa_algorithm_t kAlg = PSA_ALG_CHACHA20_POLY1305;`), report it only if
the C++ extractor already resolves local constants for other languages' parity; otherwise list it as a known miss.

## Samples and compile status

| Directory | Files | Checked |
|---|---|---|
| `openssl/` | `chacha20poly1305_evp.cpp`, `not_chacha20poly1305.cpp` | `c++ -std=c++20 -fsyntax-only` against OpenSSL 3.5.2 (Homebrew) - clean |
| `openssl/` | `chacha20poly1305_evp_aead_boringssl.cpp` | `-fsyntax-only` against BoringSSL main `include/` (sparse clone in scratch) - clean. LibreSSL only against upstream `evp.h` |
| `libsodium/` | `aead_chacha20poly1305.cpp`, `secretstream_secretbox_box.cpp`, `not_chacha20poly1305.cpp` | `-fsyntax-only` against libsodium 1.0.18 headers (`/opt/homebrew/anaconda3/include`) - clean |
| `cryptopp/` | `chachapoly.cpp`, `not_chacha20poly1305.cpp` | `-fsyntax-only` against Crypto++ master (8.9.0) headers (shallow clone in scratch) - clean |
| `botan/` | `chacha20poly1305_botan3.cpp`, `chacha20poly1305_botan2.cpp`, `not_chacha20poly1305.cpp` | **Not compiled** (Botan needs a configured `build.h`); checked against upstream master and 2.19.5 headers only |
| `mbedtls/` | `chachapoly_mbedtls3.cpp`, `psa_chachapoly.cpp`, `not_chacha20poly1305.cpp` | `-fsyntax-only` against Mbed TLS 3.6.8 headers (shallow clone in scratch) - clean. PSA macros also checked in TF-PSA-Crypto development `crypto_values.h` |

Each directory has a `CMakeLists.txt` (find_package / pkg-config); none was run.

## Sources

- RFC 8439: https://www.rfc-editor.org/rfc/rfc8439
- OpenSSL `evp.h`, `obj_mac.h`, `hpke.h` (3.5.2 local); provider names: https://github.com/openssl/openssl/blob/master/providers/implementations/include/prov/names.h
- OpenSSL EVP_EncryptInit(3) (ChaCha20-Poly1305 section): https://docs.openssl.org/3.5/man3/EVP_EncryptInit/
- BoringSSL `aead.h`: https://github.com/google/boringssl/blob/main/include/openssl/aead.h
- LibreSSL `evp.h`: https://github.com/libressl/openbsd/blob/master/src/lib/libcrypto/evp/evp.h
- libsodium AEAD docs: https://doc.libsodium.org/secret-key_cryptography/aead/chacha20-poly1305 ; secretstream: https://doc.libsodium.org/secret-key_cryptography/secretstream ; headers 1.0.18 local, version from https://github.com/jedisct1/libsodium/blob/master/configure.ac
- Crypto++ `chachapoly.h`: https://github.com/weidai11/cryptopp/blob/master/chachapoly.h ; wiki: https://www.cryptopp.com/wiki/ChaCha20Poly1305
- Botan 3 `aead.cpp`, `aead.h`, `cipher_mode.h`, `filters.h`, `ffi.h`, `stream_cipher.cpp`, `tls_policy.cpp`: https://github.com/randombit/botan/tree/master/src/lib ; Botan 2.19.5 `chacha20poly1305.h`: https://github.com/randombit/botan/blob/2.19.5/src/lib/modes/aead/chacha20poly1305/chacha20poly1305.h
- Mbed TLS 3.6 `chachapoly.h`, `cipher.h`, `cipher_wrap.c`, `psa/crypto_values.h`: https://github.com/Mbed-TLS/mbedtls/tree/mbedtls-3.6 ; TF-PSA-Crypto: https://github.com/Mbed-TLS/TF-PSA-Crypto
- wolfSSL `chacha20_poly1305.h`: https://github.com/wolfSSL/wolfssl/blob/master/wolfssl/wolfcrypt/chacha20_poly1305.h
- libgcrypt 1.12.2 `gcrypt.h`, Nettle 4.0 `chacha-poly1305.h` (Homebrew, local)
- Monocypher `monocypher.h`: https://github.com/LoupVaillant/Monocypher/blob/master/src/monocypher.h
- CNG algorithm identifiers: https://learn.microsoft.com/en-us/windows/win32/seccng/cng-algorithm-identifiers
