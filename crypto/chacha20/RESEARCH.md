# ChaCha20 (incl. XChaCha20) from C++ - detection research

## Summary

ChaCha20 is Bernstein's 256-bit-key ARX stream cipher (20 rounds). Three nonce layouts exist and all map to the same
LIM label: the original/DJB variant (64-bit nonce + 64-bit counter), the IETF/RFC 8439 variant (96-bit nonce + 32-bit
counter) and XChaCha20 (192-bit nonce, HChaCha20 subkey derivation). LIM label: `"algorithm": "ChaCha20"`, with
`KeyLength=256` (every existing ChaCha20 config in other languages sets that statically). ChaCha20-Poly1305 and
XChaCha20-Poly1305 (AEAD) are a **separate label** and must not match; they are the main trap, because almost every
AEAD symbol/string contains `chacha20` as a prefix or substring.

Parity notes from the existing configs (`*.ChaCha20CryptographyAlgorithm.json`): Java/.NET/Go/Python match the
library class or constructor; Java and Node also match by string argument (`Cipher.getInstance("ChaCha20")`,
`createCipheriv("chacha20")`). Node counts `chacha8`/`chacha12`/`xchacha20` under the ChaCha20 label.

## Libraries chosen

| Library | Version checked | Header(s) | Why chosen |
|---|---|---|---|
| OpenSSL 3.x (+ LibreSSL / BoringSSL / wolfSSL compat deltas) | 3.5.2 local (Homebrew), master names.h; LibreSSL openbsd master; BoringSSL main | `openssl/evp.h`, `openssl/objects.h`; LibreSSL+BoringSSL `openssl/chacha.h` | The default C/C++ crypto library on every distro; LibreSSL and BoringSSL add a public low-level `openssl/chacha.h` that OpenSSL lacks, so the forks change the API |
| libsodium | 1.0.24 (master) | `sodium.h`, `sodium/crypto_stream_chacha20.h`, `sodium/crypto_stream_xchacha20.h` | The most common way C/C++ code calls raw ChaCha20/XChaCha20; packaged everywhere, heavy GitHub use |
| Crypto++ | 8.9.0 (master, `CRYPTOPP_VERSION 890`) | `cryptopp/chacha.h` (Debian also `crypto++/chacha.h`) | The most used pure-C++ crypto library; has ChaCha, ChaChaTLS and XChaCha20 classes |
| Botan | 3.15.0 (master) and 2.x (release-2 branch) | Botan 3: `botan/stream_cipher.h`, `botan/cipher_mode.h`, `botan/ffi.h`; Botan 2: `botan/chacha.h` | Main modern C++ crypto library; shows the string-named shape |
| Mbed TLS | 3.6.8 (LTS); 4.3.0 / TF-PSA-Crypto 1.3.0 checked for header moves | `mbedtls/chacha20.h`, `mbedtls/cipher.h`, `psa/crypto.h` | Dominant embedded TLS/crypto library; has raw ChaCha20 and PSA |

Others with ChaCha20, facts only (no samples) in [Other implementations](#other-implementations): wolfSSL native,
libgcrypt, Nettle. Not implemented: Windows CNG (only `BCRYPT_CHACHA20_POLY1305_ALGORITHM`, AEAD), Apple
CommonCrypto (none), Qt (none).

## Per-library detection facts

### OpenSSL 3.x (EVP)

There is **no public low-level ChaCha API in OpenSSL** (its `chacha.h` is internal). Everything goes through EVP.

- Include: `openssl/evp` (getter, fetch, by-name); `openssl/objects` / `openssl/obj_mac` for `SN_`/`NID_` macros
  (`evp.h` pulls them in transitively). wolfSSL's OpenSSL compatibility layer: `wolfssl/openssl/evp`, where
  `EVP_chacha20` is a macro for `wolfSSL_EVP_chacha20`.
- Named by symbol:
  - `const EVP_CIPHER *EVP_chacha20(void)` (since 1.1.0, guarded by `OPENSSL_NO_CHACHA`). Passed to
    `EVP_EncryptInit_ex`, `EVP_DecryptInit_ex`, `EVP_CipherInit_ex`, `EVP_CipherInit_ex2`, stored in a variable,
    `auto`, a member, or taken as a function pointer (`&EVP_chacha20`, no call).
  - `NID_chacha20` (1019) in `EVP_get_cipherbynid(NID_chacha20)`.
  - `SN_chacha20` (`"ChaCha20"`), `LN_chacha20` (`"chacha20"`) as name arguments.
- Named by string: `EVP_CIPHER_fetch(libctx, "<name>", props)` and `EVP_get_cipherbyname("<name>")`. Accepted
  names: `ChaCha20` (provider name, SN) and `chacha20` (LN). OpenSSL 3 name lookup is case-insensitive
  (`core_namemap.c`), so match `(?i)^chacha20$`. The string must be the whole name: `"ChaCha20-Poly1305"` is the AEAD.
- Properties: key is always 256 bits; IV is 16 bytes (4-byte LE counter + 12-byte nonce). No mode or padding.
  No XChaCha20 in OpenSSL.
- Deprecated vs current: `EVP_chacha20()` is current in 3.x (not deprecated); `EVP_CIPHER_fetch` is the 3.x idiom.

### LibreSSL (`openssl/chacha.h`, public)

- Include: `openssl/chacha`; LibreSSL also has `EVP_chacha20()` in `openssl/evp`.
- Named by symbol: type `ChaCha_ctx`; `ChaCha_set_key(ChaCha_ctx*, const unsigned char *key, unsigned int keybits)`,
  `ChaCha_set_iv(ctx, iv, counter)`, `ChaCha(ctx, out, in, len)`; one-shot
  `CRYPTO_chacha_20(out, in, len, key[32], iv[8], uint64_t counter)`; XChaCha20
  `CRYPTO_xchacha_20(out, in, len, key[32], iv[24])`.
- Properties: `ChaCha_set_key` third argument is the key size in bits, `128` or `256`, usually a literal ->
  `KeyLength`. Others are always 256.
- Trap: `CRYPTO_hchacha_20` (HChaCha20 subkey derivation, not encryption).

### BoringSSL (`openssl/chacha.h`, public)

- Include: `openssl/chacha`.
- Named by symbol: only `CRYPTO_chacha_20(out, in, in_len, key[32], nonce[12], uint32_t counter)` (RFC 8439
  layout, signature differs from LibreSSL's same-named function). BoringSSL has **no** `EVP_chacha20`.
- Traps (`openssl/aead.h`): `EVP_aead_chacha20_poly1305`, `EVP_aead_xchacha20_poly1305` (LibreSSL has both too).

### libsodium

- Include: almost always the umbrella `sodium` (`#include <sodium.h>`); the per-primitive headers
  `sodium/crypto_stream_chacha20` and `sodium/crypto_stream_xchacha20` are also used. Matching cannot be by import
  alone: `sodium` covers every primitive.
- Named by symbol (C functions, all KeyLength=256):
  - original: `crypto_stream_chacha20`, `crypto_stream_chacha20_xor`, `crypto_stream_chacha20_xor_ic`,
    `crypto_stream_chacha20_keygen`
  - IETF: `crypto_stream_chacha20_ietf`, `crypto_stream_chacha20_ietf_xor`, `crypto_stream_chacha20_ietf_xor_ic`,
    `crypto_stream_chacha20_ietf_keygen`
  - XChaCha20: `crypto_stream_xchacha20`, `crypto_stream_xchacha20_xor`, `crypto_stream_xchacha20_xor_ic`,
    `crypto_stream_xchacha20_keygen`
  - size queries/constants (not uses): `crypto_stream_chacha20_keybytes()`, `_noncebytes()`,
    `_messagebytes_max()`, `crypto_stream_chacha20_KEYBYTES`, `_NONCEBYTES`, `_IETF_KEYBYTES`, ... (same for
    `_ietf_` and `xchacha20`).
- Properties: none variable; the nonce variant is in the name (`_ietf`, `x` prefix).
- C++ shapes: function pointer to `&crypto_stream_xchacha20_xor` stored in a member.
- Traps: `crypto_aead_chacha20poly1305_*`, `crypto_aead_chacha20poly1305_ietf_*`, `crypto_aead_xchacha20poly1305_ietf_*`,
  `crypto_secretstream_xchacha20poly1305_*`, `crypto_secretbox_xchacha20poly1305_*`,
  `crypto_box_curve25519xchacha20poly1305_*` (all AEAD label); `crypto_core_hchacha20` (core, not encryption);
  `crypto_stream` / `crypto_stream_xor` (generic = XSalsa20); `crypto_stream_salsa20*`, `crypto_stream_xsalsa20*`,
  `crypto_stream_salsa2012*`; `randombytes_buf_deterministic` (ChaCha20-based RNG). A prefix rule
  `crypto_stream_chacha20*` is safe; `*chacha20*` is not.

### Crypto++

- Include: `cryptopp/chacha` (vcpkg, Homebrew, upstream `make install`), `crypto++/chacha` (Debian/Ubuntu also
  installs this path), or bare `chacha` when the include dir points inside the library.
- Named by symbol (namespace `CryptoPP`, all KeyLength=256 unless noted):
  - `CryptoPP::ChaCha` - Bernstein ChaCha, 8-byte IV. Key 16 or 32 bytes (runtime, `VariableKeyLength<32,16,32,16>`),
    rounds 8/12/20 via `MakeParameters(Name::Rounds(), r)`, default 20. Since 5.6.4.
  - `CryptoPP::ChaChaTLS` - RFC 8439, 12-byte IV, always 20 rounds, 32-byte key. Since 8.1.
  - `CryptoPP::XChaCha20` - 24-byte IV, 32-byte key. Since 8.1.
  - Each is used through its nested typedef `::Encryption` / `::Decryption` (same type). Constructors:
    default, `(key, keylen, iv)`; or `SetKeyWithIV(key, keylen, iv, ivlen)` / `SetKey(key, keylen, params)`.
  - Constants `ChaCha::IV_LENGTH`, `XChaCha20::IV_LENGTH`; `StaticAlgorithmName()` returns `"ChaCha"`,
    `"ChaChaTLS"`, `"XChaCha20"`.
- C++ shapes: `using IetfChaCha = CryptoPP::ChaChaTLS; IetfChaCha::Decryption d;`,
  `std::make_unique<CryptoPP::XChaCha20::Encryption>()`, template argument `Envelope<CryptoPP::ChaCha>` with
  `typename CIPHER::Encryption` inside the template, as the cipher inside `StreamTransformationFilter`.
- Traps (`cryptopp/chachapoly`): `CryptoPP::ChaCha20Poly1305`, `CryptoPP::XChaCha20Poly1305` (AEAD label) - class names
  start with `ChaCha20`/`XChaCha20`, so match class names exactly. `CryptoPP::Salsa20`, `CryptoPP::XSalsa20`
  (`cryptopp/salsa`).

### Botan

- Botan 3: the algorithm classes' headers are internal (migration guide: "all of the algorithm headers ... have been
  removed. Instead you should create objects via the factory methods"). ChaCha20 is **only named by a string**:
  - `Botan::StreamCipher::create(spec, provider = "")`, `Botan::StreamCipher::create_or_throw(spec, provider = "")` -
    include `botan/stream_cipher`.
  - `Botan::Cipher_Mode::create(spec, Botan::Cipher_Dir::Encryption|Decryption)`, `create_or_throw(...)` - include
    `botan/cipher_mode`; stream ciphers are accepted by this factory.
  - C FFI `botan_cipher_init(&c, "<spec>", BOTAN_CIPHER_INIT_FLAG_ENCRYPT|DECRYPT)` - include `botan/ffi`; it calls
    `Cipher_Mode::create`.
- Accepted specs (case-sensitive, exact head): `ChaCha20`, `ChaCha`, `ChaCha(20)`, `ChaCha(12)`, `ChaCha(8)`
  (`StreamCipher::create`: `algo_spec == "ChaCha20"` and pattern `ChaCha({rounds:int=20})`; Botan 2 had the same
  names). Suggested regex: `^ChaCha(20|\((8|12|20)\))?$`.
- XChaCha20 has no name in Botan: it is `ChaCha` with a 24-byte IV (`valid_iv_length` 0/8/12/24), runtime only.
- Key length: `Key_Length_Specification(16, 32, 16)` - runtime (`set_key` size). Default KeyLength=256.
- Botan 2: `#include <botan/chacha.h>` and `Botan::ChaCha(size_t rounds = 20)` constructed directly
  (`Botan::ChaCha chacha;`, `std::make_unique<Botan::ChaCha>(20)`, `new Botan::ChaCha(8)`); Botan 2 enum spelling
  `Cipher_Dir::ENCRYPTION` (still accepted, deprecated, in 3).
- Traps: `"ChaCha20Poly1305"` in `AEAD_Mode::create` / `Cipher_Mode::create` / `botan_cipher_init` / TLS policy
  (AEAD label; a `^ChaCha20` prefix regex would match it - anchor the end); `"Salsa20"`; `Botan::ChaCha_RNG`
  (`botan/chacha_rng`, CSPRNG).

### Mbed TLS

- 3.6 LTS legacy API, include `mbedtls/chacha20`: type `mbedtls_chacha20_context`; `mbedtls_chacha20_init`,
  `mbedtls_chacha20_setkey(ctx, key[32])`, `mbedtls_chacha20_starts(ctx, nonce[12], counter)`,
  `mbedtls_chacha20_update(ctx, size, in, out)`, `mbedtls_chacha20_free`, one-shot
  `mbedtls_chacha20_crypt(key[32], nonce[12], counter, size, in, out)`. Always 256-bit key, RFC 8439 layout,
  no XChaCha20.
- 3.6 generic cipher API, include `mbedtls/cipher`:
  - enum `MBEDTLS_CIPHER_CHACHA20` in `mbedtls_cipher_info_from_type(...)` (named by symbol);
  - string `"CHACHA20"` in `mbedtls_cipher_info_from_string(...)` (exact, `strcmp`, case-sensitive);
  - `mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_CHACHA20, 256, MBEDTLS_MODE_STREAM)` - the cipher id is
    shared with the AEAD, only `MBEDTLS_MODE_STREAM` makes it ChaCha20.
- PSA (3.6 and 4.x), include `psa/crypto`: algorithm `PSA_ALG_STREAM_CIPHER` with key type `PSA_KEY_TYPE_CHACHA20`.
  `PSA_KEY_TYPE_CHACHA20` is also the key type for `PSA_ALG_CHACHA20_POLY1305`, so the key type alone is ambiguous;
  `PSA_ALG_STREAM_CIPHER` is only used by ChaCha20 in Mbed TLS (no ARC4 in PSA).
- Mbed TLS 4.x / TF-PSA-Crypto 1.x: `chacha20.h`, `chachapoly.h` and `cipher.h` moved to
  `drivers/builtin/include/mbedtls/private/` (not public). New code uses PSA only.
- Traps: `mbedtls_chachapoly_*` (`mbedtls/chachapoly`), `MBEDTLS_CIPHER_CHACHA20_POLY1305` (prefix of the ChaCha20 enum
  name), `"CHACHA20-POLY1305"`, `MBEDTLS_MODE_CHACHAPOLY`, `PSA_ALG_CHACHA20_POLY1305`,
  `MBEDTLS_TLS1_3_CHACHA20_POLY1305_SHA256` and the other `MBEDTLS_TLS_*_CHACHA20_POLY1305_*` suites.

### Other implementations

No samples; API names verified against headers.

- wolfSSL native, include `wolfssl/wolfcrypt/chacha`: type `ChaCha`; `wc_Chacha_SetKey(ctx, key, keySz)` (keySz 16
  or 32 bytes -> KeyLength 128/256), `wc_Chacha_SetKey_ex`, `wc_Chacha_SetIV(ctx, iv[12], counter)`,
  `wc_Chacha_Process`, `wc_XChacha_SetKey(ctx, key, keySz, nonce, nonceSz, counter)` (XChaCha20, `HAVE_XCHACHA`).
  Traps: `wc_ChaCha20Poly1305_*`, `wc_XChaCha20Poly1305_*` (`wolfssl/wolfcrypt/chacha20_poly1305`).
- libgcrypt (1.12.2 local), include `gcrypt`: `gcry_cipher_open(&h, GCRY_CIPHER_CHACHA20, GCRY_CIPHER_MODE_STREAM, 0)`;
  ChaCha20 only with `GCRY_CIPHER_MODE_STREAM`, AEAD with `GCRY_CIPHER_MODE_POLY1305`. Name `"CHACHA20"` via
  `gcry_cipher_map_name` (case-insensitive). 8/12/16-byte IVs, no XChaCha20. Traps `GCRY_CIPHER_SALSA20`,
  `GCRY_CIPHER_SALSA20R12`.
- Nettle (4.0 local), include `nettle/chacha`: `struct chacha_ctx`; `chacha_set_key`, `chacha_set_nonce`,
  `chacha_set_nonce96`, `chacha_set_counter`, `chacha_set_counter32`, `chacha_crypt`, `chacha_crypt32` (macros to
  `nettle_chacha_*`; match both spellings). No XChaCha20. Traps `chacha_poly1305_*` (`nettle/chacha-poly1305`),
  `salsa20_*`.

## Cross-library traps (must NOT match ChaCha20)

- Every ChaCha20-Poly1305 / XChaCha20-Poly1305 symbol and string - covered per library above. Never use an
  unanchored `chacha20` substring or a `ChaCha20` prefix match.
- Salsa20 / XSalsa20 / Salsa20/12 - sibling algorithm.
- HChaCha20 core functions (`crypto_core_hchacha20`, `CRYPTO_hchacha_20`) - subkey derivation.
- ChaCha20-based RNGs (`Botan::ChaCha_RNG`, `randombytes_buf_deterministic`, arc4random on BSD/libbsd).
- TLS cipher-suite strings/constants (`"TLS_CHACHA20_POLY1305_SHA256"`, `"ECDHE-RSA-CHACHA20-POLY1305"`,
  `SSL_OP_PRIORITIZE_CHACHA`, `SSL_TXT_CHACHA20`) - TLS configuration of the AEAD.
- Name or NID comparisons (`EVP_CIPHER_is_a(c, "ChaCha20")`, `EVP_CIPHER_get_nid(c) == NID_chacha20`,
  `StaticAlgorithmName()`).
- User identifiers that contain the substring (`chacha20_state`, `my_chacha20_helper`).

## Decision: ChaCha8/ChaCha12 stay under the ChaCha20 label

Reduced-round ChaCha8/ChaCha12 (Crypto++ `Name::Rounds()` 8/12, Botan `"ChaCha(8)"`/`"ChaCha(12)"`/`ChaCha(8)`)
are labelled ChaCha20, as in the Node config. The owner's rule was to split them only if their strength differs, and in
LIM it does not: `CryptoStrengthDeriver` puts `chacha20` in `Family.Symmetric`, where strength comes only from the key
length (256 bits for every round count). Cryptographically the best published attacks reach 7 rounds, so ChaCha8 has a
thinner margin but no known break. The samples carry a `Rounds=` note; there is no `Rounds` property in LIM today.

## Suggested detection rules (sketch, not a config)

Language `CPlusPlus`, Types `["EncryptionAlgorithm"]`, `AdditionalProperties: {"algorithm": "ChaCha20", "KeyLength": "256"}`.
`Imports` alone should only be used for headers that contain nothing but ChaCha20 (`openssl/chacha` on BoringSSL,
`sodium/crypto_stream_chacha20`, `sodium/crypto_stream_xchacha20`, `mbedtls/chacha20`, `botan/chacha`,
`cryptopp/chacha`, `wolfssl/wolfcrypt/chacha`, `nettle/chacha`). On LibreSSL `openssl/chacha` also declares
`CRYPTO_hchacha_20`, which is harmless as an import hit. Never import-match umbrella or multi-algorithm headers:
`openssl/evp`, `sodium`, `botan/stream_cipher`, `botan/cipher_mode`, `botan/ffi`, `mbedtls/cipher`, `psa/crypto`,
`gcrypt`.

| Library | Methods (Import + Class + Name) | Arguments (string/enum named) |
|---|---|---|
| OpenSSL | `openssl/evp` + `EVP_chacha20` (call or address-of); also under `wolfssl/openssl/evp` | `EVP_CIPHER_fetch` arg 2 and `EVP_get_cipherbyname` arg 1 matching `(?i)^chacha20$` or the macros `SN_chacha20`/`LN_chacha20`; `EVP_get_cipherbynid` arg `NID_chacha20` |
| LibreSSL | `openssl/chacha` + `ChaCha_set_key`, `ChaCha`, `CRYPTO_chacha_20`, `CRYPTO_xchacha_20` | `ChaCha_set_key` arg 3 literal `128`/`256` -> KeyLength |
| BoringSSL | `openssl/chacha` + `CRYPTO_chacha_20` | - |
| libsodium | `sodium` and `sodium/crypto_stream_chacha20` / `sodium/crypto_stream_xchacha20` + the 12 functions listed (or name regex `^crypto_stream_x?chacha20(_ietf)?(_xor(_ic)?|_keygen)?$`) | - |
| Crypto++ | `cryptopp/chacha` (+ `crypto++/chacha`, `chacha`) + Class `CryptoPP::ChaCha` / `CryptoPP::ChaChaTLS` / `CryptoPP::XChaCha20`, Name `Encryption` / `Decryption`; also bare type references (template args, `using`) | `Name::Rounds()` value -> rounds (optional) |
| Botan 3 | `botan/stream_cipher` + Class `Botan::StreamCipher` Names `create`, `create_or_throw`; `botan/cipher_mode` + Class `Botan::Cipher_Mode` same Names; `botan/ffi` + `botan_cipher_init` | arg 1 (FFI: arg 2) matching `^ChaCha(20\|\((8\|12\|20)\))?$` - anchored, case-sensitive |
| Botan 2 | `botan/chacha` + Class `Botan::ChaCha` constructor | ctor arg 1 = rounds |
| Mbed TLS | `mbedtls/chacha20` + `mbedtls_chacha20_setkey`, `mbedtls_chacha20_starts`, `mbedtls_chacha20_update`, `mbedtls_chacha20_crypt` (init optional) | `mbedtls/cipher`: `mbedtls_cipher_info_from_type` arg `MBEDTLS_CIPHER_CHACHA20` (exact identifier); `mbedtls_cipher_info_from_string` arg `^CHACHA20$`; `mbedtls_cipher_info_from_values` arg 3 `MBEDTLS_MODE_STREAM` with arg 1 `MBEDTLS_CIPHER_ID_CHACHA20`. `psa/crypto`: `PSA_ALG_STREAM_CIPHER` as argument of `psa_set_key_algorithm` / `psa_cipher_encrypt` / `psa_cipher_decrypt` / `psa_cipher_encrypt_setup` / `psa_cipher_decrypt_setup` |
| wolfSSL | `wolfssl/wolfcrypt/chacha` + `wc_Chacha_SetKey`, `wc_Chacha_SetKey_ex`, `wc_XChacha_SetKey`, `wc_Chacha_Process` | `wc_Chacha_SetKey` arg 3 literal 16/32 -> KeyLength 128/256 |
| libgcrypt | `gcrypt` + `gcry_cipher_open` | arg 2 `GCRY_CIPHER_CHACHA20` and arg 3 `GCRY_CIPHER_MODE_STREAM` (not `_POLY1305`) |
| Nettle | `nettle/chacha` + `chacha_set_key`, `chacha_crypt`, `chacha_crypt32` (and `nettle_` spellings) | - |

Notes for the C++ extractor:
- Most hits are C free functions included through an umbrella header (`sodium.h`, `openssl/evp.h`); the Methods
  `Import` must accept every header a user may include for the same function (umbrella and per-primitive).
- Several shapes reference the symbol without calling it: function pointers (`&EVP_chacha20`,
  `&crypto_stream_xchacha20_xor`), template arguments (`Envelope<CryptoPP::ChaCha>`), `using` aliases, and a
  `#define` that names `EVP_chacha20` (marked "stretch" in the sample).
- Constant propagation case: `constexpr const char *kStreamAlgo = "ChaCha(20)"; StreamCipher::create(kStreamAlgo)`
  (marked "stretch").

## Compile checks

All with `c++ -std=c++20 -fsyntax-only -Wall`:
- Real installed headers: `openssl/chacha20_evp.cpp`, `openssl/not_chacha20.cpp` (OpenSSL 3.5.2, Homebrew).
- Real upstream headers from shallow clones in a scratch dir (headers only, nothing built or installed):
  `libsodium/*` (libsodium master 1.0.24; `version.h` generated by hand from `version.h.in`), `cryptopp/*`
  (Crypto++ master 8.9.0), `mbedtls/*` (Mbed TLS 3.6 branch, 3.6.8).
- Real upstream `chacha.h` with OpenSSL 3.5.2 for the rest: `openssl/chacha20_libressl_lowlevel.cpp` (LibreSSL
  `chacha.h` from openbsd master).
- Hand-written stubs transcribed from upstream declarations (signatures only): `openssl/chacha20_boringssl_lowlevel.cpp`
  (real BoringSSL `chacha.h` + stub `base.h`), `openssl/not_chacha20_boringssl.cpp` (stub `aead.h`), all of `botan/*`
  (Botan headers need a configure-generated `build.h`; stubs for `stream_cipher.h`, `cipher_mode.h`, `aead.h`,
  `ffi.h`, `chacha_rng.h`, and Botan 2 `chacha.h`).
- The `CMakeLists.txt` files were not run.

## Sources

- OpenSSL: `/opt/homebrew/opt/openssl@3/include/openssl/{evp,obj_mac,ssl,tls1,hpke}.h` (3.5.2);
  https://github.com/openssl/openssl/blob/master/providers/implementations/include/prov/names.h ;
  https://github.com/openssl/openssl/blob/master/crypto/core_namemap.c
- LibreSSL: https://github.com/libressl/openbsd/blob/master/src/lib/libcrypto/chacha/chacha.h ,
  https://github.com/libressl/openbsd/blob/master/src/lib/libcrypto/evp/evp.h
- BoringSSL: https://github.com/google/boringssl/blob/main/include/openssl/chacha.h ,
  https://github.com/google/boringssl/blob/main/include/openssl/aead.h
- wolfSSL: https://github.com/wolfSSL/wolfssl/blob/master/wolfssl/wolfcrypt/chacha.h ,
  https://github.com/wolfSSL/wolfssl/blob/master/wolfssl/openssl/evp.h
- libsodium: https://github.com/jedisct1/libsodium/tree/master/src/libsodium/include/sodium
- Crypto++: https://github.com/weidai11/cryptopp/blob/master/chacha.h , chacha.cpp, chachapoly.h, salsa.h
- Botan: https://github.com/randombit/botan/blob/master/src/lib/stream/stream_cipher.cpp ,
  src/lib/stream/chacha/{chacha.h,chacha.cpp,info.txt}, src/lib/modes/cipher_mode.cpp, src/lib/modes/aead/aead.cpp,
  src/lib/ffi/{ffi.h,ffi_cipher.cpp}, src/lib/utils/algorithm_spec.cpp, doc/migration_guide.rst;
  release-2 branch src/lib/stream/stream_cipher.cpp
- Mbed TLS: https://github.com/Mbed-TLS/mbedtls/blob/mbedtls-3.6/include/mbedtls/chacha20.h ,
  include/mbedtls/cipher.h, library/cipher_wrap.c, library/cipher.c, include/psa/crypto_values.h;
  https://github.com/Mbed-TLS/TF-PSA-Crypto/tree/main/drivers/builtin/include/mbedtls/private
- libgcrypt: `/opt/homebrew/include/gcrypt.h` (1.12.2); https://github.com/gpg/libgcrypt/blob/master/cipher/chacha20.c ,
  cipher/cipher.c
- Nettle: `/opt/homebrew/include/nettle/chacha.h`, `chacha-poly1305.h` (4.0)
- LIM parity: `src/Lim.Common/Resources/FrameworkUsagesExtractors/{Java,Go,Node,Dotnet,Python.*}ChaCha20CryptographyAlgorithm.json`
