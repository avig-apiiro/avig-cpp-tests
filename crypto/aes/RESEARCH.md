# AES in C++ - detection research for LIM `EncryptionAlgorithm` / `"algorithm": "AES"`

## Summary

AES (FIPS 197, Rijndael with a 128-bit block) is a symmetric block cipher with 128/192/256-bit keys, used through modes
ECB, CBC (+CTS), CFB (1/8/128), OFB, CTR, XTS, and the authenticated modes GCM, CCM, OCB, EAX, SIV, GCM-SIV, plus AES key
wrap (KW/KWP, RFC 3394/5649) and AES-based MACs (CMAC, GMAC). Every one of these maps to the single LIM label
`"algorithm": "AES"` (other languages already use it for all modes, wrap and SIV/OCB, see
`Java.AesCryptographyAlgorithm.json`, `Rust.AesCryptographyAlgorithm.json`, `Node.AesCryptographyAlgorithm.json`,
`Python.CryptographyAes*.json`). Properties worth extracting where the code states them: `KeyLength` (128/192/256), mode,
padding, tag length. In C++ the algorithm is named in four different ways depending on the library - by function name
(OpenSSL `EVP_aes_256_gcm`, mbedTLS `mbedtls_aes_*`, libsodium `crypto_aead_aes256gcm_*`), by class/template argument
(Crypto++ `CBC_Mode<AES>`, Botan 2 `Botan::AES_256`), by a string argument (OpenSSL 3 `EVP_CIPHER_fetch`, Botan 3
factories, mbedTLS `mbedtls_cipher_info_from_string`), or by an enum/macro argument to a cipher-agnostic function
(mbedTLS `MBEDTLS_CIPHER_ID_AES`, `MBEDTLS_CIPHER_AES_256_GCM`, `PSA_KEY_TYPE_AES`, OpenSSL `NID_aes_256_cbc`).

## Libraries chosen

| Library | Version checked | Headers (as LIM sees them) | Why chosen |
|---|---|---|---|
| OpenSSL (+ BoringSSL / LibreSSL / wolfSSL compat) | 3.5.2 local, 4.1.1 upstream; BoringSSL main | `openssl/evp`, `openssl/aes`, `openssl/aead` (BoringSSL/LibreSSL), `openssl/cmac`, `openssl/modes`, `openssl/obj_mac` | The default crypto library on every Linux distro and the most used crypto dependency in C/C++ on GitHub; BoringSSL ships in Chromium/gRPC/Envoy/Android |
| Crypto++ | 8.9.0 | `cryptopp/aes`, `cryptopp/rijndael`, `cryptopp/modes`, `cryptopp/gcm`, `cryptopp/ccm`, `cryptopp/eax`, `cryptopp/xts`, `cryptopp/cmac`, `cryptopp/default`, `cryptopp/osrng` | The most used native C++ crypto class library; packaged in Debian/Fedora/Homebrew/vcpkg/conan |
| Botan | 3.14.1 (current), 2.19.5 (legacy, EOL) | `botan/cipher_mode`, `botan/aead`, `botan/block_cipher`, `botan/stream_cipher`, `botan/mac`, `botan/nist_keywrap`, `botan/rfc3394`, `botan/ffi`, `botan/filters`; Botan 2 only: `botan/aes` | Second modern C++ crypto library (C++20), packaged everywhere, BSI-audited; API is string-driven |
| Mbed TLS (+ TF-PSA-Crypto) | 3.6.8 LTS, 4.x via TF-PSA-Crypto 1.3.0 | `mbedtls/aes`, `mbedtls/gcm`, `mbedtls/ccm`, `mbedtls/cipher`, `mbedtls/cmac`, `mbedtls/nist_kw`, `psa/crypto` | Dominant TLS/crypto library in embedded and IoT C/C++ (ESP-IDF, Zephyr, Arm), also used by CMake/curl builds |
| libsodium | 1.0.23 | `sodium` (umbrella; per-primitive `sodium/crypto_aead_aes256gcm` exists but is rarely included) | Most popular "easy" crypto library; only one AES API (AES-256-GCM), but widely used and packaged |

Considered, not sampled (exact identifiers verified against headers, listed for a later pass):
- Windows CNG (`bcrypt`): `BCryptOpenAlgorithmProvider(&h, BCRYPT_AES_ALGORITHM /* L"AES" */, ...)`, `BCRYPT_AES_GMAC_ALGORITHM`
  (`L"AES-GMAC"`), `BCRYPT_AES_CMAC_ALGORITHM` (`L"AES-CMAC"`), `BCRYPT_XTS_AES_ALG_HANDLE`; mode via
  `BCryptSetProperty(h, BCRYPT_CHAINING_MODE, BCRYPT_CHAIN_MODE_GCM|CBC|CCM|CFB|ECB, ...)`. Legacy CryptoAPI (`wincrypt`):
  `CALG_AES`, `CALG_AES_128`, `CALG_AES_192`, `CALG_AES_256`. Common in Windows-only C++.
- Apple CommonCrypto (`CommonCrypto/CommonCryptor`): `kCCAlgorithmAES`, `kCCAlgorithmAES128` (deprecated alias, both 0),
  `CCCrypt` / `CCCryptorCreate[WithMode]`, `kCCWRAPAES` in `CommonCrypto/CommonSymmetricKeywrap`.
- libgcrypt (`gcrypt`): `GCRY_CIPHER_AES`, `GCRY_CIPHER_AES128/192/256`, `GCRY_CIPHER_RIJNDAEL*` passed to `gcry_cipher_open`.
- Nettle (`nettle/aes`, `nettle/gcm`): `aes128_set_encrypt_key`, `aes256_encrypt`, `gcm_aes256_*`, `nettle_aes256` cipher struct.
- wolfSSL native API (`wolfssl/wolfcrypt/aes`): `wc_AesSetKey`, `wc_AesGcmEncrypt`, ...; its OpenSSL layer (`wolfssl/openssl/evp`) reuses the OpenSSL names below.
- Poco::Crypto (`Poco/Crypto/CipherKey`): `Poco::Crypto::CipherKey("aes-256-cbc", ...)` - OpenSSL cipher names, so the OpenSSL name regex applies.
- Qt has no AES (`QCryptographicHash` is hashing only); Abseil has none.

## Detection facts per library

### OpenSSL (and BoringSSL / LibreSSL / wolfSSL compat)

Samples: `openssl/aes_evp_getters.cpp`, `openssl/aes_evp_fetch.cpp`, `openssl/aes_lowlevel_deprecated.cpp`,
`openssl/aes_boringssl_aead.cpp`, `openssl/not_aes.cpp`.

1. EVP getter functions, `openssl/evp`, global C functions returning `const EVP_CIPHER*`. AES, key length and mode are all in
   the name: `EVP_aes_<128|192|256>_<mode>()`. Complete list in OpenSSL 3.5/4.1 (45 symbols):
   - modes `ecb`, `cbc`, `cfb` (= cfb128), `cfb1`, `cfb8`, `cfb128`, `ofb`, `ctr`, `gcm`, `ccm`, `ocb`, `wrap`, `wrap_pad`
     for each of 128/192/256;
   - `EVP_aes_128_xts`, `EVP_aes_256_xts` (no 192);
   - stitched `EVP_aes_128_cbc_hmac_sha1`, `EVP_aes_256_cbc_hmac_sha1`, `EVP_aes_128_cbc_hmac_sha256`, `EVP_aes_256_cbc_hmac_sha256`.
   - BoringSSL has only ecb/cbc/cfb/cfb128/ofb/ctr/gcm (+ `EVP_aes_256_xts`); no ccm/ocb/wrap getters.
   - Regex over the symbol: `^EVP_aes_(128|192|256)_(ecb|cbc|cfb1|cfb8|cfb128|cfb|ofb|ctr|gcm|ccm|ocb|xts|wrap_pad|wrap|cbc_hmac_sha1|cbc_hmac_sha256)$`.
     These names are passed to `EVP_EncryptInit_ex`, `EVP_DecryptInit_ex`, `EVP_CipherInit_ex[2]`, `CMAC_Init`,
     `PKCS5_pbe2_set`, `PEM_write_*`, etc. The getter is the signal, not the consumer.
   - Padding: default PKCS7; `EVP_CIPHER_CTX_set_padding(ctx, 0)` switches it off (separate call, runtime value).
   - C++ shapes in the samples: direct call, ternary between getters, `using CipherGetter = const EVP_CIPHER* (*)();`
     function pointer initialized with `EVP_aes_256_ctr` (no parentheses), array of function pointers, a `#define
     APP_CIPHER EVP_aes_256_cbc()` macro, `auto cipher = EVP_aes_128_gcm();`, `std::unique_ptr<EVP_CIPHER_CTX, Deleter>`.
2. Provider fetch by name (OpenSSL 3.0+): `EVP_CIPHER_fetch(libctx, "<name>", propq)` (`openssl/evp`). AES is only in the
   string. Names from `providers/implementations/include/prov/names.h`, case-insensitive:
   `AES-<bits>-{ECB,CBC,CBC-CTS,CFB,CFB1,CFB8,OFB,CTR,GCM,CCM,OCB,SIV,GCM-SIV,WRAP,WRAP-PAD,WRAP-INV,WRAP-PAD-INV,CBC-HMAC-SHA1,CBC-HMAC-SHA256}`,
   `AES-128-XTS`, `AES-256-XTS`; aliases `AES128`/`AES192`/`AES256` (= CBC), `id-aes<bits>-GCM`, `id-aes<bits>-CCM`,
   `id-aes<bits>-wrap`, `id-aes<bits>-wrap-pad`, `AES<bits>-WRAP[-PAD][-INV]`, and dotted OIDs `2.16.840.1.101.3.4.1.*`.
   SIV: 3.0+, GCM-SIV: 3.2+, CBC-CTS: 3.0+. SIV keys are double length (AES-128-SIV takes 32 bytes); the label's bits are
   the AES strength.
3. Legacy name / NID lookup (1.1.x and 3.x): `EVP_get_cipherbyname("<name>")` (same names, plus lowercase long names
   `aes-256-gcm`), `EVP_get_cipherbynid(NID_aes_<bits>_<mode>)` with constants from `openssl/obj_mac`
   (`NID_aes_128_ecb`, `NID_aes_256_gcm`, `NID_aes_128_ccm`, `NID_id_aes128_wrap`, ...).
4. MACs: `EVP_MAC_fetch(libctx, "CMAC"|"GMAC", NULL)` is cipher-agnostic; AES is in the `OSSL_MAC_PARAM_CIPHER` ("cipher")
   param string, e.g. `OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER, "AES-256-CBC", 0)`, or the 4th argument
   (`subalg`) of `EVP_Q_mac(libctx, "CMAC", propq, "AES-128-CBC", ...)`. Deprecated `CMAC_Init(ctx, key, len,
   EVP_aes_128_cbc(), NULL)` is caught by the getter rule.
5. Low-level API `openssl/aes` (struct `AES_KEY`), all `OSSL_DEPRECATEDIN_3_0` but still present in 4.1.1:
   `AES_set_encrypt_key(key, bits, &k)`, `AES_set_decrypt_key` (key length = 2nd argument, literal 128/192/256 in practice),
   `AES_encrypt`, `AES_decrypt`, `AES_ecb_encrypt`, `AES_cbc_encrypt`, `AES_cfb128_encrypt`, `AES_cfb1_encrypt`,
   `AES_cfb8_encrypt`, `AES_ofb128_encrypt`, `AES_ige_encrypt`, `AES_bi_ige_encrypt`, `AES_wrap_key`, `AES_unwrap_key`.
   `AES_options()` returns a build-info string (not a use). CTR in 1.1+: `CRYPTO_ctr128_encrypt(..., (block128_f)AES_encrypt)`
   from `openssl/modes` - `AES_encrypt` appears as a function reference, not a call.
   BoringSSL/LibreSSL `openssl/aes` additionally: `AES_ctr128_encrypt`, `AES_wrap_key_padded`, `AES_unwrap_key_padded`.
6. BoringSSL/LibreSSL AEAD API `openssl/aead`: `EVP_aead_aes_128_gcm`, `EVP_aead_aes_192_gcm`, `EVP_aead_aes_256_gcm`,
   `*_gcm_randnonce`, `*_gcm_siv`, `*_gcm_tls12`, `*_gcm_tls13`, `EVP_aead_aes_{128,256}_ctr_hmac_sha256`,
   `EVP_aead_aes_{128,256}_eax`, `EVP_aead_aes_128_ccm_bluetooth[_8]`, `EVP_aead_aes_128_ccm_matter`,
   `EVP_aead_aes_{128,256}_cbc_sha1_tls[_implicit_iv]`, `EVP_aead_aes_128_cbc_sha256_tls`; consumed by
   `EVP_AEAD_CTX_new/init`. C++: `bssl::ScopedEVP_AEAD_CTX`, `bssl::UniquePtr<EVP_AEAD_CTX>`.
   Regex: `^EVP_aead_aes_(128|192|256)_(\w+)$`.

Deprecated vs current: low-level `AES_*` and `CMAC_*` deprecated since 3.0; `EVP_aes_*` getters are current (implicit
fetch); `EVP_CIPHER_fetch` is the 3.x-preferred form. OpenSSL 4.x did not remove either.

### Crypto++

Samples: `cryptopp/aes_modes.cpp`, `cryptopp/aes_aead.cpp`, `cryptopp/not_aes.cpp`.

- Namespace `CryptoPP`. `CryptoPP::AES` is `DOCUMENTED_TYPEDEF(Rijndael, AES)` in `cryptopp/aes` (i.e. `typedef Rijndael AES`);
  `CryptoPP::Rijndael` (`cryptopp/rijndael`) is the same cipher and must also match. Typedefs: `AESEncryption`,
  `AESDecryption`, `RijndaelEncryption`, `RijndaelDecryption`. Nested: `AES::Encryption`, `AES::Decryption` (raw block).
- AES is named as a type or template argument; there are no string names. Mode templates (all in `CryptoPP`):
  `ECB_Mode<AES>`, `CBC_Mode<AES>`, `CBC_CTS_Mode<AES>`, `CFB_Mode<AES>`, `CFB_FIPS_Mode<AES>`, `OFB_Mode<AES>`,
  `CTR_Mode<AES>` (`cryptopp/modes`), `XTS<AES>` / `XTS_Mode<AES>` (`XTS_Mode` is a `#define` for `XTS`, `cryptopp/xts`),
  `GCM<AES[, GCM_2K_Tables|GCM_64K_Tables]>` (`cryptopp/gcm`), `CCM<AES[, tagSize=16]>` (`cryptopp/ccm`), `EAX<AES>`
  (`cryptopp/eax`); each with `::Encryption` / `::Decryption`. Also `CMAC<AES>` (`cryptopp/cmac`), `AutoSeededX917RNG<AES>`
  (`cryptopp/osrng`), and `*_Mode_ExternalCipher::Encryption` constructed from an `AES::Encryption` object.
  No OCB, SIV, GCM-SIV or key wrap in Crypto++.
- Implicit AES: `DefaultEncryptor`, `DefaultDecryptor`, `DefaultEncryptorWithMAC`, `DefaultDecryptorWithMAC`
  (`cryptopp/default`): `DefaultBlockCipher` is `AES`, mode CBC, key = `AES::DEFAULT_KEYLENGTH` (16), HMAC-SHA256.
  Deprecated-ish but still shipped. `Legacy*` variants are DES_EDE2 (must not match).
- Key length is never in the type: it is the runtime `length` passed to the constructor / `SetKey` / `SetKeyWithIV`, often a
  constant `AES::DEFAULT_KEYLENGTH` (16), `AES::MAX_KEYLENGTH` (32), `AES::MIN_KEYLENGTH` (16), or `key.size()`.
- Mode/padding: mode is the template; padding is the `StreamTransformationFilter` 3rd argument
  (`StreamTransformationFilter::NO_PADDING|PKCS_PADDING|ONE_AND_ZEROS_PADDING|ZEROS_PADDING|DEFAULT_PADDING`), default PKCS.
  CCM tag size is the 2nd template argument; GCM/EAX tag size is a runtime argument.
- C++ shapes in the samples: fully-qualified and `using namespace CryptoPP;`, `typedef CryptoPP::GCM<CryptoPP::AES> AesGcm;`
  with `AesGcm::Encryption`, `using AesCtr = CTR_Mode<AES>::Encryption;`, alias template `EncryptorOf<AesGcm>`,
  `std::make_unique<CTR_Mode<AES>::Encryption>(...)`, class members, `auto`.
- Include path variants: `cryptopp/aes.h` (upstream, vcpkg, Homebrew), `crypto++/aes.h` (Debian/Ubuntu also provide
  this spelling), or bare `"aes.h"` / `"modes.h"` when the library is vendored.

### Botan

Samples: `botan/aes_botan3.cpp`, `botan/aes_botan_ffi.cpp`, `botan/aes_botan2_legacy.cpp`, `botan/not_aes.cpp`.

- Botan 3: AES is named only by a string spec. `<botan/aes.h>` is an internal header in Botan 3 (the `aes` module declares
  no public headers), so `Botan::AES_128/192/256` cannot be used from application code.
- Factories (namespace `Botan`, all static, return `std::unique_ptr`): `Cipher_Mode::create(spec, Cipher_Dir, provider="")`,
  `Cipher_Mode::create_or_throw`, `AEAD_Mode::create`, `AEAD_Mode::create_or_throw`, `BlockCipher::create`,
  `BlockCipher::create_or_throw`, `StreamCipher::create`, `StreamCipher::create_or_throw`,
  `MessageAuthenticationCode::create`, `MessageAuthenticationCode::create_or_throw`. Filters: `Botan::get_cipher(spec, key,
  iv, dir)` (`botan/filters`). FFI (C): `botan_cipher_init(&c, spec, flags)`, `botan_block_cipher_init(&bc, name)`,
  `botan_mac_init(&m, spec, 0)` (`botan/ffi`).
- Spec grammar (case-sensitive, exact `==` on names): block cipher `AES-128`, `AES-192`, `AES-256` (no bare `AES`, no
  lowercase, no `Rijndael`). Modes: `<cipher>/<MODE>[(args)][/<padding>]` or canonical `<MODE>(<cipher>[,args])`:
  `CBC` (padding `PKCS7` default, `NoPadding`, `OneAndZeros`, `X9.23`, `ESP`, `CTS`), `CFB[(bits)]`, `XTS`, `GCM[(tag)]`,
  `GCM-SIV`, `CCM[(tag,L)]`, `OCB[(tag)]`, `EAX[(tag)]`, `SIV`; stream forms `CTR-BE`, `CTR(<cipher>[,ctrsize])`,
  `OFB(<cipher>)`; MACs `CMAC(<cipher>)` (alias `OMAC`), `GMAC(<cipher>)`. Examples: `"AES-256/GCM"`, `"AES-128/GCM(12)"`,
  `"AES-128/CBC/PKCS7"`, `"AES-128/CCM(8,3)"`, `"GCM(AES-192)"`, `"CTR(AES-256)"`, `"CMAC(AES-128)"`.
- Key wrap: `Botan::nist_key_wrap[_padded]` / `nist_key_unwrap[_padded]` (`botan/nist_keywrap`) take a `const BlockCipher&`
  - cipher-agnostic, the AES signal is the `BlockCipher::create("AES-256")` that builds it.
  `Botan::rfc3394_keywrap(key, kek)` / `rfc3394_keyunwrap` (`botan/rfc3394`) are AES-only by definition
  (`"AES-" + 8*kek.size()` internally): AES is implied by the function name, key size is runtime.
- Botan 2.x (EOL, still common): public `botan/aes` with classes `Botan::AES_128`, `Botan::AES_192`, `Botan::AES_256`
  (key length in the class name), `Botan::get_cipher_mode(spec, Botan::ENCRYPTION)` (removed in 3), `Botan::ENCRYPTION`
  enum (kept in 3 as deprecated `Cipher_Dir::ENCRYPTION`). Same spec grammar.
- Trap: `Botan::CryptoBox` (`botan/cryptobox`, deprecated) is Serpent/CTR-BE + HMAC(SHA-512), not AES. TLS policy
  `allowed_ciphers()` returns strings like `"AES-256/GCM"` - TLS configuration, not a cipher call.

### Mbed TLS / TF-PSA-Crypto

Samples: `mbedtls/aes_mbedtls_legacy.cpp`, `mbedtls/aes_mbedtls_psa.cpp`, `mbedtls/aes_mbedtls4_kw.cpp`, `mbedtls/not_aes.cpp`.

- Legacy AES module `mbedtls/aes` (public in 2.28 and 3.6; moved to private `mbedtls/private/aes` in 4.x): context
  `mbedtls_aes_context`, `mbedtls_aes_xts_context`; functions `mbedtls_aes_init`, `mbedtls_aes_free`,
  `mbedtls_aes_setkey_enc(ctx, key, keybits)`, `mbedtls_aes_setkey_dec`, `mbedtls_aes_crypt_ecb`, `mbedtls_aes_crypt_cbc`,
  `mbedtls_aes_crypt_cfb128`, `mbedtls_aes_crypt_cfb8`, `mbedtls_aes_crypt_ofb`, `mbedtls_aes_crypt_ctr`,
  `mbedtls_aes_xts_init`, `mbedtls_aes_xts_free`, `mbedtls_aes_xts_setkey_enc/dec(ctx, key, keybits)` (keybits 256 or 512 =
  two AES-128/256 keys), `mbedtls_aes_crypt_xts`; also `mbedtls_internal_aes_encrypt/decrypt`, `mbedtls_aes_self_test`.
  Key length: 3rd argument of `*_setkey_*` (128/192/256). Mode: in the function name. Regex `^mbedtls_aes_(\w+)$`.
- Cipher-agnostic modules, AES only via the `mbedtls_cipher_id_t` argument `MBEDTLS_CIPHER_ID_AES`:
  `mbedtls_gcm_setkey(ctx, MBEDTLS_CIPHER_ID_AES, key, keybits)` (`mbedtls/gcm`), `mbedtls_ccm_setkey(...)`
  (`mbedtls/ccm`), `mbedtls_nist_kw_setkey(ctx, MBEDTLS_CIPHER_ID_AES, key, keybits, is_wrap)` (`mbedtls/nist_kw`, mode
  `MBEDTLS_KW_MODE_KW` / `MBEDTLS_KW_MODE_KWP` on `mbedtls_nist_kw_wrap`). The same functions accept
  `MBEDTLS_CIPHER_ID_ARIA` / `MBEDTLS_CIPHER_ID_CAMELLIA`, so the function alone must not match.
- Generic cipher layer `mbedtls/cipher`: `mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_<bits>_<MODE>)` with modes
  `ECB, CBC, CFB128, CTR, GCM, CCM, CCM_STAR_NO_TAG, OFB, XTS (128/256 only), KW, KWP`;
  `mbedtls_cipher_info_from_string("AES-<bits>-<MODE>")` with exactly the names `AES-{128,192,256}-{ECB,CBC,CFB128,CTR,GCM,CCM,CCM*-NO-TAG,OFB,KW,KWP}`
  and `AES-{128,256}-XTS` (strcmp: case-sensitive); `mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_AES, keybits,
  MBEDTLS_MODE_*)`. CMAC: `mbedtls_cipher_cmac[_starts](mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_ECB), ...)`,
  and AES-only `mbedtls_aes_cmac_prf_128` (`mbedtls/cmac`). Padding: `mbedtls_cipher_set_padding_mode(ctx,
  MBEDTLS_PADDING_PKCS7|..._NONE|...)`.
- PSA Crypto (`psa/crypto`; the only public crypto API in Mbed TLS 4.x / TF-PSA-Crypto 1.x, also in 3.6):
  AES is named only by `psa_set_key_type(&attr, PSA_KEY_TYPE_AES)`; key bits by `psa_set_key_bits(&attr, N)` or the
  import buffer size; mode by the separate, key-agnostic `PSA_ALG_*` constant passed to `psa_set_key_algorithm` /
  `psa_aead_encrypt` / `psa_cipher_encrypt` (`PSA_ALG_GCM`, `PSA_ALG_CCM`, `PSA_ALG_CCM_STAR_NO_TAG`, `PSA_ALG_CTR`,
  `PSA_ALG_CFB`, `PSA_ALG_OFB`, `PSA_ALG_XTS`, `PSA_ALG_ECB_NO_PADDING`, `PSA_ALG_CBC_NO_PADDING`, `PSA_ALG_CBC_PKCS7`,
  `PSA_ALG_CMAC`, `PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, 8)`). `PSA_ALG_GCM` with `PSA_KEY_TYPE_ARIA` is not AES.
- Mbed TLS 4.x `mbedtls/nist_kw` stays public but `mbedtls_nist_kw_wrap(mbedtls_svc_key_id_t key, mode, in, in_len, out,
  out_size, &out_len)` takes a PSA key id - AES is on that key's `PSA_KEY_TYPE_AES`.
- Traps: TLS suite ids such as `MBEDTLS_TLS1_3_AES_256_GCM_SHA384` passed to `mbedtls_ssl_conf_ciphersuites`;
  `MBEDTLS_AES_ENCRYPT`/`MBEDTLS_AES_DECRYPT` are direction constants next to an AES call (matching them would only
  duplicate); `MBEDTLS_AES_C` / `MBEDTLS_AES_ALT` config macros.

### libsodium

Samples: `libsodium/aes_sodium.cpp`, `libsodium/not_aes.cpp`.

- Only AES-256-GCM (`sodium/crypto_aead_aes256gcm.h`, normally reached via `#include <sodium.h>`). Global C functions
  naming AES, key size and mode: `crypto_aead_aes256gcm_keygen`, `crypto_aead_aes256gcm_encrypt`,
  `crypto_aead_aes256gcm_decrypt`, `crypto_aead_aes256gcm_encrypt_detached`, `crypto_aead_aes256gcm_decrypt_detached`,
  `crypto_aead_aes256gcm_beforenm`, `crypto_aead_aes256gcm_encrypt_afternm`, `crypto_aead_aes256gcm_decrypt_afternm`,
  `crypto_aead_aes256gcm_encrypt_detached_afternm`, `crypto_aead_aes256gcm_decrypt_detached_afternm`.
  Non-use helpers: `crypto_aead_aes256gcm_is_available` (CPU probe, AES-NI/ARMv8 crypto required),
  `crypto_aead_aes256gcm_{keybytes,nsecbytes,npubbytes,abytes,messagebytes_max,statebytes}()`, macros
  `crypto_aead_aes256gcm_KEYBYTES` etc., type `crypto_aead_aes256gcm_state`.
- Traps: `crypto_aead_aegis128l_*` / `crypto_aead_aegis256_*` (AEGIS uses the AES round function but is its own algorithm),
  `crypto_aead_[x]chacha20poly1305_*`, `crypto_secretbox_*` (XSalsa20).

## False-positive traps (all libraries)

- Mode templates/functions are cipher-agnostic: Crypto++ `GCM<Twofish>`, `CBC_Mode<Serpent>`, `CMAC<DES_EDE3>`; mbedTLS
  `mbedtls_gcm_setkey(..., MBEDTLS_CIPHER_ID_ARIA, ...)`; PSA `PSA_ALG_GCM` with `PSA_KEY_TYPE_ARIA`; Botan
  `"Serpent/GCM"`, `"Camellia-256/OCB"`, `"ARIA-128/GCM"`; OpenSSL `EVP_aria_256_gcm`, `"ARIA-256-GCM"`, `"SM4-GCM"`.
  Detect AES only from the AES-naming symbol/argument.
- AES inside TLS cipher-suite strings/ids (`"ECDHE-RSA-AES256-GCM-SHA384"`, `"TLS_AES_256_GCM_SHA384"`,
  `MBEDTLS_TLS1_3_AES_256_GCM_SHA384`, Botan TLS policy) - TLS configuration, not an EncryptionAlgorithm call. A regex
  anchored with `^...$` on the whole argument avoids these.
- "AES" as a substring: Crypto++ `HasAESNI()` / `HasAES()`, libsodium `crypto_aead_aes256gcm_is_available`, OpenSSL
  `AES_options()`, AEGIS. Unanchored `AES` regexes will hit them.
- Strings that look right but are rejected by the library: Botan `"AES"`, `"aes-128"` (case-sensitive, size required);
  mbedTLS `"aes-128-cbc"` (strcmp). OpenSSL accepts any case.
- Same family, different algorithm: none named AES must be split out except AEGIS (above). Stitched OpenSSL
  `EVP_aes_*_cbc_hmac_sha*` and BoringSSL `EVP_aead_aes_*_ctr_hmac_sha256` ARE AES (plus HMAC).
- Implicit AES with no AES text: Crypto++ `DefaultEncryptor*` / `DefaultDecryptor*`, Botan `rfc3394_keywrap`. Optional to
  detect; samples mark them as expected.

## Suggested detection rules (sketch, not a config)

No existing `Cpp.*.json` uses `Methods` or `MethodsWithArguments` (all 138 are import-only), so C++ needs method and
argument matching first. For C libraries the symbol prefixes below are globally unique, which matters because the
declaring header is usually reached transitively (`openssl/evp.h` via `openssl/ssl.h`, everything via `sodium.h`), so
gating on the exact header will miss uses; gating on any include under the library's directory is safer.

- OpenSSL `Methods` (Import `openssl/evp`, no Class): every `EVP_aes_*` getter from the list above (KeyLength/Mode from
  the name, like Rust's `openssl::Cipher::aes_256_gcm` entries); `openssl/aes`: `AES_set_encrypt_key`,
  `AES_set_decrypt_key`, `AES_encrypt`, `AES_decrypt`, `AES_ecb_encrypt`, `AES_cbc_encrypt`, `AES_cfb1_encrypt`,
  `AES_cfb8_encrypt`, `AES_cfb128_encrypt`, `AES_ofb128_encrypt`, `AES_ige_encrypt`, `AES_bi_ige_encrypt`,
  `AES_wrap_key`, `AES_unwrap_key`, `AES_ctr128_encrypt`, `AES_wrap_key_padded`, `AES_unwrap_key_padded`;
  `openssl/aead`: every `EVP_aead_aes_*`. Function references without a call (`= EVP_aes_256_ctr;`,
  `(block128_f)AES_encrypt`) need identifier-reference matching.
  `MethodsWithArguments` Regexp on arg 2 of `EVP_CIPHER_fetch` and arg 1 of `EVP_get_cipherbyname`:
  `(?i)^(?:id-)?(AES)-?(?:128|192|256)(?:-(?:ecb|cbc|cbc-cts|cfb|cfb1|cfb8|cfb128|ofb|ctr|gcm|ccm|ocb|xts|siv|gcm-siv|wrap|wrap-pad|wrap-inv|wrap-pad-inv|cbc-hmac-sha1|cbc-hmac-sha256))?$`
  (superset of `Node.AesCryptographyAlgorithm.json`'s pattern). `EVP_get_cipherbynid` arg 1: `^(?:NID_)(aes)_(?:128|192|256)_\w+$`
  and `^NID_id_(aes)(?:128|192|256)_wrap(?:_pad)?$`. MACs: arg 4 of `EVP_Q_mac`, and arg 2 of
  `OSSL_PARAM_construct_utf8_string` when arg 1 is `OSSL_MAC_PARAM_CIPHER` (optional; harder).
- Crypto++: no calls name AES; the signal is a type. Match the type reference `CryptoPP::AES` / `CryptoPP::Rijndael` (and
  `AESEncryption`, `AESDecryption`, `RijndaelEncryption`, `RijndaelDecryption`) anywhere it appears, including as a
  template argument of `ECB_Mode`, `CBC_Mode`, `CBC_CTS_Mode`, `CFB_Mode`, `CFB_FIPS_Mode`, `OFB_Mode`, `CTR_Mode`, `XTS`,
  `XTS_Mode`, `GCM`, `CCM`, `EAX`, `CMAC`, `AutoSeededX917RNG`; Mode from the enclosing template name. Namespaces may be
  dropped by `using namespace CryptoPP;`. Optional: `CryptoPP::DefaultEncryptor[WithMAC]` /
  `DefaultDecryptor[WithMAC]` as AES/CBC. Import gate: `cryptopp/*` or `crypto++/*`.
- Botan: `MethodsWithArguments` Regexp on arg 1 of `Botan::Cipher_Mode::create[_or_throw]`,
  `Botan::AEAD_Mode::create[_or_throw]`, `Botan::BlockCipher::create[_or_throw]`, `Botan::StreamCipher::create[_or_throw]`,
  `Botan::MessageAuthenticationCode::create[_or_throw]`, `Botan::get_cipher`, `Botan::get_cipher_mode`, and arg 2 of
  `botan_cipher_init`, `botan_block_cipher_init`, `botan_mac_init`:
  `^(AES)-(?:128|192|256)(?:/[A-Za-z0-9-]+(?:\([0-9,]+\))?(?:/[A-Za-z0-9.]+)?)?$` and canonical
  `^(?:CBC|CFB|XTS|GCM|GCM-SIV|CCM|OCB|EAX|SIV|CTR|CTR-BE|OFB|CMAC|OMAC|GMAC)\((AES)-(?:128|192|256)(?:,[^)]*)?\)$`
  (case-sensitive, no `(?i)`). `Methods`: `Botan::rfc3394_keywrap`, `Botan::rfc3394_keyunwrap` (Import `botan/rfc3394`);
  Botan 2 constructors/types `Botan::AES_128`, `Botan::AES_192`, `Botan::AES_256` (Import `botan/aes`).
- Mbed TLS: `Methods` every `mbedtls_aes_*` function in `mbedtls/aes` (+ `mbedtls_aes_cmac_prf_128` in `mbedtls/cmac`);
  `MethodsWithArguments` (identifier-argument regex, like Kotlin's `^(?:KeyProperties\.)?KEY_ALGORITHM_(AES)$`):
  arg 2 of `mbedtls_gcm_setkey` / `mbedtls_ccm_setkey` / `mbedtls_nist_kw_setkey` and arg 1 of
  `mbedtls_cipher_info_from_values`: `^MBEDTLS_CIPHER_ID_(AES)$`; arg 1 of `mbedtls_cipher_info_from_type`:
  `^MBEDTLS_CIPHER_(AES)_(?:128|192|256)_\w+$`; arg 1 of `mbedtls_cipher_info_from_string`:
  `^(AES)-(?:128|192|256)-(?:ECB|CBC|CFB128|CTR|GCM|CCM|CCM\*-NO-TAG|OFB|XTS|KW|KWP)$`; arg 2 of `psa_set_key_type`:
  `^PSA_KEY_TYPE_(AES)$`. KeyLength comes from the keybits argument (`*_setkey` arg 4, `psa_set_key_bits` arg 2,
  enum/string name). Import gate: `mbedtls/*` or `psa/*`.
- libsodium `Methods` (Import `sodium` or `sodium/crypto_aead_aes256gcm`): the ten encrypt/decrypt/keygen/beforenm/afternm
  functions listed above, KeyLength=256 Mode=GCM fixed. Exclude `_is_available` and size getters.

## Compile-check status

Each sample was checked with `c++ -std=c++20 -fsyntax-only -Wall` (Apple clang 17):
- OpenSSL `aes_evp_getters.cpp`, `aes_evp_fetch.cpp`, `aes_lowlevel_deprecated.cpp`, `not_aes.cpp`: local Homebrew
  OpenSSL 3.5.2 headers - clean.
- Everything else was compiled against upstream headers downloaded into a scratch directory (not installed), so it is
  compile-checked against real headers but not against a locally installed package:
  - `openssl/aes_boringssl_aead.cpp`: BoringSSL `main` `include/` - clean.
  - `cryptopp/*`: Crypto++ 8.9.0 source tree - clean.
  - `botan/aes_botan3.cpp`, `aes_botan_ffi.cpp`, `not_aes.cpp`: Botan 3.14.1 headers with a hand-written `botan/build.h`
    stub (normally generated by `configure.py`) - clean.
  - `botan/aes_botan2_legacy.cpp`: Botan 2.19.5 headers, `-std=c++17`, stub `build.h` - no errors; one warning from
    Botan 2's own `aes.h` ("this header will be made internal in the future").
  - `mbedtls/aes_mbedtls_legacy.cpp`, `aes_mbedtls_psa.cpp`, `not_aes.cpp`: Mbed TLS 3.6.8 `include/` - clean.
  - `mbedtls/aes_mbedtls4_kw.cpp` and `aes_mbedtls_psa.cpp`: TF-PSA-Crypto 1.3.0 `include/` + `drivers/builtin/include/`
    - clean (confirmed `<mbedtls/aes.h>` is not found there, i.e. legacy AES is private in 4.x).
  - `libsodium/*`: libsodium 1.0.23 `src/libsodium/include` with `version.h` generated from `version.h.in` - clean.
- Nothing was linked or run. The `CMakeLists.txt` files were not exercised.

## Sources

- OpenSSL: local `/opt/homebrew/opt/openssl@3/include/openssl/{evp,aes,obj_mac,modes,core_names,cmac}.h` (3.5.2);
  https://github.com/openssl/openssl/blob/openssl-4.1.1/include/openssl/aes.h,
  https://github.com/openssl/openssl/blob/openssl-4.1.1/include/openssl/evp.h,
  https://github.com/openssl/openssl/blob/openssl-3.5.2/providers/implementations/include/prov/names.h
- BoringSSL: https://github.com/google/boringssl/blob/main/include/openssl/aead.h, `.../include/openssl/aes.h`, `.../include/openssl/cipher.h`
- Crypto++ 8.9.0: https://github.com/weidai11/cryptopp/tree/CRYPTOPP_8_9_0 (`aes.h`, `rijndael.h`, `modes.h`, `gcm.h`,
  `ccm.h`, `eax.h`, `xts.h`, `cmac.h`, `default.h`, `osrng.h`, `cpu.h`)
- Botan 3.14.1: https://github.com/randombit/botan/tree/3.14.1/src/lib (`block/aes/info.txt`, `block/block_cipher.cpp`,
  `modes/cipher_mode.{h,cpp}`, `modes/aead/aead.cpp`, `stream/stream_cipher.cpp`, `mac/mac.cpp`,
  `misc/nist_keywrap/nist_keywrap.h`, `misc/rfc3394/rfc3394.{h,cpp}`, `misc/cryptobox/cryptobox.cpp`, `ffi/ffi.h`,
  `utils/algorithm_spec.h`, `configure.py`); Botan 2.19.5: https://github.com/randombit/botan/tree/2.19.5
- Mbed TLS 3.6.8: https://github.com/Mbed-TLS/mbedtls/tree/mbedtls-3.6.8 (`include/mbedtls/{aes,cipher,gcm,ccm,nist_kw,cmac}.h`,
  `library/cipher.c`, `library/cipher_wrap.c`); TF-PSA-Crypto 1.3.0: https://github.com/Mbed-TLS/TF-PSA-Crypto/tree/v1.3.0
  (`include/psa/crypto.h`, `include/psa/crypto_values.h`, `include/mbedtls/nist_kw.h`, `drivers/builtin/include/mbedtls/private/`)
- libsodium 1.0.23: https://github.com/jedisct1/libsodium/blob/1.0.23-RELEASE/src/libsodium/include/sodium/crypto_aead_aes256gcm.h
- Windows: https://github.com/mingw-w64/mingw-w64/blob/master/mingw-w64-headers/include/bcrypt.h, `.../wincrypt.h`
- CommonCrypto: local macOS SDK `usr/include/CommonCrypto/{CommonCryptor,CommonSymmetricKeywrap}.h`
- Poco: https://github.com/pocoproject/poco/blob/main/Crypto/include/Poco/Crypto/CipherKey.h
- LIM parity: `src/Lim.Common/Resources/FrameworkUsagesExtractors/{Java,Kotlin,Rust,Go,Node,Python,Dotnet,Scala}*Aes*.json`
