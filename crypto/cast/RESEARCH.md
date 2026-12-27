# CAST in C++ - detection research for LIM `EncryptionAlgorithm` / `"algorithm": "CAST"`

## Summary

CAST-128 (Adams & Tavares, RFC 2144), also named **CAST5**, is a 64-bit-block Feistel block cipher with a 40-128-bit key
in 8-bit steps (5-16 bytes; keys of 80 bits or less use 12 rounds instead of 16). It is the classic OpenPGP cipher
(OpenPGP algorithm id 3, the GnuPG default before 2.1), and it appears in CMS/S-MIME (OID `1.2.840.113533.7.66.10`)
and PKCS#11. CAST-256 (RFC 2612, also called **CAST6**) is a different cipher of the same family: 128-bit block, 48 rounds,
128-256-bit keys. Among C++ libraries, only Crypto++ (`CryptoPP::CAST256`) and the end-of-life Botan 2 (`Botan::CAST_256`,
`"CAST-256"`) have CAST-256. Today LIM has one CAST config, `Python.PyCryptoCastCryptographyAlgorithm.json`
(`Crypto.Cipher.CAST` / `Cryptodome.Cipher.CAST` import + `CAST.new`, label `"algorithm": "CAST"`, no properties).
No other language (Java/Go/Rust/.NET/Node) detects CAST. Suggested mapping: every CAST-128/CAST5 shape and every CAST-256
shape maps to `"algorithm": "CAST"`. To distinguish CAST-256, add `"ParameterSet": "CAST-256"` in a separate config, as
the ML-KEM configs do (ML-KEM uses a per-variant config with `ParameterSet`). Owner decision below.
Properties to extract when the code states them: mode, padding, `KeyLength` (always a runtime argument or a library
constant, never part of the symbol name).

**The main trap is the C++ language itself.** `static_cast`, `dynamic_cast`, `reinterpret_cast`, `const_cast`,
`std::bit_cast`, `std::*_pointer_cast`, `std::any_cast`, `boost::lexical_cast` / `numeric_cast` / `polymorphic_downcast`,
`gsl::narrow_cast`, `absl::bit_cast`, `qobject_cast` / `qvariant_cast`, pybind11 `obj.cast<T>()` / `py::cast`, LLVM `cast` /
`dyn_cast` / `cast_or_null`, Chromium `base::checked_cast` / `saturated_cast`, SIMD `_mm_cast*` intrinsics, Botan's own
`Botan::cast_char_ptr_to_uint8` / `cast_uint8_ptr_to_char` / `typecast_copy` (public `botan/mem_ops.h`), project macros `CAST(T,x)`,
and identifiers such as `Cast`, `CastSession` (Google Cast), `broadcast`, `multicast`, `forecast`, `podcast`, `Castle`. The
include paths `boost/cast`, `boost/numeric/conversion/cast` and `absl/base/casts` end in "cast"/"casts". The cipher
classes and functions also share the CAST prefix with these: OpenSSL `CAST_set_key`, Crypto++ `CAST128`.
**Rules:** match only exact, library-qualified symbol names (with their Import). Never use a `cast` substring, a
case-insensitive `/cast/` regex over identifiers, a bare method `Name: "cast"`, or a suffix match on an include path.
Anchor cipher-name strings at both ends. Samples: `other/not_cast_cpp_casts.cpp` plus a `not_cast.cpp` in every library directory.

How C++ code names CAST, by library:
- By function name: OpenSSL `EVP_cast5_cbc` and `CAST_set_key`; Nettle `cast5_set_key` and `cast128_encrypt`.
- By class or template argument: Crypto++ `CBC_Mode<CAST128>` and `CAST256`; Botan 2 `Botan::CAST_128` and `Botan::CAST_256`.
- By a string: OpenSSL `EVP_CIPHER_fetch(.., "CAST5-CBC", ..)` and `EVP_get_cipherbyname("cast")`; Botan `"CAST-128/CBC/PKCS7"`
  and its alias `"CAST5"`; libgcrypt `gcry_cipher_map_name("CAST5")`.
- By an enum constant passed to a cipher-agnostic function: libgcrypt `GCRY_CIPHER_CAST5`; CommonCrypto `kCCAlgorithmCAST`;
  OpenSSL `NID_cast5_cbc`; PKCS#11 `CKM_CAST5_CBC`.

## Decision: CAST-256 uses the CAST label

Owner decision: every CAST-128/CAST5 and CAST-256 shape uses `"algorithm": "CAST"`, as Python does. Add
`"ParameterSet": "CAST-256"` only where the call names the variant (Crypto++ `CAST256`, Botan 2 `CAST_256` / `"CAST-256"`).
No new label and no LIM registration change.

## Libraries chosen

Ranking used GitHub code-search hit counts (`language:C++`, run 2026-12-26). The counts include vendored library copies,
so read them as rough magnitudes:
- OpenSSL: `"openssl/cast.h"` 1178, `CAST_set_key` 707, `EVP_cast5_cbc` 274
- Nettle: `"nettle/cast128.h"` 165, `cast5_set_key` 165, `cast128_set_key` 52
- Crypto++: `"cryptopp/cast.h"` 159, `CryptoPP::CAST128` 78, `CryptoPP::CAST256` 28
- libgcrypt: `GCRY_CIPHER_CAST5` 152
- Botan: `CAST_128 Botan` 265, `"CAST5" Botan` 195
- CommonCrypto: `kCCAlgorithmCAST` 61, but only 7 with the CommonCryptor include

The noisy tokens `CAST128` (4480), `"CAST-128"` (2396) and `CAST256` (2940) are mostly vendored Crypto++/Botan sources.
Mbed TLS (no version), wolfSSL (NIDs only), libsodium, Windows CNG/CryptoAPI, Qt and Abseil do not implement CAST.

| Library | Version checked | Headers (as LIM sees them) | Why chosen |
|---|---|---|---|
| OpenSSL (+ LibreSSL, BoringSSL decrepit) | 3.5.2 local; master upstream; LibreSSL master; BoringSSL main | `openssl/evp`, `openssl/cast`, `openssl/obj_mac`/`openssl/objects`, `openssl/cms`; BoringSSL: `openssl/cipher`, `openssl/cast` | By far the most CAST hits; default crypto library everywhere |
| Nettle | 4.0 local | `nettle/cast128`, `nettle/nettle-meta` (+ generic `nettle/cbc`, `cfb`, `ctr`, `cmac`) | Second by include count; GnuTLS/GnuPG ecosystem C library used from C++ |
| Crypto++ | 8.9.0 | `cryptopp/cast` (+ `cryptopp/modes`, `eax`, `gcm`, `ccm`, `cmac`) | Most used native C++ crypto class library; only C++ library with current CAST-256 |
| libgcrypt | 1.12.2 local; master `cipher/cast5.c`, `cipher/mac-cmac.c` | `gcrypt` | GnuPG's library; CAST5 is an OpenPGP cipher, so OpenPGP C++ code calls it |
| Botan | 3.14.1 (current), 2.19.5 (legacy, EOL) | `botan/block_cipher`, `botan/cipher_mode`, `botan/aead`, `botan/stream_cipher`, `botan/mac`, `botan/filters`, `botan/ffi`; Botan 2 only: `botan/cast128`, `botan/cast256` | Second modern C++ crypto library; packaged in all distros/vcpkg/conan |

Considered, not sampled (identifiers verified against local or upstream headers):
- **Apple CommonCrypto** (`CommonCrypto/CommonCryptor`, macOS SDK 15.5): enum constant `kCCAlgorithmCAST` (value 3) as the
  `CCAlgorithm` argument of `CCCrypt` (arg 2), `CCCryptorCreate` (arg 2), `CCCryptorCreateFromData` (arg 2) and
  `CCCryptorCreateWithMode` (arg 3). With `CCCrypt`/`CCCryptorCreate[FromData]` the mode is CBC unless `kCCOptionECBMode` is
  set. `CCCryptorCreateWithMode` takes `kCCModeECB|CBC|CFB|CFB8|OFB|CTR`. Key constants: `kCCKeySizeMinCAST` (5),
  `kCCKeySizeMaxCAST` (16), `kCCBlockSizeCAST` (8), `kCCContextSizeCAST`. Detect the identifier `kCCAlgorithmCAST` wherever it
  is referenced; the Blowfish research's `commoncrypto/` sample shows the same shapes with `kCCAlgorithmBlowfish`.
- **PKCS#11** (`pkcs11.h`, `pkcs11t.h`, and Botan's `botan/p11.h` wrappers): `CKM_CAST5_{KEY_GEN,ECB,CBC,CBC_PAD,MAC,MAC_GENERAL}`
  and their `CKM_CAST128_*` aliases (same values), `CKK_CAST5`/`CKK_CAST128`, `CKM_PBE_MD5_CAST5_CBC` / `CKM_PBE_SHA1_CAST5_CBC`
  (and `*_CAST128_*`). Botan exposes them as `Botan::PKCS11::MechanismType::Cast5Cbc`, `Cast128Cbc`, etc. **Trap:**
  `CKM_CAST_*`, `CKM_CAST3_*`, `CKK_CAST`, `CKK_CAST3` and `CKM_PBE_MD5_CAST_CBC` / `CKM_PBE_MD5_CAST3_CBC` are the older
  Entrust CAST and CAST3 ciphers, not CAST-128. Whether they count as "CAST" is a judgement call. The safe choice is to
  match only `CAST5`/`CAST128`.
- **wolfSSL**: no CAST implementation. `wolfssl/openssl/evp.h` only `#define`s `NID_cast5_*` numbers (108-111); there is no `EVP_cast5_*`.
- **Poco::Crypto**: `Poco::Crypto::CipherKey("cast5-cbc", ...)` takes OpenSSL cipher names, so the OpenSSL name regex applies.
- **OpenPGP libraries** (rnp `rnp_op_encrypt_set_cipher(op, "CAST5")`, GPGME has no cipher choice): out of scope, string-named.
- **Hand-rolled / vendored implementations**: vendored Crypto++ is included as `#include "cast.h"`, so the import is `cast`.
  That is ambiguous with project-local `cast.h` helper headers, so do not use a bare `cast` import.

## Detection facts per library

### OpenSSL (and LibreSSL / BoringSSL)

Samples: `openssl/cast_evp.cpp`, `openssl/cast_lowlevel.cpp`, `openssl/cast_boringssl.cpp`, `openssl/not_cast.cpp`.

- **EVP getters** (`openssl/evp`): the symbol names both the algorithm and the mode: `EVP_cast5_ecb`, `EVP_cast5_cbc`,
  `EVP_cast5_cfb64`, `EVP_cast5_ofb`.
  - `EVP_cast5_cfb` is a `#define` alias of `EVP_cast5_cfb64` in OpenSSL and LibreSSL.
  - They are not deprecated in OpenSSL 3, but they only work after `OSSL_PROVIDER_load(NULL, "legacy")`.
  - Shapes: direct call, `auto c = EVP_cast5_ecb()`, member initializer, address taken as a function pointer
    (`const EVP_CIPHER *(*g)() = EVP_cast5_cbc;`), behind a `#define`, and as an argument to `PEM_write_bio_PrivateKey(.., EVP_cast5_cbc(), ..)`
    or `CMS_encrypt(certs, in, EVP_cast5_cbc(), flags)`.
- **By name**: `EVP_CIPHER_fetch(libctx, name, props)` (3.x) and `EVP_get_cipherbyname(name)` (all versions).
  - Names verified by running both against local OpenSSL 3.5.2 with the legacy provider:
    - `CAST5-CBC` (aliases `CAST`, `CAST-CBC`, OID `1.2.840.113533.7.66.10`), `CAST5-ECB`, `CAST5-CFB`, `CAST5-OFB`.
    - Legacy `OBJ_NAME` names: `cast`, `cast-cbc`, `CAST-cbc`, `cast5-cbc`, `cast5-ecb`, `cast5-cfb`, `cast5-ofb`.
  - OpenSSL 3 lookups are case-insensitive (`Cast5-Cbc` works). OpenSSL 1.1.1 and LibreSSL are case-sensitive but register
    exactly `CAST`, `cast`, `CAST-cbc`, `cast-cbc`, `CAST5-{CBC,ECB,CFB,OFB}`, and `cast5-{cbc,ecb,cfb,ofb}`.
  - **These names return NULL:** `CAST5`, `cast5`, `CAST-128`, `CAST128`, `CAST5-CFB64`, `CAST-ECB`, `CAST5-CTR`. OpenSSL
    has no bare `CAST5` name and no CTR mode for CAST. Matching them anyway (the developer clearly meant CAST) is a
    judgement call. The regex below excludes them.
  - Regex (case-insensitive): `^(?:cast5-(cbc|ecb|cfb|ofb)|cast(?:-cbc)?|1\.2\.840\.113533\.7\.66\.10)$`. The mode is the
    suffix; no suffix means CBC.
  - Name macros as arguments: `SN_cast5_cbc` "CAST5-CBC", `LN_cast5_cbc` "cast5-cbc", `SN_cast5_ecb`/`LN_cast5_ecb`,
    `SN_cast5_cfb64` "CAST5-CFB", `LN_cast5_cfb64` "cast5-cfb", `SN_cast5_ofb64` "CAST5-OFB", `LN_cast5_ofb64` "cast5-ofb".
  - BoringSSL's `EVP_get_cipherbyname` knows no CAST name (checked in `crypto/cipher/get_cipher.cc`), and BoringSSL has no `EVP_CIPHER_fetch`.
- **By NID**: `EVP_get_cipherbynid(NID_cast5_cbc|NID_cast5_ecb|NID_cast5_cfb64|NID_cast5_ofb64)` (108-111) and
  `EVP_get_cipherbyobj(OBJ_nid2obj(NID_cast5_*))`. The `NID_cast5_*` identifier itself is the signal.
  `NID_pbeWithMD5AndCast5_CBC` (112) is only an OID: OpenSSL has no PBE implementation for it (it is not in `evp_pbe.c`).
- **Key length**: the EVP default is 16 bytes (`EVP_CAST5_KEY_SIZE` in LibreSSL). It is changed at runtime with
  `EVP_CIPHER_CTX_set_key_length(ctx, bytes)` (5..16) or with `OSSL_CIPHER_PARAM_KEYLEN` ("keylen") in the params of
  `EVP_EncryptInit_ex2` or `EVP_CIPHER_CTX_set_params`.
- **Low-level API** (`openssl/cast`): deprecated in 3.0 (`OSSL_DEPRECATEDIN_3_0`), not deprecated in LibreSSL.
  - Functions: `CAST_set_key(key, len, data)` (len in bytes, 5..16), `CAST_encrypt`, `CAST_decrypt`, `CAST_ecb_encrypt` (ECB),
    `CAST_cbc_encrypt` (CBC), `CAST_cfb64_encrypt` (CFB), `CAST_ofb64_encrypt` (OFB).
  - Types: `CAST_KEY`, `CAST_LONG`. Constants: `CAST_ENCRYPT`, `CAST_DECRYPT`, `CAST_BLOCK` (8), `CAST_KEY_LENGTH` (16).
    `CAST_BLOCK` and `CAST_KEY_LENGTH` are outside the deprecation guard.
- **BoringSSL** (`decrepit`):
  - `openssl/cipher` declares `EVP_cast5_ecb` and `EVP_cast5_cbc` only (no cfb/ofb getters).
  - `openssl/cast` declares `CAST_set_key` (len is `size_t`), `CAST_ecb_encrypt`, `CAST_encrypt`, `CAST_decrypt`,
    `CAST_cbc_encrypt` and `CAST_cfb64_encrypt` (no `CAST_ofb64_encrypt`).
- **OpenSSL has no CAST-256.**
- **Traps**:
  - C++ casts and user `CAST(...)` / `CAST_PTR` macros next to OpenSSL calls (match exact OpenSSL function names, not a `CAST_` prefix).
  - Other 64-bit legacy-provider ciphers: `EVP_bf_*`, `EVP_idea_*`, `EVP_rc2_*`, `EVP_des_*`.
  - `CAMELLIA-*` names (they start with "CA").
  - Strings containing "cast" (`broadcast`); the name regex must be anchored on both ends.
  - `OSSL_PROVIDER_load(.., "legacy")` is algorithm-agnostic.

### Nettle

Samples: `nettle/cast_nettle.cpp`, `nettle/not_cast.cpp`.

- The header `nettle/cast128` declares only CAST-128, so the include alone is a safe Imports signal. This differs from
  `nettle/blowfish`, which also declares bcrypt.
- Functions, which name the algorithm: `cast5_set_key(ctx, length, key)` (variable key, 5..16 bytes), `cast128_set_key(ctx, key)`
  (fixed 16 bytes), `cast128_encrypt`, `cast128_decrypt`. Each is a `#define` of a `nettle_`-prefixed symbol
  (`nettle_cast5_set_key`, `nettle_cast128_set_key`, `nettle_cast128_encrypt`, `nettle_cast128_decrypt`), and code can call either form.
- Type `struct cast128_ctx`. Constants: `CAST128_BLOCK_SIZE` (8), `CAST128_KEY_SIZE` (16), `CAST5_MIN_KEY_SIZE` (5),
  `CAST5_MAX_KEY_SIZE` (16).
- Meta object `nettle_cast128` (`nettle/nettle-meta`, `const struct nettle_cipher`, `.name` = "cast128").
- Modes are generic: `cbc_encrypt`/`cbc_decrypt`, `cfb_encrypt`, `cfb8_encrypt`, `ctr_crypt`, and `cmac64_set_key` / `cmac64_update` /
  `cmac64_digest`. Each receives `(nettle_cipher_func *)cast128_encrypt` as a function-pointer argument, usually through a
  C-style cast or `reinterpret_cast`, and the mode comes from the generic function's name.
  - The macro forms `CBC_CTX(struct cast128_ctx, CAST128_BLOCK_SIZE)` + `CBC_ENCRYPT(&c, cast128_encrypt, ...)` (also `CFB_*`, `CTR_*`, `CMAC64_*`)
    need macro expansion or argument matching.
  - Nettle's EAX/GCM/CCM need a 128-bit block, so they are never used with CAST-128.
- Nettle has no CAST-256.
- Traps: `camellia*` and `nettle_camellia*`; generic `cbc_encrypt` / `cmac64_*` over `des3_encrypt` or `blowfish_encrypt`.

### Crypto++

Samples: `cryptopp/cast_cryptopp.cpp`, `cryptopp/not_cast.cpp`.

- Header `cryptopp/cast`, namespace `CryptoPP`. The header declares only CAST, so it is a safe Imports signal.
- The algorithm is named by a class:
  - `CryptoPP::CAST128` (`CAST128_Info::StaticAlgorithmName()` = "CAST-128"; key 5..16 bytes, `DEFAULT_KEYLENGTH` 16,
    `MIN_KEYLENGTH` 5, `MAX_KEYLENGTH` 16, `BLOCKSIZE` 8).
  - `CryptoPP::CAST256` ("CAST-256"; key 16..32 bytes in steps of 4, `DEFAULT_KEYLENGTH` 16, `MAX_KEYLENGTH` 32, `BLOCKSIZE` 16).
  - Typedefs `CAST128Encryption`/`CAST128Decryption` and `CAST256Encryption`/`CAST256Decryption`, and the nested
    `CAST128::Encryption`/`Decryption`. `CryptoPP::CAST` is only the shared S-box base class.
- Usually the class is a template argument of a cipher-agnostic mode (`cryptopp/modes`): `ECB_Mode<CAST128>`, `CBC_Mode<CAST128>`,
  `CBC_CTS_Mode<CAST128>`, `CFB_Mode<CAST128>`, `OFB_Mode<CAST128>`, `CTR_Mode<CAST128>`, each with nested `::Encryption`/`::Decryption`.
  - AEAD: `EAX<CAST128>` (`cryptopp/eax`). MAC: `CMAC<CAST128>` (`cryptopp/cmac`).
  - CAST-256 only (16-byte block): `GCM<CAST256>` (`cryptopp/gcm`) and `CCM<CAST256, tag>` (`cryptopp/ccm`).
  - `CAST128::Encryption` + `CBC_Mode_ExternalCipher::Encryption` also names it.
  - The mode is the outer template name. The padding is the `BlockPaddingSchemeDef` argument of `StreamTransformationFilter`
    (default PKCS for ECB/CBC).
- Key length is a runtime argument (`SetKey`/`SetKeyWithIV`/constructor length) or one of the constants above.
- C++ shapes in the sample: `using Cast5Cbc = CBC_Mode<CAST128>;`, a member of that alias type,
  `auto` + `std::make_unique<CFB_Mode<CAST128>::Encryption>`, fully qualified `CryptoPP::CBC_Mode<CryptoPP::CAST128>`, and
  `using namespace CryptoPP`.
- Crypto++ has no runtime name lookup in the library: its by-name factory registrations
  (`RegisterSymmetricCipherDefaultFactories<CTR_Mode<CAST128>>`) live only in the test program (`regtest3.cpp`).
- Traps: `Blowfish`, `IDEA`, `Camellia` (starts with "Ca") in the same templates; user types containing "cast"; C++ casts
  (Crypto++ headers alone contain 122 `static_cast` and 77 `reinterpret_cast`).

### libgcrypt

Samples: `libgcrypt/cast_gcrypt.cpp`, `libgcrypt/not_cast.cpp`.

- Header `gcrypt`, which is cipher-agnostic, so the include is not a signal.
- CAST5 is named by the enum `GCRY_CIPHER_CAST5` (3) in `gcry_cipher_open(&h, GCRY_CIPHER_CAST5, mode, flags)`.
  - Modes: `GCRY_CIPHER_MODE_ECB|CBC|CFB|CFB8|OFB|CTR|EAX`. `GCM`/`CCM`/`OCB`/`XTS`/`SIV` need a 128-bit block and fail.
  - Flags: `GCRY_CIPHER_CBC_CTS` (CBC-CTS), `GCRY_CIPHER_CBC_MAC`, and `GCRY_CIPHER_ENABLE_SYNC` (OpenPGP CFB resync).
- By name: `gcry_cipher_map_name("CAST5")`. The comparison is case-insensitive (`stricmp`) and CAST5 has no aliases and no OIDs.
  `"CAST-128"` and `"CAST128"` return 0.
- MAC: `gcry_mac_open(&m, GCRY_MAC_CMAC_CAST5, 0, ctx)` (204); by name `gcry_mac_map_name("CMAC_CAST5")` (case-insensitive).
- Key length is always 128 bits: libgcrypt's CAST5 `setkey` rejects any key that is not 16 bytes.
- The constant can sit in a variable or table first (sample `algorithm_in_constant`), as in OpenPGP code mapping algorithm
  ids. Matching any reference to `GCRY_CIPHER_CAST5` / `GCRY_MAC_CMAC_CAST5` is more robust than matching only call arguments.
  `gcry_cipher_get_algo_keylen(GCRY_CIPHER_CAST5)` and `gcry_cipher_algo_name(GCRY_CIPHER_CAST5)` are reference-only; detecting
  them is a judgement call.
- libgcrypt has no CAST-256.
- Traps: `GCRY_CIPHER_BLOWFISH`, `GCRY_CIPHER_IDEA`, `GCRY_CIPHER_3DES`, `GCRY_CIPHER_CAMELLIA*`, `GCRY_MAC_CMAC_CAMELLIA`.

### Botan

Samples: `botan/cast_botan3.cpp`, `botan/cast_botan_ffi.cpp`, `botan/cast_botan2_legacy.cpp`, `botan/not_cast.cpp`.

- **Botan 3**: `botan/cast128.h` is internal (the `cast128` module's `info.txt` declares no `header:public`), so CAST-128 is
  named only by a string inside a spec. Names are compared with `==` and are case-sensitive: exactly `CAST-128` (the reported
  name) or the alias `CAST5`. Botan's CAST-128 accepts keys of 11..16 bytes. Botan 3 has no CAST-256 (it was removed in 3.0).
- **Factories** (namespace `Botan`, static, return `std::unique_ptr`):
  - `BlockCipher::create[_or_throw]("CAST-128"|"CAST5")`
  - `Cipher_Mode::create[_or_throw](spec, Cipher_Dir::Encryption|Decryption)`
  - `AEAD_Mode::create[_or_throw]("CAST-128/EAX", dir)`
  - `StreamCipher::create[_or_throw]("CTR(CAST-128)"|"CTR-BE(CAST-128)"|"OFB(CAST-128)")`
  - `MessageAuthenticationCode::create[_or_throw]("CMAC(CAST-128)")`
  - Filters: `Botan::get_cipher(spec, key, iv, dir)` (`botan/filters`)
  - FFI (`botan/ffi`): `botan_cipher_init(&c, spec, flags)`, `botan_block_cipher_init(&bc, "CAST-128")`, `botan_mac_init(&m, "CMAC(CAST-128)", 0)`
- **Cipher-mode spec grammar**: `<cipher>/<MODE>[/<padding>]` or the canonical `<MODE>(<cipher>[,args])`, where `<cipher>` is `CAST-128` or `CAST5`.
  - Modes: `CBC` (padding `PKCS7` by default, `NoPadding`, `OneAndZeros`, `X9.23`, `ESP`, `CTS`), `CFB[(bits)]` (default 64),
    `EAX[(tag)]`, `CTR-BE`/`CTR`, `OFB`.
  - A cascade such as `Cascade(Serpent,CAST-128)` nests CAST inside another name.
  - Regex (case-sensitive):
    `^(?:(?:CAST-128|CAST5)/(CBC|CFB|EAX|CTR-BE|CTR|OFB)(?:\(\d+\))?(?:/[\w.]+)?|(CBC|CFB|EAX|CTR-BE|CTR|OFB|CMAC|OMAC)\((?:CAST-128|CAST5)(?:,[^)]*)?\)|CAST-128|CAST5)$`.
    To catch cascades, also accept `(?<![\w-])(?:CAST-128|CAST5)(?![\w-])` inside `Cascade(...)`.
  - OID names: `"CAST-128/CBC"` (`1.2.840.113533.7.66.10`) and `"KeyWrap.CAST-128"`.
- **Botan 2.x** (EOL end of 2024, still common):
  - Public `botan/cast128` with class `Botan::CAST_128`, and `botan/cast256` with class `Botan::CAST_256` (keys 4..32 bytes in steps of 4).
  - `"CAST-256"` is valid in every factory (no alias). With its 128-bit block, `"CAST-256/GCM"`, `/OCB`, `/CCM` and `/SIV` work.
  - `Botan::get_cipher_mode(spec, Botan::ENCRYPTION)` exists only in Botan 2 (removed in 3). The spec grammar is the same as Botan 3.
- **Traps**:
  - `Botan::cast_char_ptr_to_uint8`, `Botan::cast_uint8_ptr_to_char`, `Botan::typecast_copy` (public `botan/mem_ops.h`, very common in
    Botan-using code).
  - `"Cascade(...)"` (starts with "Cas"), `"Camellia-128"`, `"Blowfish"`, `"IDEA"`.
  - Wrong case: `"cast-128/CBC"` returns nullptr. Detecting it is a judgement call; the regex above does not.

## False-positive traps (all libraries)

- **C++ cast operators and cast-named helpers**: the full list is in the summary and in `other/not_cast_cpp_casts.cpp`. In
  LIM terms:
  - Never add `Methods` with `Name` `cast`, `dyn_cast`, `bit_cast`, etc.
  - Never use `Imports` ending in `cast` (`boost/cast`, `boost/numeric/conversion/cast`, `absl/base/casts`).
  - Never use an unqualified `Class` `Cast`.
  - Never use a case-insensitive `cast` substring regex on identifiers or strings.
  - If the C++ extractor turns `static_cast<T>(x)` into a call named `static_cast`, make sure no CAST rule can match it.
    A rule keyed on Import `openssl/cast` + Name `CAST_*` cannot.
- **Different algorithms in the same APIs**: Blowfish, IDEA, RC2, DES/3DES (the other 64-bit legacy ciphers), and Camellia,
  whose names start with "CA" (`CAMELLIA-128-CBC`, `GCRY_CIPHER_CAMELLIA128`, `CryptoPP::Camellia`, `nettle_camellia128`, Botan
  `"Camellia-128"`).
- **CAST vs CAST3 / original CAST** (PKCS#11 `CKM_CAST_*`, `CKM_CAST3_*`): different, older ciphers. See the PKCS#11 note above.
- **OpenSSL non-names**: `"CAST5"`, `"CAST-128"`, `"CAST128"` and `"cast5-cfb64"` fail at runtime. Botan `"cast-128"` (wrong case)
  fails. libgcrypt `"CAST-128"` fails.

## Suggested detection rules (sketch, not a config)

Label `"algorithm": "CAST"`, `"Types": ["EncryptionAlgorithm"]`, `"Language": "CPlusPlus"`. For CAST-256, either use the
same config or a sibling config with `"ParameterSet": "CAST-256"`.

- **OpenSSL**:
  - Methods `Import: openssl/evp` + `Name` in {`EVP_cast5_ecb`, `EVP_cast5_cbc`, `EVP_cast5_cfb64`, `EVP_cast5_cfb`, `EVP_cast5_ofb`}.
    Also accept `Import: openssl/cipher` for BoringSSL.
  - Methods `Import: openssl/cast` + {`CAST_set_key`, `CAST_encrypt`, `CAST_decrypt`, `CAST_ecb_encrypt`, `CAST_cbc_encrypt`,
    `CAST_cfb64_encrypt`, `CAST_ofb64_encrypt`}. The include `openssl/cast` alone is a safe Imports signal (exact path, CAST only).
  - MethodsWithArguments `EVP_CIPHER_fetch` (arg 2) and `EVP_get_cipherbyname` (arg 1) with the case-insensitive anchored regex
    `^(?:cast5-(?:cbc|ecb|cfb|ofb)|cast(?:-cbc)?|1\.2\.840\.113533\.7\.66\.10)$`.
  - Identifier arguments `SN_cast5_*`, `LN_cast5_*`, `NID_cast5_*` to `EVP_get_cipherbyname` / `EVP_get_cipherbynid` / `OBJ_nid2obj`.
  - Mode comes from the suffix (none means CBC). KeyLength comes from `EVP_CIPHER_CTX_set_key_length` arg 2 or `CAST_set_key` arg 2 (bytes).
- **Nettle**:
  - Imports `nettle/cast128` (safe).
  - Methods `Import: nettle/cast128` + {`cast5_set_key`, `cast128_set_key`, `cast128_encrypt`, `cast128_decrypt`} and their `nettle_`
    forms. KeyLength: `cast5_set_key` arg 2 in bytes, or 128 for `cast128_set_key`.
  - `nettle_cast128` (Import `nettle/nettle-meta`) as an identifier reference.
  - Mode from the enclosing generic call (`cbc_*`, `cfb_*`, `cfb8_*`, `ctr_crypt`, `cmac64_*`) when `cast128_encrypt` is its function-pointer argument (stretch).
- **Crypto++**:
  - Imports `cryptopp/cast` (safe).
  - Methods `Import: cryptopp/cast` + `Class` `CAST128` (also `CAST128Encryption`/`CAST128Decryption`), and the same for `CAST256` with
    `ParameterSet=CAST-256`. These should also match when the class is a template argument of
    `ECB_Mode`/`CBC_Mode`/`CBC_CTS_Mode`/`CFB_Mode`/`OFB_Mode`/`CTR_Mode`/`EAX`/`GCM`/`CCM`/`CMAC`.
  - Mode from the outer template name.
- **libgcrypt**:
  - Match references to the identifiers `GCRY_CIPHER_CAST5` / `GCRY_MAC_CMAC_CAST5` (Import `gcrypt`). At minimum use
    MethodsWithArguments on `gcry_cipher_open` (arg 2) / `gcry_mac_open` (arg 2). Mode from arg 3 (`GCRY_CIPHER_MODE_*`). KeyLength=128.
  - `gcry_cipher_map_name` (arg 1) with case-insensitive `^CAST5$`. `gcry_mac_map_name` (arg 1) with case-insensitive `^CMAC_CAST5$`.
  - Do not use Imports (`gcrypt` is cipher-agnostic).
- **Botan 3**:
  - MethodsWithArguments (case-sensitive regex above) on `Botan::BlockCipher::create[_or_throw]`, `Botan::Cipher_Mode::create[_or_throw]`,
    `Botan::AEAD_Mode::create[_or_throw]`, `Botan::StreamCipher::create[_or_throw]`, `Botan::MessageAuthenticationCode::create[_or_throw]`,
    `Botan::get_cipher`, `Botan::get_cipher_mode` (Botan 2), and `botan_cipher_init`/`botan_block_cipher_init`/`botan_mac_init` (arg 2).
  - Do not use Imports: the headers are cipher-agnostic.
  - For Botan 2, also Imports `botan/cast128` + Class `Botan::CAST_128`, and Imports `botan/cast256` + Class `Botan::CAST_256`
    (CAST-256). Add the string `CAST-256` to the regex for Botan 2 specs.
- **CommonCrypto** (if added): any reference to `kCCAlgorithmCAST` with Import `CommonCrypto/CommonCryptor`. Mode from `kCCOptionECBMode` / `kCCMode*`.

## Compile-check status

Each sample was checked with `c++ -std=c++20 -fsyntax-only -Wall` (Apple clang, macOS SDK 15.5). Nothing was linked or
run, and the `CMakeLists.txt` files were not run.

Compiled against local headers:
- `openssl/cast_evp.cpp`, `cast_lowlevel.cpp`, `not_cast.cpp` with Homebrew OpenSSL 3.5.2. Clean, apart from the
  `-Wdeprecated-declarations` warnings expected for the `CAST_*` low-level API.
- `nettle/*` with Homebrew Nettle 4.0: clean.
- `libgcrypt/*` with Homebrew libgcrypt 1.12.2: clean.
- `other/not_cast_cpp_casts.cpp` with the standard library and Homebrew Abseil: clean, including with `--target=x86_64-apple-macos13`
  for the SSE branch. Its Boost, GSL, Qt, pybind11, LLVM and Chromium `base` branches sit behind `__has_include` and were
  **not** compiled, because those headers are absent.

Compiled against upstream headers downloaded into a scratch directory (not installed):
- `openssl/cast_boringssl.cpp`: BoringSSL `main` `include/`. Clean. It does not compile against OpenSSL, which has no `openssl/cipher.h`.
- `cryptopp/*`: Crypto++ 8.9.0 headers. Clean.
- `botan/cast_botan3.cpp`, `cast_botan_ffi.cpp`, `not_cast.cpp`: Botan 3.14.1 headers with a stub `botan/build.h`. Clean, apart
  from Botan's own "header will be made internal" pragma for `assert.h`, `range_concepts.h` and `mem_ops.h`.
- `botan/cast_botan2_legacy.cpp`: Botan 2.19.5 headers with `-std=c++17`. Clean, apart from the same pragma for `cast128.h` / `cast256.h`.

Runtime facts verified by executing code: the OpenSSL name table (which names `EVP_CIPHER_fetch` and `EVP_get_cipherbyname`
accept or reject) was checked by linking a small C program against local OpenSSL 3.5.2.

## Sources

- OpenSSL: local `/opt/homebrew/opt/openssl@3/include/openssl/{evp,cast,obj_mac}.h`; `openssl list -cipher-algorithms -provider legacy`;
  https://github.com/openssl/openssl/blob/master/providers/implementations/include/prov/names.h ,
  https://github.com/openssl/openssl/blob/master/crypto/evp/c_allc.c , https://github.com/openssl/openssl/blob/master/crypto/evp/evp_pbe.c
- LibreSSL: https://github.com/libressl/openbsd/blob/master/src/lib/libcrypto/evp/evp.h ,
  https://github.com/libressl/openbsd/blob/master/src/lib/libcrypto/evp/evp_names.c ,
  https://github.com/libressl/openbsd/blob/master/src/lib/libcrypto/cast/cast.h
- BoringSSL: https://github.com/google/boringssl/blob/main/include/openssl/cast.h ,
  https://github.com/google/boringssl/blob/main/include/openssl/cipher.h , https://github.com/google/boringssl/blob/main/decrepit/cast/cast.cc ,
  https://github.com/google/boringssl/blob/main/crypto/cipher/get_cipher.cc
- wolfSSL: https://github.com/wolfSSL/wolfssl/blob/master/wolfssl/openssl/evp.h
- Nettle: local `/opt/homebrew/include/nettle/{cast128,nettle-meta,cbc,cfb,ctr,cmac}.h`
- Crypto++: https://github.com/weidai11/cryptopp/blob/master/cast.h , https://www.cryptopp.com/wiki/CAST-128
- libgcrypt: local `/opt/homebrew/include/gcrypt.h`; https://github.com/gpg/libgcrypt/blob/master/cipher/cast5.c ,
  https://github.com/gpg/libgcrypt/blob/master/cipher/cipher.c , https://github.com/gpg/libgcrypt/blob/master/cipher/mac.c ,
  https://github.com/gpg/libgcrypt/blob/master/cipher/mac-cmac.c
- Botan: https://github.com/randombit/botan/blob/3.14.1/src/lib/block/block_cipher.cpp ,
  https://github.com/randombit/botan/blob/3.14.1/src/lib/block/cast128/info.txt ,
  https://github.com/randombit/botan/blob/3.14.1/src/lib/modes/cipher_mode.cpp ,
  https://github.com/randombit/botan/blob/3.14.1/src/lib/asn1/static_oids.cpp ,
  https://github.com/randombit/botan/blob/3.14.1/src/lib/utils/mem_ops.h ,
  https://github.com/randombit/botan/blob/3.14.1/src/lib/prov/pkcs11/p11.h ,
  https://github.com/randombit/botan/blob/3.14.1/doc/api_ref/block_cipher.rst ,
  https://github.com/randombit/botan/blob/release-2/src/lib/block/block_cipher.cpp ,
  https://github.com/randombit/botan/blob/release-2/src/lib/block/cast256/cast256.h
- CommonCrypto: local `$(xcrun --show-sdk-path)/usr/include/CommonCrypto/CommonCryptor.h`
- RFC 2144 (CAST-128): https://www.rfc-editor.org/rfc/rfc2144 ; RFC 2612 (CAST-256): https://www.rfc-editor.org/rfc/rfc2612
- LIM config read: `src/Lim.Common/Resources/FrameworkUsagesExtractors/Python.PyCryptoCastCryptographyAlgorithm.json`.
  The only hits for `cast` in other configs are unrelated: `Cpp.hazelcast.json`, `Java.oso.json` (ASM `cast`/`checkcast`), `Dotnet.Castle.json`.
