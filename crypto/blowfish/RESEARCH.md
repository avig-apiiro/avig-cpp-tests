# Blowfish in C++ - detection research for LIM `EncryptionAlgorithm` / `"algorithm": "Blowfish"`

## Summary

Blowfish (Schneier, 1993) is a 64-bit-block, 16-round Feistel block cipher with a variable key of 32-448 bits (4-56
bytes; most libraries default to 128 bits). It is used through ECB, CBC (+CTS), CFB (64-bit and 8-bit), OFB, CTR,
EAX and CMAC. Every mode maps to the single LIM label `"algorithm": "Blowfish"`; other languages already use that label
for all modes and for the EksBlowfish key-schedule entry point (`Go.GoBlowfishCryptographyAlgorithm.json` lists
`blowfish.NewSaltedCipher`), see also `Java.`, `Kotlin.`, `Scala.`, `Dotnet.BlowfishCryptographyAlgorithm.json`,
`Python.PyCryptoBlowfishCryptographyAlgorithm.json`, `Node.Blowfish.json`, `Node.BlowfishCryptographyAlgorithm.json`.
Properties worth extracting where the code states them: mode, padding, `KeyLength` (only ever a runtime argument in C++,
never in the symbol name). **bcrypt is not Blowfish for LIM**: every other language models bcrypt as a separate
password-hashing technology with `"Types": ["Encryption"]` and no `algorithm` property (`Go.Bcrypt.json`,
`Python.Bcrypt.json`, `Rust.Bcrypt.json`, `Java.Jbcrypt.json`, `Kotlin.Bcrypt.json`, `Node.Bcrypt.json`, ...), so bcrypt
APIs must not produce `algorithm=Blowfish`. Twofish and Threefish are different algorithms.

How C++ code names Blowfish, by library: by function name (OpenSSL `EVP_bf_cbc`, `BF_cbc_encrypt`; Mbed TLS 2.x
`mbedtls_blowfish_*`), by class/template argument (Crypto++ `CBC_Mode<Blowfish>`, Botan 2 `Botan::Blowfish`), by a string
(OpenSSL 3 `EVP_CIPHER_fetch(.., "BF-CBC", ..)`, `EVP_get_cipherbyname("bf-cbc")`; Botan `"Blowfish/CBC/PKCS7"`;
Mbed TLS `"BLOWFISH-CBC"`), or by an enum constant passed to a cipher-agnostic function (CommonCrypto
`kCCAlgorithmBlowfish`, Mbed TLS `MBEDTLS_CIPHER_BLOWFISH_CBC` / `MBEDTLS_CIPHER_ID_BLOWFISH`, OpenSSL `NID_bf_cbc`,
libgcrypt `GCRY_CIPHER_BLOWFISH`).

## Libraries chosen

GitHub code-search hit counts (`language:C++`, 2026-12-26) used for the ranking: `EVP_bf_cbc` 427 + `BF_set_key` 424,
`mbedtls_blowfish_setkey` 297, `CryptoPP::Blowfish` 172, `kCCAlgorithmBlowfish` 70, `GCRY_CIPHER_BLOWFISH` 47, Nettle
`blowfish_set_key` 3, wolfSSL `wc_Blowfish*` 0. Botan could not be counted (string-named; search rate-limited) but is the
second native C++ crypto library and the string-API counterpart to Crypto++.

| Library | Version checked | Headers (as LIM sees them) | Why chosen |
|---|---|---|---|
| OpenSSL (+ LibreSSL, BoringSSL decrepit) | 3.5.2 local; 1.1.1 / master upstream; LibreSSL master; BoringSSL main | `openssl/evp`, `openssl/blowfish`, `openssl/obj_mac`/`openssl/objects`; BoringSSL: `openssl/cipher`, `openssl/blowfish` | Most Blowfish hits by far (~850); default crypto library on every distro |
| Mbed TLS 2.x | 2.28.10 (last 2.x LTS) | `mbedtls/blowfish`, `mbedtls/cipher` | Second most hits (297); embedded/IoT C/C++. Blowfish was removed in 3.0 |
| Crypto++ | 8.9.0 | `cryptopp/blowfish`, `cryptopp/modes`, `cryptopp/eax`, `cryptopp/cmac` | Most used native C++ crypto class library (172 hits); packaged everywhere |
| Botan | 3.14.1 (current), 2.19.5 (legacy, EOL) | `botan/block_cipher`, `botan/cipher_mode`, `botan/aead`, `botan/stream_cipher`, `botan/mac`, `botan/filters`, `botan/ffi`; Botan 2 only: `botan/blowfish` | Second modern C++ crypto library; packaged in all distros/vcpkg/conan |
| Apple CommonCrypto | macOS SDK 15.5 | `CommonCrypto/CommonCryptor` | 70 hits; the system cipher API for macOS/iOS C++ and Objective-C++ |

Considered, not sampled (identifiers verified against local headers):
- libgcrypt 1.12.2 (`gcrypt`): `gcry_cipher_open(&h, GCRY_CIPHER_BLOWFISH, GCRY_CIPHER_MODE_CBC|ECB|CFB|CFB8|OFB|CTR|EAX, 0)`;
  by name `gcry_cipher_map_name("BLOWFISH")` (only name, no aliases/OIDs, case-insensitive `stricmp`); MAC
  `gcry_mac_open(&h, GCRY_MAC_CMAC_BLOWFISH, ..)`, name `"CMAC_BLOWFISH"`. Trap: `GCRY_CIPHER_TWOFISH`, `GCRY_CIPHER_TWOFISH128`,
  `"TWOFISH"` (negative in `other/not_blowfish_bcrypt.cpp`).
- Nettle 4.0 (`nettle/blowfish`): `blowfish_set_key(ctx, len, key)`, `blowfish128_set_key(ctx, key)`, `blowfish_encrypt`,
  `blowfish_decrypt` (macros for `nettle_blowfish_*`), `struct blowfish_ctx`, `BLOWFISH_*` constants; modes are generic
  (`cbc_encrypt(&ctx, (nettle_cipher_func*)blowfish_encrypt, ...)`, `CBC_CTX(struct blowfish_ctx, BLOWFISH_BLOCK_SIZE)`).
  No `nettle_blowfish` cipher-meta object. **Trap**: the same header declares `blowfish_bcrypt_hash` /
  `blowfish_bcrypt_verify` (bcrypt) - so Nettle must be detected by Methods, never by the include alone.
- wolfSSL: no Blowfish implementation; `wolfssl/openssl/evp.h` only defines `WC_NID_bf_*` numbers, no `EVP_bf_*`.
- Poco::Crypto: `Poco::Crypto::CipherKey("bf-cbc", ...)` takes OpenSSL cipher names, so the OpenSSL name regex applies.
- Windows CNG / CryptoAPI, libsodium, Qt `QCryptographicHash`, Abseil: no Blowfish.
- Hand-rolled implementations (Paul Kocher's `blowfish.c/.h`, George Anescu's `CBlowFish`) are common in old C++ code;
  they appear as `#include "blowfish.h"` -> import `blowfish`. Out of scope for a library rule, worth a separate decision.

## Detection facts per library

### OpenSSL (and LibreSSL / BoringSSL)

Samples: `openssl/blowfish_evp.cpp`, `openssl/blowfish_lowlevel.cpp`, `openssl/blowfish_boringssl.cpp`, `openssl/not_blowfish.cpp`.

- EVP getters (`openssl/evp`), symbol names the algorithm and mode: `EVP_bf_ecb`, `EVP_bf_cbc`, `EVP_bf_cfb64`, `EVP_bf_ofb`;
  `EVP_bf_cfb` is a `#define` alias of `EVP_bf_cfb64` in OpenSSL and LibreSSL, but a real function in BoringSSL (which has
  no `EVP_bf_cfb64` and no `EVP_bf_ofb`). Not deprecated in OpenSSL 3, but they only work after
  `OSSL_PROVIDER_load(NULL, "legacy")`. Shapes: direct call, `auto c = EVP_bf_ecb()`, member initializer, address taken as a
  function pointer (`const EVP_CIPHER *(*g)() = EVP_bf_cbc;`), behind a `#define`, as an argument (`PEM_write_bio_PrivateKey(.., EVP_bf_cbc(), ..)`).
- By name: `EVP_CIPHER_fetch(libctx, name, props)` (3.x), `EVP_get_cipherbyname(name)` (all versions). Names in OpenSSL 3.5:
  `BF-CBC` (aliases `BF`, `BLOWFISH`, OIDs `1.3.6.1.4.1.3029.1.2` and, on master, `1.3.6.1.4.1.3029.1.1.2`), `BF-ECB`,
  `BF-CFB`, `BF-OFB`; plus legacy names `bf`, `blowfish`, `bf-cbc`, `bf-ecb`, `bf-cfb`, `bf-ofb`. OpenSSL 3 lookups are
  case-insensitive (namemap and `OBJ_NAME` use `OPENSSL_strcasecmp`). OpenSSL 1.1.1 and LibreSSL are case-sensitive but
  register exactly `BF`, `bf`, `blowfish`, `BF-CBC`/`bf-cbc`, `BF-ECB`/`bf-ecb`, `BF-CFB`/`bf-cfb`, `BF-OFB`/`bf-ofb`.
  BoringSSL `EVP_get_cipherbyname` knows no Blowfish name. Note `BF-CFB` is 64-bit CFB (there is no BF-CFB8).
  Regex (case-insensitive): `^(?:bf|blowfish)(?:-(cbc|ecb|cfb|cfb64|ofb))?$` or the OID `^1\.3\.6\.1\.4\.1\.3029\.1\.(?:1\.)?2$`. Mode
  defaults to CBC when no suffix. Macros as arguments: `SN_bf_cbc` "BF-CBC", `LN_bf_cbc` "bf-cbc", `SN_bf_ecb`, `LN_bf_ecb`,
  `SN_bf_cfb64` "BF-CFB", `LN_bf_cfb64` "bf-cfb", `SN_bf_ofb64` "BF-OFB", `LN_bf_ofb64` "bf-ofb".
- By NID: `EVP_get_cipherbynid(NID_bf_cbc|NID_bf_ecb|NID_bf_cfb64|NID_bf_ofb64)` (91-94), `EVP_get_cipherbyobj(OBJ_nid2obj(NID_bf_*))`.
  The `NID_bf_*` identifier itself is the signal.
- Key length: EVP default 128 bits; changed at runtime by `EVP_CIPHER_CTX_set_key_length(ctx, bytes)` or
  `OSSL_CIPHER_PARAM_KEYLEN` ("keylen") in the params of `EVP_EncryptInit_ex2`/`EVP_CIPHER_CTX_set_params`.
- Low-level (`openssl/blowfish`), deprecated in 3.0 (`OSSL_DEPRECATEDIN_3_0`), not deprecated in LibreSSL: `BF_set_key(key, len, data)`
  (len in bytes), `BF_encrypt`, `BF_decrypt`, `BF_ecb_encrypt` (ECB), `BF_cbc_encrypt` (CBC), `BF_cfb64_encrypt` (CFB),
  `BF_ofb64_encrypt` (OFB), `BF_options`; types `BF_KEY`, `BF_LONG`; constants `BF_ENCRYPT`, `BF_DECRYPT`, `BF_BLOCK`, `BF_ROUNDS`.
  BoringSSL (`openssl/blowfish`): `BF_set_key` (len is `size_t`), `BF_encrypt`, `BF_decrypt`, `BF_ecb_encrypt`, `BF_cbc_encrypt` only.
  `BF_options` returns a build string; detecting it is a judgement call (it implies Blowfish is linked, not used).
- Traps: other 64-bit legacy-provider ciphers `EVP_cast5_*`, `EVP_idea_*`, `EVP_rc2_*`, `EVP_des_*`; strings that start with
  `bf`/`BF` (regex must be anchored on both ends); user identifiers with a `bf_`/`BF_` prefix (match exact OpenSSL function names,
  not a `BF_` prefix); `OSSL_PROVIDER_load(.., "legacy")` is algorithm-agnostic.

### Mbed TLS 2.x

Samples: `mbedtls/blowfish_mbedtls2.cpp`, `mbedtls/not_blowfish.cpp`.

- **2.x only.** Mbed TLS 3.0 removed `mbedtls/blowfish.h`, `MBEDTLS_CIPHER_ID_BLOWFISH` and `MBEDTLS_CIPHER_BLOWFISH_*`; PSA
  (`psa/crypto`) has no Blowfish key type. Code that includes `mbedtls/blowfish` is 2.x code by definition.
- Module API (`mbedtls/blowfish`), symbol names the algorithm: `mbedtls_blowfish_init`, `mbedtls_blowfish_free`,
  `mbedtls_blowfish_setkey(ctx, key, keybits)` (key length in BITS, 32..448), `mbedtls_blowfish_crypt_ecb` (ECB),
  `mbedtls_blowfish_crypt_cbc` (CBC), `mbedtls_blowfish_crypt_cfb64` (CFB), `mbedtls_blowfish_crypt_ctr` (CTR); type
  `mbedtls_blowfish_context`; constants `MBEDTLS_BLOWFISH_ENCRYPT`/`DECRYPT`, `MBEDTLS_BLOWFISH_BLOCKSIZE`,
  `MBEDTLS_BLOWFISH_MIN_KEY_BITS`/`MAX_KEY_BITS`, `MBEDTLS_BLOWFISH_ROUNDS`.
- Generic cipher API (`mbedtls/cipher`), algorithm named by enum argument: `mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_BLOWFISH_ECB|CBC|CFB64|CTR)`,
  `mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_BLOWFISH, keybits, MBEDTLS_MODE_*)`; by string
  `mbedtls_cipher_info_from_string("BLOWFISH-ECB"|"BLOWFISH-CBC"|"BLOWFISH-CFB64"|"BLOWFISH-CTR")` - exact `strcmp`,
  case-sensitive, uppercase only. Key bits for the generic API come from `mbedtls_cipher_setkey(ctx, key, keybits, op)`.
  The enum may also sit in a table and never be a direct call argument (sample `cipher_table`).
- Traps: `mbedtls_xtea_*` (another removed 64-bit cipher), other `MBEDTLS_CIPHER_*` values; lowercase `"blowfish-cbc"`
  returns NULL.

### Crypto++

Samples: `cryptopp/blowfish_cryptopp.cpp`, `cryptopp/not_blowfish.cpp`.

- Header `cryptopp/blowfish`; namespace `CryptoPP`. Algorithm named by the class `CryptoPP::Blowfish` (struct
  `CryptoPP::Blowfish_Info`, `StaticAlgorithmName()` = "Blowfish"), and typedefs `CryptoPP::BlowfishEncryption` /
  `CryptoPP::BlowfishDecryption` (= `Blowfish::Encryption` / `Blowfish::Decryption`).
- Usually a template argument of a cipher-agnostic mode (header `cryptopp/modes`): `ECB_Mode<Blowfish>`, `CBC_Mode<Blowfish>`,
  `CBC_CTS_Mode<Blowfish>`, `CFB_Mode<Blowfish>`, `OFB_Mode<Blowfish>`, `CTR_Mode<Blowfish>`, each with nested
  `::Encryption`/`::Decryption`; AEAD `EAX<Blowfish>` (`cryptopp/eax`); MAC `CMAC<Blowfish>` (`cryptopp/cmac`). GCM/CCM need a
  128-bit block and throw at runtime with Blowfish. Also `Blowfish::Encryption` + `CBC_Mode_ExternalCipher::Encryption`.
  Mode is the outer template name; padding is `StreamTransformationFilter`'s `BlockPaddingSchemeDef` arg (default PKCS for ECB/CBC).
- Key length: runtime (`SetKey`/`SetKeyWithIV`/constructor length argument, 4..56 bytes); constants
  `Blowfish::DEFAULT_KEYLENGTH` (16), `Blowfish::MIN_KEYLENGTH` (4), `Blowfish::MAX_KEYLENGTH` (56), `Blowfish::BLOCKSIZE` (8).
- C++ shapes in the sample: `using BfCbc = CBC_Mode<Blowfish>;`, member of that alias type, `auto` +
  `std::make_unique<CFB_Mode<Blowfish>::Encryption>`, fully qualified `CryptoPP::CBC_Mode<CryptoPP::Blowfish>` and
  `using namespace CryptoPP`.
- Traps: `CryptoPP::Twofish` (`cryptopp/twofish`, `TwofishEncryption`), `CryptoPP::Threefish256/512/1024`
  (`cryptopp/threefish`), `CAST128`, `IDEA` in the same templates; user types containing "Blowfish". Crypto++ has no bcrypt.

### Botan

Samples: `botan/blowfish_botan3.cpp`, `botan/blowfish_botan_ffi.cpp`, `botan/blowfish_botan2_legacy.cpp`, `botan/not_blowfish.cpp`.

- Botan 3: `botan/blowfish.h` is internal (the `blowfish` module declares no public header), so Blowfish is named only by the
  string `"Blowfish"` inside a spec. Names are compared with `==`: case-sensitive, exactly `Blowfish` (no `BF`, no lowercase).
- Factories (namespace `Botan`, static, return `std::unique_ptr`): `BlockCipher::create[_or_throw]("Blowfish")`,
  `Cipher_Mode::create[_or_throw](spec, Cipher_Dir::Encryption|Decryption)`, `AEAD_Mode::create[_or_throw]("Blowfish/EAX", dir)`,
  `StreamCipher::create[_or_throw]("CTR(Blowfish)"|"CTR-BE(Blowfish)"|"OFB(Blowfish)")`,
  `MessageAuthenticationCode::create[_or_throw]("CMAC(Blowfish)")`; filters `Botan::get_cipher(spec, key, iv, dir)` (`botan/filters`);
  FFI `botan_cipher_init(&c, spec, flags)`, `botan_block_cipher_init(&bc, "Blowfish")`, `botan_mac_init(&m, "CMAC(Blowfish)", 0)` (`botan/ffi`).
- Cipher-mode spec grammar: `Blowfish/<MODE>[/<padding>]` or canonical `<MODE>(Blowfish[,args])`: `CBC` (padding `PKCS7` default,
  `NoPadding`, `OneAndZeros`, `X9.23`, `ESP`, `CTS`), `CFB[(bits)]` (default 64), `EAX[(tag)]`, `CTR-BE`/`CTR`, `OFB`. Regex:
  `^(?:Blowfish/(CBC|CFB|EAX|CTR-BE|CTR|OFB)(?:\(\d+\))?(?:/[\w.]+)?|(CBC|CFB|EAX|CTR-BE|CTR|OFB|CMAC|OMAC)\(Blowfish(?:,[^)]*)?\)|Blowfish)$`
  (case-sensitive).
- Botan 2.x (EOL): public `botan/blowfish` with class `Botan::Blowfish` (incl. `salted_set_key` / deprecated
  `eks_key_schedule`, the EksBlowfish schedule - count as Blowfish for parity with Go `NewSaltedCipher`),
  `Botan::get_cipher_mode(spec, Botan::ENCRYPTION)` (removed in 3), same spec grammar.
- Traps: bcrypt - `Botan::generate_bcrypt`, `Botan::check_bcrypt` (`botan/bcrypt`), `PasswordHashFamily::create("Bcrypt-PBKDF")`
  (`botan/pwdhash`), `Botan::Bcrypt_PBKDF[_Family]` (`botan/bcrypt_pbkdf`), FFI `botan_bcrypt_generate`, `botan_bcrypt_is_valid`;
  `"Twofish"`, `"Threefish-512"`, `"CAST-128"`; wrong-case `"blowfish/CBC"` returns nullptr.

### Apple CommonCrypto

Samples: `commoncrypto/blowfish_commoncrypto.cpp`, `commoncrypto/not_blowfish.cpp`.

- Header `CommonCrypto/CommonCryptor`. Blowfish is named only by the enum constant `kCCAlgorithmBlowfish` (value 6) passed as
  the `CCAlgorithm` argument of `CCCrypt` (arg 2), `CCCryptorCreate` (arg 2), `CCCryptorCreateFromData` (arg 2),
  `CCCryptorCreateWithMode` (arg 3). It may also be stored in a `CCAlgorithm` variable first (sample `algorithm_in_variable`),
  so matching the constant reference itself is more robust than matching it as a call argument.
- Mode: `CCCrypt`/`CCCryptorCreate[FromData]` are CBC unless `kCCOptionECBMode` is in the options; padding
  `kCCOptionPKCS7Padding`. `CCCryptorCreateWithMode` takes `kCCModeECB|CBC|CFB|CFB8|OFB|CTR` and `ccNoPadding|ccPKCS7Padding`.
- Key length: `keyLength` argument in bytes; constants `kCCKeySizeMinBlowfish` (8), `kCCKeySizeMaxBlowfish` (56),
  `kCCBlockSizeBlowfish` (8).
- Traps: neighbouring constants `kCCAlgorithmCAST`, `kCCAlgorithmRC2`, `kCCAlgorithmAES`; the raw value `(CCAlgorithm)6` is a
  documented miss.

## False-positive traps (all libraries)

- **bcrypt** (EksBlowfish inside): `blowfish_bcrypt_hash`/`verify` (Nettle - same header as the cipher), `crypt(pw, "$2b$..")`
  and `crypt_gensalt*("$2b$", ..)` (libc/libxcrypt), `bcrypt_newhash`/`bcrypt_checkpass` (OpenBSD `pwd.h`),
  `bcrypt_gensalt`/`bcrypt_hashpw`/`bcrypt_checkpw` and `BCrypt::generateHash` (trusch/libbcrypt, `bcrypt/bcrypt`, `bcrypt/BCrypt`),
  `bcrypt::generateHash`/`validatePassword` (hilch/Bcrypt.cpp, `bcrypt`), Botan bcrypt APIs. Follow the other languages: these
  belong to a separate bcrypt technology config without an `algorithm` label. Sample: `other/not_blowfish_bcrypt.cpp`.
- **Windows CNG `bcrypt.h`**: `BCrypt*` functions and the include `bcrypt` are the CNG API, unrelated to bcrypt hashing; CNG
  has no Blowfish. A C++ bcrypt config must not use the bare import `bcrypt` without disambiguation (Windows `bcrypt` vs
  hilch `bcrypt`).
- **Twofish / Threefish**: `CryptoPP::Twofish`, `CryptoPP::Threefish*`, Botan `"Twofish"`, `"Threefish-512"`,
  `GCRY_CIPHER_TWOFISH`, `"TWOFISH"`. Never use a `fish` substring or a `.*fish` regex.
- **`bf` substrings**: OpenSSL names must be anchored; `BF_`-prefixed user identifiers and `bf_*` variables are common.
- Other 64-bit legacy ciphers in the same APIs: CAST5/CAST-128, IDEA, RC2, DES/3DES, XTEA.

## Suggested detection rules (sketch, not a config)

Label `"algorithm": "Blowfish"`, `"Types": ["EncryptionAlgorithm"]`, `"Language": "CPlusPlus"`.

- OpenSSL: Methods `Import: openssl/evp` + `Name` in {`EVP_bf_ecb`, `EVP_bf_cbc`, `EVP_bf_cfb64`, `EVP_bf_cfb`, `EVP_bf_ofb`}
  (also accept `Import: openssl/cipher` for BoringSSL); Methods `Import: openssl/blowfish` + {`BF_set_key`, `BF_encrypt`,
  `BF_decrypt`, `BF_ecb_encrypt`, `BF_cbc_encrypt`, `BF_cfb64_encrypt`, `BF_ofb64_encrypt`} (`BF_options` optional). The
  include `openssl/blowfish` alone is a safe Imports signal (header holds nothing else). MethodsWithArguments `EVP_CIPHER_fetch`
  (arg 2) and `EVP_get_cipherbyname` (arg 1) with a case-insensitive anchored regex
  `^(?:bf|blowfish)(?:-(?:cbc|ecb|cfb|cfb64|ofb))?$|^1\.3\.6\.1\.4\.1\.3029\.1\.(?:1\.)?2$`, plus identifier arguments `SN_bf_*`,
  `LN_bf_*`, `NID_bf_*` to `EVP_get_cipherbyname`/`EVP_get_cipherbynid`/`OBJ_nid2obj`. Mode from the suffix (none -> CBC).
- Mbed TLS: Imports `mbedtls/blowfish` (Blowfish-only header); Methods `Import: mbedtls/blowfish` + `mbedtls_blowfish_*`
  (setkey arg 3 = KeyLength bits); MethodsWithArguments on `mbedtls_cipher_info_from_type` / `mbedtls_cipher_info_from_values`
  with identifiers `MBEDTLS_CIPHER_BLOWFISH_(ECB|CBC|CFB64|CTR)` / `MBEDTLS_CIPHER_ID_BLOWFISH`, and
  `mbedtls_cipher_info_from_string` with case-sensitive `^BLOWFISH-(ECB|CBC|CFB64|CTR)$`.
- Crypto++: Imports `cryptopp/blowfish` (header holds only Blowfish); Methods `Import: cryptopp/blowfish` + `Class` `Blowfish`
  (and `BlowfishEncryption`/`BlowfishDecryption`), matched also when `Blowfish` is a template argument of
  `ECB_Mode`/`CBC_Mode`/`CBC_CTS_Mode`/`CFB_Mode`/`OFB_Mode`/`CTR_Mode`/`EAX`/`CMAC`; mode from the outer template name.
- Botan 3: MethodsWithArguments (case-sensitive regex above) on `Botan::BlockCipher::create[_or_throw]`,
  `Botan::Cipher_Mode::create[_or_throw]`, `Botan::AEAD_Mode::create[_or_throw]`, `Botan::StreamCipher::create[_or_throw]`,
  `Botan::MessageAuthenticationCode::create[_or_throw]`, `Botan::get_cipher`, `Botan::get_cipher_mode` (Botan 2),
  `botan_cipher_init`/`botan_block_cipher_init`/`botan_mac_init` (arg 2). Do not use Imports - the headers are cipher-agnostic.
  Botan 2: Imports `botan/blowfish` + Class `Botan::Blowfish` (constructor, `salted_set_key`).
- CommonCrypto: MethodsWithArguments `Import: CommonCrypto/CommonCryptor` + `CCCrypt`/`CCCryptorCreate`/`CCCryptorCreateFromData`
  /`CCCryptorCreateWithMode` with argument `kCCAlgorithmBlowfish`; better, match any reference to the identifier
  `kCCAlgorithmBlowfish`. Mode from `kCCOptionECBMode` / `kCCMode*`.
- Nettle (if added later): Methods only (`blowfish_set_key`, `blowfish128_set_key`, `blowfish_encrypt`, `blowfish_decrypt`,
  and `nettle_`-prefixed forms) - NOT Imports `nettle/blowfish`, because bcrypt lives in that header. libgcrypt: argument
  `GCRY_CIPHER_BLOWFISH` / `GCRY_MAC_CMAC_BLOWFISH` to `gcry_cipher_open`/`gcry_mac_open`, string `BLOWFISH` (case-insensitive) to
  `gcry_cipher_map_name`.

## Compile-check status

Each sample was checked with `c++ -std=c++20 -fsyntax-only -Wall` (Apple clang, macOS SDK 15.5):
- `openssl/blowfish_evp.cpp`, `blowfish_lowlevel.cpp`, `not_blowfish.cpp`: local Homebrew OpenSSL 3.5.2 - clean except the
  expected `-Wdeprecated-declarations` warnings for the `BF_*` low-level API.
- `commoncrypto/*`: local macOS SDK - clean.
- `other/not_blowfish_bcrypt.cpp`: local Homebrew Nettle 4.0 + libgcrypt 1.12.2 + macOS `unistd.h` - clean. Its `_WIN32`
  (CNG), `__OpenBSD__` (`bcrypt_newhash`), libxcrypt (`crypt.h`) and trusch/libbcrypt branches were not compiled (headers absent).
- Checked against upstream headers downloaded into a scratch directory (not installed):
  - `openssl/blowfish_boringssl.cpp`: BoringSSL `main` `include/` - clean (it does not compile against OpenSSL: no `openssl/cipher.h`).
  - `cryptopp/*`: Crypto++ 8.9.0 headers - clean.
  - `botan/blowfish_botan3.cpp`, `blowfish_botan_ffi.cpp`, `not_blowfish.cpp`: Botan 3.14.1 headers with a stub `botan/build.h` -
    clean apart from Botan's own "header will be made internal" warning for `botan/bcrypt_pbkdf.h`.
  - `botan/blowfish_botan2_legacy.cpp`: Botan 2.19.5 headers, `-std=c++17` - clean apart from the same warning for `botan/blowfish.h`.
  - `mbedtls/*`: Mbed TLS 2.28.10 `include/` - clean; confirmed `mbedtls/blowfish.h` is not found in 3.6 headers.
- Nothing was linked or run. The `CMakeLists.txt` files were not exercised.

## Sources

- OpenSSL: local `/opt/homebrew/opt/openssl@3/include/openssl/{evp,blowfish,obj_mac}.h`, `openssl list -cipher-algorithms -provider legacy`;
  https://github.com/openssl/openssl/blob/master/providers/implementations/include/prov/names.h ,
  https://github.com/openssl/openssl/blob/master/crypto/objects/o_names.c ,
  https://github.com/openssl/openssl/blob/OpenSSL_1_1_1-stable/crypto/evp/c_allc.c
- LibreSSL: https://github.com/libressl/openbsd/blob/master/src/lib/libcrypto/evp/evp.h ,
  https://github.com/libressl/openbsd/blob/master/src/lib/libcrypto/evp/evp_names.c ,
  https://github.com/libressl/openbsd/blob/master/src/lib/libcrypto/bf/blowfish.h
- BoringSSL: https://github.com/google/boringssl/blob/main/include/openssl/blowfish.h ,
  https://github.com/google/boringssl/blob/main/include/openssl/cipher.h , https://github.com/google/boringssl/blob/main/decrepit/blowfish/blowfish.cc ,
  https://github.com/google/boringssl/blob/main/crypto/cipher/get_cipher.cc
- wolfSSL: https://github.com/wolfSSL/wolfssl/blob/master/wolfssl/openssl/evp.h
- Mbed TLS 2.28: https://github.com/Mbed-TLS/mbedtls/blob/v2.28.10/include/mbedtls/blowfish.h ,
  https://github.com/Mbed-TLS/mbedtls/blob/v2.28.10/include/mbedtls/cipher.h , https://github.com/Mbed-TLS/mbedtls/blob/v2.28.10/library/cipher_wrap.c ,
  https://github.com/Mbed-TLS/mbedtls/blob/v2.28.10/library/cipher.c
- Crypto++: https://github.com/weidai11/cryptopp/blob/master/blowfish.h , https://www.cryptopp.com/wiki/Blowfish
- Botan: https://github.com/randombit/botan/blob/3.14.1/src/lib/block/block_cipher.cpp ,
  https://github.com/randombit/botan/blob/3.14.1/src/lib/modes/cipher_mode.cpp , https://github.com/randombit/botan/blob/3.14.1/src/lib/stream/stream_cipher.cpp ,
  https://github.com/randombit/botan/blob/master/src/lib/block/blowfish/info.txt , https://github.com/randombit/botan/blob/master/src/lib/passhash/bcrypt/bcrypt.h ,
  https://github.com/randombit/botan/blob/3.14.1/src/lib/ffi/ffi.h , https://github.com/randombit/botan/blob/release-2/src/lib/block/blowfish/blowfish.h
- CommonCrypto: local `$(xcrun --show-sdk-path)/usr/include/CommonCrypto/CommonCryptor.h`
- libgcrypt: local `/opt/homebrew/include/gcrypt.h`; https://github.com/gpg/libgcrypt/blob/master/cipher/blowfish.c ,
  https://github.com/gpg/libgcrypt/blob/master/cipher/mac-cmac.c
- Nettle: local `/opt/homebrew/include/nettle/blowfish.h`
- bcrypt libraries: https://github.com/trusch/libbcrypt , https://github.com/hilch/Bcrypt.cpp
- LIM configs read: `src/Lim.Common/Resources/FrameworkUsagesExtractors/{Java,Kotlin,Scala,Dotnet}.BlowfishCryptographyAlgorithm.json`,
  `Go.GoBlowfishCryptographyAlgorithm.json`, `Python.PyCryptoBlowfishCryptographyAlgorithm.json`, `Node.Blowfish*.json`,
  `{Go,Python,Rust,Kotlin,Node}.Bcrypt.json`, `Java.Jbcrypt.json`
