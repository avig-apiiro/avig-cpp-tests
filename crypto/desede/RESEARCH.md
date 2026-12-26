# Triple DES (3DES / TDEA / DES-EDE) from C++ - detection research

## Summary

Triple DES applies single DES three times (encrypt-decrypt-encrypt, "EDE") to each 64-bit block. Keying option 1
(3-key, K1,K2,K3, 24-byte key, 168 effective key bits) and keying option 2 (2-key, K1,K2,K1, 16-byte key, 112
effective bits) are both in scope, in every mode (ECB, CBC, CFB/CFB1/CFB8, OFB, CTR, CBC-CTS, EAX, RFC 3217 key wrap)
and as a MAC (CMAC / CBC-MAC over 3DES). Single DES and DESX are different algorithms and must not match (single DES is
researched in `../des/`).

**LIM label: use `"algorithm": "DESede"` for C++.** Facts behind the recommendation:
- `DESede` is used by 6 of 7 languages (Go, Java, Kotlin, Node, Python, Scala); `TripleDES` only by
  `Dotnet.TripleDesCryptographyAlgorithm.json` (because the .NET class is `TripleDES`).
- The Java/Kotlin/Scala configs already emit `DESede` for sources that spell it `"TripleDES"` (`Cipher.getInstance("TripleDES")`,
  `PBEWithMD5AndTripleDES`, `XMLCipher.TRIPLEDES`), so `DESede` is the cross-language canonical value, independent of
  how the library spells the algorithm.
- Downstream code treats the two values identically, case-insensitively: `CryptographicWeaknessExtensions.TripleDesAlgorithms`
  = {`DESede`, `TripleDES`, `3DES`}; `CryptoStrengthDeriver` maps `des|desede|3des|tripledes|blowfish` to
  `Family.WeakBlock`; `CycloneDxCbomGenerator` maps all of them to `block-cipher`. So the choice changes nothing
  functionally; `DESede` keeps C++ consistent with the majority and avoids two labels for one algorithm in reports.

Properties. Other languages emit `Mode` / `Padding` from a parsed recipe (Java `CryptoRecipe`) and no `KeyLength` for
DESede. `Family.WeakBlock` ignores key bits (always `NistBelowL1`, not quantum resistant), so `KeyLength` is
informational. The samples still mark it, as effective bits: `KeyLength=168` (3-key) / `KeyLength=112` (2-key). Note
that libraries count parity bits differently (Mbed TLS `MBEDTLS_KEY_LENGTH_DES_EDE3 = 192`, `MBEDTLS_KEY_LENGTH_DES_EDE = 128`;
`mbedtls_cipher_info_from_values(..., 192, ...)`); normalise 192 -> 168 and 128 -> 112. `Mode` values used in the samples:
`ECB`, `CBC`, `CFB`, `CFB1`, `CFB8`, `OFB`, `CTR`, `CBC-CTS`, `EAX`, `Wrap`; MAC uses are marked `CryptoFunction=mac`
(the value existing HMAC configs use).

## Libraries chosen

| Library | Version checked | Header(s) | Why chosen |
|---|---|---|---|
| OpenSSL 3.x (+ 1.1.x, LibreSSL, BoringSSL, wolfSSL compat deltas) | 3.5.2 local (Homebrew); master `names.h`, `c_allc.c`; LibreSSL openbsd master; BoringSSL main | `openssl/evp.h`, `openssl/des.h`, `openssl/objects.h` (`obj_mac.h`), `openssl/pkcs12.h`, `openssl/pem.h`, `openssl/cms.h`, `openssl/pkcs7.h` | The default C/C++ crypto library on every distro; by far the most common source of 3DES in C++ (EVP getters, PEM/PKCS#12 legacy encryption, deprecated low-level `DES_ede3_*` in payment/HSM code) |
| Windows CNG + CryptoAPI | mingw-w64 master headers (match the Windows SDK names) | `bcrypt.h`, `ncrypt.h`, `wincrypt.h` (via `windows.h`) | The OS crypto API of all native Windows C++; `CALG_3DES` is one of the most common 3DES shapes in legacy Win32/MFC code |
| Crypto++ | 8.9.0 (master, `CRYPTOPP_VERSION 890`) | `cryptopp/des.h`, `cryptopp/modes.h`, `cryptopp/cmac.h`, `cryptopp/cbcmac.h`, `cryptopp/default.h` (Debian also `crypto++/...`) | The most used pure-C++ crypto library; 3DES as `DES_EDE2`/`DES_EDE3` template arguments |
| Mbed TLS | 3.6.8 (LTS, 3.6 branch); 4.x / TF-PSA-Crypto checked for removal | `mbedtls/des.h`, `mbedtls/cipher.h`, `psa/crypto.h` | Dominant embedded TLS/crypto library; 2.28/3.6 LTS still deployed widely. 3DES REMOVED in 4.0 |
| Botan | 3.14.1 / master, 3.6.1, and 2.x (`release-2` branch) | Botan 3: `botan/block_cipher.h`, `botan/cipher_mode.h`, `botan/aead.h`, `botan/stream_cipher.h`, `botan/mac.h`, `botan/ffi.h`; Botan 2 also `botan/des.h`, `botan/filters.h` | Main modern C++ crypto library; shows the string-named shape, and the class became internal in Botan 3 |

Others that implement 3DES, facts only (no samples) in [Other implementations](#other-implementations): wolfSSL
native, libgcrypt, Nettle, Apple CommonCrypto, Poco::Crypto. Not implemented: libsodium, Qt, Abseil.

## Per-library detection facts

### OpenSSL 3.x / 1.1.x

Includes (as LIM sees them): `openssl/evp`, `openssl/des`, `openssl/objects`, `openssl/obj_mac`, plus any header that
includes `evp.h` transitively and is often the only one a file includes: `openssl/pem`, `openssl/pkcs12`,
`openssl/cms`, `openssl/pkcs7`, `openssl/x509`, `openssl/ssl`.

**EVP getters (`openssl/evp.h`, not deprecated)** - the symbol names the algorithm, keying option and mode:

| Symbol | Keying | Mode |
|---|---|---|
| `EVP_des_ede3_cbc` | 3-key (168) | CBC |
| `EVP_des_ede3`, `EVP_des_ede3_ecb` | 3-key | ECB |
| `EVP_des_ede3_cfb64`, macro `EVP_des_ede3_cfb` -> `EVP_des_ede3_cfb64` | 3-key | CFB (64-bit) |
| `EVP_des_ede3_cfb1`, `EVP_des_ede3_cfb8` | 3-key | CFB1 / CFB8 |
| `EVP_des_ede3_ofb` | 3-key | OFB |
| `EVP_des_ede3_wrap` | 3-key | Wrap (RFC 3217 CMS 3DES key wrap; OpenSSL >= 1.0.2, not in LibreSSL/BoringSSL) |
| `EVP_des_ede_cbc` | 2-key (112) | CBC |
| `EVP_des_ede`, `EVP_des_ede_ecb` | 2-key | ECB |
| `EVP_des_ede_cfb64`, macro `EVP_des_ede_cfb` | 2-key | CFB |
| `EVP_des_ede_ofb` | 2-key | OFB |

All return `const EVP_CIPHER *` and are typically passed straight into `EVP_EncryptInit_ex` / `EVP_CipherInit_ex` /
`EVP_DecryptInit_ex`, or as the `enc` argument of `PEM_write_bio_PrivateKey`, `PEM_write_PrivateKey`,
`PEM_write_bio_PKCS8PrivateKey`, `PKCS7_encrypt`, `CMS_encrypt`, `PKCS8_encrypt` (arg 2). Also stored as function
pointers (`&EVP_des_ede3_cbc`, `std::array<const EVP_CIPHER *(*)(), N>{EVP_des_ede3_ecb, ...}`), in member
initializers, and behind project `#define`s.

**By name** - `EVP_CIPHER_fetch(libctx, "<name>", props)` (3.0+, arg 2) and `EVP_get_cipherbyname("<name>")` (all
versions, arg 1). OpenSSL 3 provider names (`providers/implementations/include/prov/names.h`), all in the default
provider (single DES and DESX are legacy-provider only):

| Name(s) (aliases separated by `:`) | Keying | Mode |
|---|---|---|
| `DES-EDE3-CBC:DES3:1.2.840.113549.3.7` | 3-key | CBC |
| `DES-EDE3-ECB:DES-EDE3` | 3-key | ECB |
| `DES-EDE3-CFB`, `DES-EDE3-CFB1`, `DES-EDE3-CFB8`, `DES-EDE3-OFB` | 3-key | CFB/CFB1/CFB8/OFB |
| `DES3-WRAP:id-smime-alg-CMS3DESwrap:1.2.840.113549.1.9.16.3.6` | 3-key | Wrap |
| `DES-EDE-ECB:DES-EDE:1.3.14.3.2.17` | 2-key | ECB |
| `DES-EDE-CBC`, `DES-EDE-CFB`, `DES-EDE-OFB` | 2-key | CBC/CFB/OFB |

Case: 3.x name lookup is case-insensitive. 1.1.x `EVP_get_cipherbyname` is case-sensitive but registers both the
upper short names (`SN_*`, e.g. `"DES-EDE3-CBC"`) and lower long names (`LN_*`, e.g. `"des-ede3-cbc"`), plus aliases
`"DES3"`, `"des3"`, `"DES-EDE3-ECB"`, `"des-ede3-ecb"`, `"DES-EDE-ECB"`, `"des-ede-ecb"`, `"des3-wrap"`
(`crypto/evp/c_allc.c`). So in practice match the regex case-insensitively. The name often arrives through the macros
`SN_des_ede3_cbc`, `LN_des_ede3_cbc`, `SN_des_ede_cbc`, ... from `obj_mac.h`.
These names are identical to the Node `crypto` names (Node uses OpenSSL), so the existing Node regex
`^(DES)(?:-EDE3?(?:-(?:CBC|CFB|CFB1|CFB8|ECB|OFB))?|3(?:-WRAP)?)$` (and its lower-case twin) is directly reusable.

**By NID** - `EVP_get_cipherbynid(NID_des_ede3_cbc)`, `NID_des_ede3_ecb`, `NID_des_ede3_cfb64`, `NID_des_ede3_ofb64`,
`NID_des_ede3_cfb1`, `NID_des_ede3_cfb8`, `NID_des_ede_cbc`, `NID_des_ede_ecb`, `NID_des_ede_cfb64`,
`NID_des_ede_ofb64`, `NID_id_smime_alg_CMS3DESwrap`.

**PBE NIDs** - `NID_pbe_WithSHA1And3_Key_TripleDES_CBC` (`"PBE-SHA1-3DES"`, 3-key CBC) and
`NID_pbe_WithSHA1And2_Key_TripleDES_CBC` (`"PBE-SHA1-2DES"`, 2-key CBC) as the `nid_key`/`nid_cert` args of
`PKCS12_create` or arg 1 of `PKCS8_encrypt`. (Scala already detects `pbeWithSHAAnd3_KeyTripleDES_CBC`.) Note:
`PKCS12_create(..., 0, 0, ...)` defaulted to 3DES for the key bag in OpenSSL < 3.0 and AES-256-CBC since 3.0 - an
implicit default, not detectable.

**MAC** - `EVP_MAC_fetch(..., "CMAC", ...)` with `OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER, "DES-EDE3-CBC", 0)`
(3.x), or `CMAC_Init(ctx, key, 24, EVP_des_ede3_cbc(), nullptr)` (deprecated). The getter-form is caught by the getter
rule; the string inside `OSSL_PARAM` is a stretch.

**Low-level `openssl/des.h`** (deprecated since 3.0 via `OSSL_DEPRECATEDIN_3_0`, still compiled by default):
- Functions: `DES_ede3_cbc_encrypt` (CBC), `DES_ecb3_encrypt` (ECB), `DES_ede3_cfb64_encrypt` and
  `DES_ede3_cfb_encrypt` (CFB), `DES_ede3_ofb64_encrypt` (OFB) - all 3-key unless k3 == k1.
- Macros (OpenSSL and LibreSSL) expanding to the above with k3 = k1, i.e. 2-key: `DES_ede2_cbc_encrypt`,
  `DES_ecb2_encrypt`, `DES_ede2_cfb64_encrypt`, `DES_ede2_ofb64_encrypt`. LIM sees the macro name in source.
- Pre-1.1.0 code (`des_old.h`, removed in 1.1.0) used lowercase `des_ede3_cbc_encrypt` / `des_ecb3_encrypt` /
  `des_ede2_cbc_encrypt`; worth matching for old codebases (not compile-checkable with 3.x headers).
- Key schedules come from single-DES helpers (`DES_set_key_checked`, `DES_set_key_unchecked`, `DES_key_sched`,
  `DES_set_odd_parity`, `DES_random_key`) - shared with DES, not a 3DES signal.

**Deltas of the forks** (they change the available API, not the names):
- BoringSSL (`include/openssl/cipher.h`, `des.h`): only `EVP_des_ede`, `EVP_des_ede3`, `EVP_des_ede_cbc`,
  `EVP_des_ede3_cbc`, `EVP_des_ede3_ecb` (alias of `EVP_des_ede3`); no CFB/OFB/wrap getters; no `EVP_CIPHER_fetch`.
  `EVP_get_cipherbyname` is case-insensitive and accepts `"des-ede"`, `"des-ede-cbc"`, `"des-ede3-cbc"` and the
  extra alias `"3des"` (-> des-ede3-cbc). `DES_ede2_cbc_encrypt` is a real function, not a macro; low-level has
  `DES_ede3_cbc_encrypt`, `DES_ede2_cbc_encrypt`, `DES_ecb3_encrypt`, `DES_ede3_cfb64_encrypt`, `DES_ede3_cfb_encrypt`.
- LibreSSL (`evp.h`, `des.h`): same getters as OpenSSL 1.1 except no `EVP_des_ede3_wrap`; same low-level macros.
- wolfSSL OpenSSL compat (`wolfssl/openssl/evp.h`, `wolfssl/openssl/des.h`): `EVP_des_ede3_cbc` / `EVP_des_ede3_ecb`
  are macros for `wolfSSL_EVP_des_ede3_cbc` / `wolfSSL_EVP_des_ede3_ecb`; `NID_des_ede3_cbc` is provided. Include path
  is `wolfssl/openssl/evp`.

### Windows CNG / NCrypt / CryptoAPI

Includes: `windows`, `bcrypt`, `ncrypt`, `wincrypt`. `wincrypt.h` comes in via `windows.h` unless
`WIN32_LEAN_AND_MEAN`, so many CryptoAPI files include only `windows` - the CryptoAPI rule must accept that import.

- CNG algorithm identifiers (wide-string macros, `bcrypt.h`): `BCRYPT_3DES_ALGORITHM` = `L"3DES"` (3-key, 168),
  `BCRYPT_3DES_112_ALGORITHM` = `L"3DES_112"` (2-key, 112). Named by arg 2 of `BCryptOpenAlgorithmProvider`, either as
  the macro or as the literal. NCrypt aliases `NCRYPT_3DES_ALGORITHM`, `NCRYPT_3DES_112_ALGORITHM` (arg 3 of
  `NCryptCreatePersistedKey`). Case-sensitivity of the identifier string is not documented; real code uses the macro
  or the exact literal - match the exact literal.
- CNG pseudo-handles (Windows 10+, `bcrypt.h`), used as arg 1 of `BCryptGenerateSymmetricKey` /
  `BCryptImportKey` or stored in a variable; each names algorithm, keying and mode:
  `BCRYPT_3DES_CBC_ALG_HANDLE`, `BCRYPT_3DES_ECB_ALG_HANDLE`, `BCRYPT_3DES_CFB_ALG_HANDLE`,
  `BCRYPT_3DES_112_CBC_ALG_HANDLE`, `BCRYPT_3DES_112_ECB_ALG_HANDLE`, `BCRYPT_3DES_112_CFB_ALG_HANDLE`.
- Mode: CNG default for block ciphers is CBC; changed with
  `BCryptSetProperty(h, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_ECB|_CFB, ...)` on the algorithm or key handle
  (different statement - a stretch to associate).
- CryptoAPI ALG_IDs (`wincrypt.h`): `CALG_3DES` (3-key) and `CALG_3DES_112` (2-key), as arg 2 of `CryptGenKey` /
  `CryptDeriveKey`, or assigned to `BLOBHEADER::aiKeyAlg` before `CryptImportKey` (assignment, a stretch). Requires
  `MS_ENHANCED_PROV` / `MS_STRONG_PROV` / `MS_ENH_RSA_AES_PROV` (not a signal). Default mode CBC; `KP_MODE` with
  `CRYPT_MODE_ECB` / `CRYPT_MODE_CFB` / `CRYPT_MODE_OFB` via `CryptSetKeyParam` changes it.
- PKCS#7/CMS: `szOID_RSA_DES_EDE3_CBC` (`"1.2.840.113549.3.7"`) assigned to
  `CRYPT_ENCRYPT_MESSAGE_PARA::ContentEncryptionAlgorithm.pszObjId` / `CMSG_ENVELOPED_ENCODE_INFO` before
  `CryptEncryptMessage` / `CryptMsgOpenToEncode`; `szOID_RSA_SMIMEalgCMS3DESwrap` for key wrap.
- C++/CLI code can use the .NET `System::Security::Cryptography::TripleDES::Create()` - same as the .NET config;
  rare, out of scope here.

### Crypto++

Includes: `cryptopp/des` (Debian/Ubuntu packages also install `crypto++/des`; some builds add `-I.../cryptopp` and
include `des.h` directly -> import `des`), `cryptopp/modes`, `cryptopp/cmac`, `cryptopp/cbcmac`, `cryptopp/default`.

- Algorithm named by a CLASS in namespace `CryptoPP`: `DES_EDE3` (3-key, `FixedKeyLength<24>`,
  `StaticAlgorithmName()` = `"DES-EDE3"`) and `DES_EDE2` (2-key, `FixedKeyLength<16>`, `"DES-EDE2"`).
  Nested `DES_EDE3::Encryption` / `DES_EDE3::Decryption` (raw block, effectively ECB) and typedefs
  `DES_EDE3_Encryption`, `DES_EDE3_Decryption`, `DES_EDE2_Encryption`, `DES_EDE2_Decryption`.
- Mode is a class template taking the cipher as a TEMPLATE ARGUMENT: `CBC_Mode<DES_EDE3>::Encryption`,
  `ECB_Mode<...>`, `CFB_Mode<...>`, `OFB_Mode<...>`, `CTR_Mode<...>`, `CBC_CTS_Mode<...>`; or
  `CBC_Mode_ExternalCipher::Encryption(DES_EDE3::Encryption&, iv)`. MACs: `CMAC<DES_EDE3>`, `CBC_MAC<DES_EDE2>`.
- Password-based `LegacyEncryptor`, `LegacyDecryptor`, `LegacyEncryptorWithMAC`, `LegacyDecryptorWithMAC`
  (`default.h`, `typedef DES_EDE2 LegacyBlockCipher`) are 2-key 3DES-CBC with SHA-1 key derivation. 3DES is not in
  the symbol name; same situation as the Jasypt `Strong*Encryptor` imports in the Kotlin/Scala configs. In Crypto++
  <= 5.6.5 these were named `DefaultEncryptor*`; since 6.0 `Default*` is AES-128, so `Default*` must NOT match.
- C++ shapes in the samples: `using TripleDesCbc = CBC_Mode<DES_EDE3>;`, `std::make_unique<CBC_Mode<DES_EDE3>::Encryption>()`,
  `std::unique_ptr<BlockCipher>(new DES_EDE3::Encryption(...))`, `encrypt_with<CryptoPP::DES_EDE3>(...)` explicit
  template argument, member of type `CBC_Mode<DES_EDE3>::Encryption`, `using namespace CryptoPP;` + unqualified names.
- Properties: keying from the class name (`DES_EDE3` -> 168, `DES_EDE2` -> 112); mode from the enclosing template.

### Mbed TLS 2.x / 3.x (removed in 4.0)

TF-PSA-Crypto 1.0 / Mbed TLS 4.0 ChangeLog: "Removed DES (including 3DES)" - `mbedtls/des.h`, the DES cipher-layer
entries and `PSA_KEY_TYPE_DES` are gone; the PKCS12 PBE module (DES-based) was removed too. Detect for 2.x/3.x code.

- `mbedtls/des.h` (requires `MBEDTLS_DES_C`): every `mbedtls_des3_*` symbol names 3DES - `mbedtls_des3_context`,
  `mbedtls_des3_init`, `mbedtls_des3_free`, `mbedtls_des3_set2key_enc` / `_dec` (2-key, 112),
  `mbedtls_des3_set3key_enc` / `_dec` (3-key, 168), `mbedtls_des3_crypt_ecb` (ECB), `mbedtls_des3_crypt_cbc` (CBC,
  needs `MBEDTLS_CIPHER_MODE_CBC`). No CFB/OFB/CTR in this API.
- `mbedtls/cipher.h`: enum `mbedtls_cipher_type_t` values `MBEDTLS_CIPHER_DES_EDE_ECB`, `MBEDTLS_CIPHER_DES_EDE_CBC`
  (2-key), `MBEDTLS_CIPHER_DES_EDE3_ECB`, `MBEDTLS_CIPHER_DES_EDE3_CBC` (3-key), passed to
  `mbedtls_cipher_info_from_type`; `MBEDTLS_CIPHER_ID_3DES` (arg 1 of `mbedtls_cipher_info_from_values(id, key_bits, mode)`,
  key_bits 128 or 192, mode `MBEDTLS_MODE_ECB` / `MBEDTLS_MODE_CBC`); names `"DES-EDE-ECB"`, `"DES-EDE-CBC"`,
  `"DES-EDE3-ECB"`, `"DES-EDE3-CBC"` for `mbedtls_cipher_info_from_string` (`strcmp`, case-sensitive, upper case
  only); key-length constants `MBEDTLS_KEY_LENGTH_DES_EDE` (128) / `MBEDTLS_KEY_LENGTH_DES_EDE3` (192) for
  `mbedtls_cipher_setkey`.
- PSA (`psa/crypto.h`, 3.x): `PSA_KEY_TYPE_DES` is shared by single DES (64-bit key), 2-key (128) and 3-key (192) 3DES;
  only `psa_set_key_bits(&attr, 128|192)` or the key buffer length in `psa_import_key` tells them apart.

### Botan

- Botan 3.x: the `TripleDES` class is INTERNAL (`<botan/internal/des.h>`; the `des` module `info.txt` has no public
  header), so user code reaches 3DES only by a STRING spec. Block-cipher names accepted by `BlockCipher::create`
  (exact `==`, case-sensitive; checked in 3.6.1, 3.14.1 and master `block_cipher.cpp`): `"TripleDES"`, `"3DES"`,
  `"DES-EDE"`. 2-key vs 3-key is decided only by the key length at `set_key` (16 or 24 bytes): no static KeyLength.
- Factories (arg 1): `Botan::BlockCipher::create`, `create_or_throw` (`botan/block_cipher.h`);
  `Botan::Cipher_Mode::create`, `create_or_throw` (`botan/cipher_mode.h`, arg 2 `Botan::Cipher_Dir::Encryption|Decryption`);
  `Botan::AEAD_Mode::create`, `create_or_throw` (`botan/aead.h`); `Botan::StreamCipher::create`, `create_or_throw`
  (`botan/stream_cipher.h`); `Botan::MessageAuthenticationCode::create`, `create_or_throw` (`botan/mac.h`).
- Spec grammar: `"<cipher>/<mode>[/<padding>]"` is rewritten to `"<MODE>(<cipher>,<args>)"`, so both
  `"TripleDES/CBC/PKCS7"` and `"CBC(TripleDES,PKCS7)"` work. Modes usable with a 64-bit block: `CBC` (padding `PKCS7`
  default, `NoPadding`, `OneAndZeros`, `X9.23`, `ESP`, `CTS`), `CFB` / `CFB(n)`, `EAX`, stream `CTR-BE(TripleDES)` /
  `CTR(TripleDES)`, `OFB(TripleDES)`. No ECB in Botan 3. MACs: `"CMAC(TripleDES)"` (alias `OMAC`), and
  `"X9.19-MAC"` (ANSI retail MAC, DES + 2-key 3DES final step; see open decisions).
- FFI (`botan/ffi.h`, C, also Botan 2): `botan_cipher_init(&c, "<spec>", BOTAN_CIPHER_INIT_FLAG_ENCRYPT|_DECRYPT)`
  (arg 2), `botan_block_cipher_init(&bc, "<name>")` (arg 2), `botan_mac_init(&m, "CMAC(TripleDES)", 0)` (arg 2).
- Botan 2.x: `Botan::TripleDES` is PUBLIC (`<botan/des.h>`, `BOTAN_PUBLIC_API(2,0)`, `Block_Cipher_Fixed_Params<8,16,24,8>`)
  and can be constructed directly; same name strings; also `Botan::get_cipher_mode(spec, Botan::ENCRYPTION)` and the
  Pipe filter `Botan::get_cipher(spec, key, iv, Botan::ENCRYPTION)` (`botan/filters.h`). `Cipher_Dir` is the unscoped
  `ENCRYPTION` / `DECRYPTION`. Botan 2 also has `Botan::DESX` (`botan/desx.h`, `"DESX"`) - a trap.
- Properties: Mode/Padding from the spec; none from the name.

### Other implementations

| Library | Include | 3DES symbols | Notes |
|---|---|---|---|
| wolfSSL native | `wolfssl/wolfcrypt/des3` | `Des3` struct, `wc_Des3Init`, `wc_Des3Free`, `wc_Des3_SetKey`, `wc_Des3_SetIV`, `wc_Des3_CbcEncrypt` / `_CbcDecrypt` (CBC), `wc_Des3_EcbEncrypt` / `_EcbDecrypt` (ECB) | Same header also declares single DES `wc_Des_*` (`Des` struct) - include alone is not a signal; `wc_Des_` is not a prefix of `wc_Des3_` |
| libgcrypt 1.12.2 (local) | `gcrypt` | `gcry_cipher_open(&h, GCRY_CIPHER_3DES, GCRY_CIPHER_MODE_*, 0)` (arg 2); `gcry_mac_open(&h, GCRY_MAC_CMAC_3DES, ...)` | `GCRY_CIPHER_DES` is single DES; mode from arg 3 |
| Nettle (local) | `nettle/des` | `struct des3_ctx`, `des3_set_key`, `des3_encrypt`, `des3_decrypt` (macros for `nettle_des3_*`), `DES3_KEY_SIZE` (24, 3-key only) | Same header has single DES `des_*`; mode via `CBC_ENCRYPT(...)` / `cbc_encrypt(ctx, des3_encrypt, ...)` (function pointer) |
| Apple CommonCrypto (macOS SDK, local) | `CommonCrypto/CommonCryptor` | `kCCAlgorithm3DES` (arg 2 of `CCCrypt` / `CCCryptorCreate` / `CCCryptorCreateWithMode`), `kCCKeySize3DES` (24), `kCCBlockSize3DES` | Mostly Objective-C(++); `kCCAlgorithmDES` is single DES |
| Poco::Crypto | `Poco/Crypto/CipherKey`, `Poco/Crypto/CipherFactory` | `Poco::Crypto::CipherKey("des-ede3-cbc", ...)` / `CipherKey("DES3", ...)` (arg 1, OpenSSL names via `EVP_get_cipherbyname`) | Same regex as OpenSSL names |

## Cross-library traps (must NOT match DESede)

- **Single DES** (own label `DES`, see `../des/`): `EVP_des_cbc`/`_ecb`/`_cfb*`/`_ofb`, names `"DES"` (OpenSSL alias
  for DES-CBC!), `"DES-CBC"`, `"DES-ECB"`, `"des-cbc"`; `DES_ecb_encrypt`, `DES_ncbc_encrypt`, `DES_cbc_encrypt`;
  `CryptoPP::DES`, `CryptoPP::DESEncryption`; `mbedtls_des_*` (non-3), `MBEDTLS_CIPHER_DES_ECB/_CBC`,
  `MBEDTLS_CIPHER_ID_DES`, `"DES-CBC"`; `PSA_KEY_TYPE_DES` with 64-bit keys; Botan `"DES"`, Botan 2 `Botan::DES`;
  `BCRYPT_DES_ALGORITHM` / `L"DES"`, `BCRYPT_DES_*_ALG_HANDLE`, `CALG_DES`; `wc_Des_*`, `GCRY_CIPHER_DES`,
  `kCCAlgorithmDES`, nettle `des_*`. Prefix traps: `DES` vs `DES-EDE`/`DES_EDE3`/`DES_XEX3`, `MBEDTLS_CIPHER_DES_`
  vs `MBEDTLS_CIPHER_DES_EDE3_CBC`, `BCRYPT_DES` vs `BCRYPT_DESX`. Always match whole identifiers and anchor regexes.
- **DESX** (DES-XEX, a different construction): `EVP_desx_cbc`, `"DESX-CBC"`, `"DESX"`, `CryptoPP::DES_XEX3`
  (+ `DES_XEX3_Encryption`, `StaticAlgorithmName` `"DES-XEX3"` - "XEX3" is not 3DES), `BCRYPT_DESX_ALGORITHM`,
  `BCRYPT_DESX_*_ALG_HANDLE`, `CALG_DESX`, Botan 2 `Botan::DESX` / `"DESX"`.
- **Shared DES key helpers** used to build 3DES keys but not 3DES-specific: OpenSSL `DES_set_key*`, `DES_key_sched`,
  `DES_set_odd_parity`, `DES_random_key`, `DES_is_weak_key`; `CryptoPP::DES::CorrectKeyParityBits`;
  `mbedtls_des_key_set_parity`, `mbedtls_des_key_check_weak`, `mbedtls_des_key_check_key_parity`; `DES_cblock`,
  `DES_key_schedule`.
- **TLS cipher-suite strings/constants**: `SSL_CTX_set_cipher_list(ctx, "DES-CBC3-SHA:3DES")`,
  `TLS_RSA_WITH_3DES_EDE_CBC_SHA` - TLS configuration, handled by TLS detection (`OpenSslTlsNames` already knows
  `"3DES"`).
- **Name/NID comparisons and lookups**: `EVP_CIPHER_is_a(c, "DES-EDE3-CBC")`, `EVP_CIPHER_get_nid(c) == NID_des_ede3_cbc`,
  `OBJ_nid2sn(NID_des_ede3_cbc)`, `bc->name() == "TripleDES"`, `strcmp(mbedtls_cipher_get_name(ctx), "DES-EDE3-CBC")`,
  `lstrcmpiW(name, BCRYPT_3DES_ALGORITHM)`, `Botan::BlockCipher::providers("TripleDES")`. A regex on the string
  argument is safe only if it is attached to the factory function's argument, not to any string literal.
- **Build config**: `#if defined(MBEDTLS_DES_C)`, `OPENSSL_NO_DES`.
- **Crypto++ `DefaultEncryptor*`** - AES since 6.0 (3DES only in <= 5.6.5).
- **Wrong case for Botan / Mbed TLS strings** (`"tripledes/CBC"`, `"des-ede3-cbc"` in `mbedtls_cipher_info_from_string`)
  - the library returns null and no cipher is used; for OpenSSL lower case IS valid.
- **User identifiers containing the substring** (`des_ede3_helper`, `tripleDesEnabled`).

## Open decisions for the implementer

1. Label: `DESede` recommended (see Summary). If `TripleDES` is chosen instead, nothing downstream changes, but C++
   would be the only language besides .NET using it.
2. `KeyLength`: other languages do not emit it for DESede and strength derivation ignores it. Emitting 112/168 is
   cheap where the symbol encodes keying (OpenSSL, Crypto++, Mbed TLS, CNG/CryptoAPI) and impossible for Botan.
3. ANSI X9.19 retail MAC (Botan `"X9.19-MAC"`, Botan 2 `ANSI_X919_MAC`): single-DES CBC-MAC with a 2-key 3DES final
   block. The Kotlin/Scala DESede configs count the DESede MAC variants (incl. ISO 9797 ALG1) under DESede; for parity, count it as DESede
   (CryptoFunction=mac). No sample written.
4. `mbedtls_des3_init` / `mbedtls_des3_free` / `mbedtls_des3_context`: they name 3DES but carry no properties. The
   samples expect `init` and not `free`; matching every `mbedtls_des3_*` is simpler and acceptable.

## Suggested detection rules (sketch, not a config)

Language `CPlusPlus`, Types `["EncryptionAlgorithm"]`, `AdditionalProperties: {"algorithm": "DESede"}`.
Never use `Imports` alone: every 3DES header also declares single DES (`openssl/des`, `mbedtls/des`, `cryptopp/des`,
`wolfssl/wolfcrypt/des3`, `nettle/des`) or is an umbrella (`openssl/evp`, `botan/*`, `bcrypt`, `wincrypt`, `gcrypt`).

| Library | Methods (Import + Class + Name) | Arguments (string/enum named) |
|---|---|---|
| OpenSSL | Imports `openssl/evp` (+ `openssl/pem`, `openssl/pkcs12`, `openssl/cms`, `openssl/pkcs7`, `openssl/x509`, `openssl/ssl`, `wolfssl/openssl/evp`) + Names `EVP_des_ede3_cbc`, `EVP_des_ede3`, `EVP_des_ede3_ecb`, `EVP_des_ede3_cfb64`, `EVP_des_ede3_cfb`, `EVP_des_ede3_cfb1`, `EVP_des_ede3_cfb8`, `EVP_des_ede3_ofb`, `EVP_des_ede3_wrap`, `EVP_des_ede_cbc`, `EVP_des_ede`, `EVP_des_ede_ecb`, `EVP_des_ede_cfb64`, `EVP_des_ede_cfb`, `EVP_des_ede_ofb` (call or address-of). Import `openssl/des` + `DES_ede3_cbc_encrypt`, `DES_ecb3_encrypt`, `DES_ede3_cfb64_encrypt`, `DES_ede3_cfb_encrypt`, `DES_ede3_ofb64_encrypt`, `DES_ede2_cbc_encrypt`, `DES_ecb2_encrypt`, `DES_ede2_cfb64_encrypt`, `DES_ede2_ofb64_encrypt` (and lowercase `des_ede3_cbc_encrypt` etc. for pre-1.1) | `EVP_CIPHER_fetch` arg 2, `EVP_get_cipherbyname` arg 1: `(?i)^(DES-EDE3?(-(ECB\|CBC\|CFB\|CFB1\|CFB8\|OFB))?\|DES3(-WRAP)?\|3DES\|id-smime-alg-CMS3DESwrap\|1\.2\.840\.113549\.3\.7\|1\.3\.14\.3\.2\.17\|1\.2\.840\.113549\.1\.9\.16\.3\.6)$` or macros `SN_des_ede*`/`LN_des_ede*`; `EVP_get_cipherbynid` arg `NID_des_ede3_*` / `NID_des_ede_*` / `NID_id_smime_alg_CMS3DESwrap`; `PKCS12_create` args 6/7 and `PKCS8_encrypt` arg 1 `NID_pbe_WithSHA1And3_Key_TripleDES_CBC` / `NID_pbe_WithSHA1And2_Key_TripleDES_CBC`. Derive: `EDE3`/`DES3`/`3_Key` -> 168, `EDE`/`2_Key` -> 112; suffix -> Mode, none -> ECB except `DES3` = CBC |
| Windows | Imports `bcrypt`, `ncrypt`, `wincrypt`, `windows` | `BCryptOpenAlgorithmProvider` arg 2 = `BCRYPT_3DES_ALGORITHM` / `L"3DES"` (168) or `BCRYPT_3DES_112_ALGORITHM` / `L"3DES_112"` (112); `NCryptCreatePersistedKey` arg 3 `NCRYPT_3DES_ALGORITHM` / `NCRYPT_3DES_112_ALGORITHM`; `CryptGenKey` / `CryptDeriveKey` arg 2 `CALG_3DES` / `CALG_3DES_112`. Bare identifiers anywhere (not only call args) for the pseudo-handles `BCRYPT_3DES[_112]_{CBC,ECB,CFB}_ALG_HANDLE` and, stretch, `CALG_3DES`, `CALG_3DES_112`, `szOID_RSA_DES_EDE3_CBC` in assignments. Default Mode=CBC |
| Crypto++ | Imports `cryptopp/des`, `crypto++/des`, `des` + Class `CryptoPP::DES_EDE3` / `CryptoPP::DES_EDE2` (type reference: nested `Encryption`/`Decryption`, template argument of `*_Mode<>`, `CMAC<>`, `CBC_MAC<>`, explicit call template argument, `using` alias), typedefs `DES_EDE3_Encryption`, `DES_EDE3_Decryption`, `DES_EDE2_Encryption`, `DES_EDE2_Decryption`; Import `cryptopp/default` + `LegacyEncryptor`, `LegacyDecryptor`, `LegacyEncryptorWithMAC`, `LegacyDecryptorWithMAC` (KeyLength 112, Mode CBC) | Mode from the enclosing template name (`CBC_Mode` -> CBC, `ECB_Mode` -> ECB, `CFB_Mode`, `OFB_Mode`, `CTR_Mode`, `CBC_CTS_Mode`); `CMAC`/`CBC_MAC` -> CryptoFunction=mac |
| Mbed TLS | Import `mbedtls/des` + Names `mbedtls_des3_set2key_enc`, `_set2key_dec` (112), `mbedtls_des3_set3key_enc`, `_set3key_dec` (168), `mbedtls_des3_crypt_ecb` (ECB), `mbedtls_des3_crypt_cbc` (CBC), `mbedtls_des3_init` | Import `mbedtls/cipher`: exact identifiers `MBEDTLS_CIPHER_DES_EDE3_CBC`, `_DES_EDE3_ECB`, `_DES_EDE_CBC`, `_DES_EDE_ECB`, `MBEDTLS_CIPHER_ID_3DES` as arguments; `mbedtls_cipher_info_from_string` arg 1 `^DES-EDE3?-(ECB\|CBC)$` (case-sensitive). Import `psa/crypto`: `PSA_KEY_TYPE_DES` only together with key bits 128/192 (stretch) |
| Botan 3 / 2 | Imports `botan/block_cipher`, `botan/cipher_mode`, `botan/aead`, `botan/stream_cipher`, `botan/mac`, `botan/ffi` (+ Botan 2 `botan/filters`, `botan/des`) + Class `Botan::BlockCipher` / `Botan::Cipher_Mode` / `Botan::AEAD_Mode` / `Botan::StreamCipher` / `Botan::MessageAuthenticationCode` Names `create`, `create_or_throw`; free functions `Botan::get_cipher_mode`, `Botan::get_cipher` (Botan 2), `botan_cipher_init`, `botan_block_cipher_init`, `botan_mac_init`; Botan 2 Class `Botan::TripleDES` constructor/type | arg 1 (FFI arg 2) matching, case-sensitive, the cipher-name component: `^(TripleDES\|3DES\|DES-EDE)(/.*)?$` or `^[A-Z0-9-]+\((TripleDES\|3DES\|DES-EDE)(,.*)?\)$` (covers `CBC(...)`, `CFB(...)`, `CTR-BE(...)`, `OFB(...)`, `EAX(...)`, `CMAC(...)`, `OMAC(...)`). Mode/Padding from the spec |
| wolfSSL | Import `wolfssl/wolfcrypt/des3` + `wc_Des3_SetKey`, `wc_Des3_CbcEncrypt`, `wc_Des3_CbcDecrypt`, `wc_Des3_EcbEncrypt`, `wc_Des3_EcbDecrypt`, `wc_Des3Init` | `wc_Des3_SetKey` always 24 bytes -> 168 |
| libgcrypt | Import `gcrypt` + `gcry_cipher_open`, `gcry_mac_open` | arg 2 `GCRY_CIPHER_3DES` / `GCRY_MAC_CMAC_3DES`; mode from arg 3 `GCRY_CIPHER_MODE_*` |
| Nettle | Import `nettle/des` + `des3_set_key`, `des3_encrypt`, `des3_decrypt` (and `nettle_des3_*`), incl. as function-pointer args | KeyLength 168 |
| CommonCrypto | Import `CommonCrypto/CommonCryptor` + `CCCrypt`, `CCCryptorCreate`, `CCCryptorCreateWithMode` | arg `kCCAlgorithm3DES` |

Notes for the C++ extractor:
- Most hits are C free functions whose header is reached through another header; the Methods `Import` list must
  include every header users include for the same symbol (see OpenSSL row).
- Several shapes reference the symbol without calling it: function pointers (`&EVP_des_ede3_cbc`, getters in an
  array, nettle `des3_encrypt` passed to `cbc_encrypt`), pseudo-handle constants assigned to variables, template
  arguments (`CBC_Mode<DES_EDE3>`, `CMAC<DES_EDE3>`, `encrypt_with<DES_EDE3>(...)`), `using` aliases, and a `#define`
  that expands to `EVP_des_ede3_cbc()` (marked "stretch" in the sample).
- Constant propagation cases (marked "stretch"): `constexpr const char *kLegacyCipherName = "DES-EDE3-CBC"`,
  `constexpr std::string_view kLegacySpec = "TripleDES/CBC/PKCS7"`, `constexpr ALG_ID kLegacyAlg = CALG_3DES`.
- Cross-statement mode/keying (stretch): CNG `BCryptSetProperty(BCRYPT_CHAINING_MODE)`, CryptoAPI `KP_MODE`,
  PSA `psa_set_key_bits`.

## Compile checks

All with `c++ -std=c++20 -fsyntax-only -Wall` (Apple clang):
- Real installed headers: `openssl/*` (OpenSSL 3.5.2 Homebrew; `-Wno-deprecated-declarations` for the low-level
  `DES_*` API in `desede_lowlevel_deprecated.cpp` and `not_desede.cpp`).
- Real upstream headers from shallow clones in a scratch dir (headers only, nothing built or installed):
  `cryptopp/*` (Crypto++ master 8.9.0), `mbedtls/*` (Mbed TLS 3.6 branch, 3.6.8, default config),
  `windows/*` (mingw-w64 master headers with `--target=x86_64-w64-windows-gnu`; `_mingw.h` generated by hand from
  `_mingw.h.in`; no C++ standard library available in that setup, so the Windows samples use no STL).
- Hand-written stubs transcribed from upstream declarations (signatures only): all of `botan/*` (Botan headers need a
  configure-generated `build.h`; stubs for Botan 3 `block_cipher.h`, `cipher_mode.h`, `aead.h`, `stream_cipher.h`,
  `mac.h`, `auto_rng.h`, `ffi.h`, and Botan 2 `block_cipher.h`, `des.h`, `cipher_mode.h`, `filters.h`, `pipe.h`).
- Not compile-checked: BoringSSL, LibreSSL, wolfSSL, libgcrypt, Nettle, CommonCrypto, Poco facts (no samples;
  libgcrypt, Nettle and CommonCrypto names were checked against the local headers).
- The `CMakeLists.txt` files were not run.

## Sources

- LIM configs: `src/Lim.Common/Resources/FrameworkUsagesExtractors/{Go.GoDesede,Java.Desede,Kotlin.Desede,Scala.Desede,Node.Desede}CryptographyAlgorithm.json`,
  `Python.PyCryptoDes3CryptographyAlgorithm.json`, `Dotnet.TripleDesCryptographyAlgorithm.json`;
  `src/Lim.Common.DotNET/Entities/Enums/CryptographicWeakness.cs`, `Utils/Frameworks/Crypto/CryptoStrengthDeriver.cs`,
  `Utils/Sbom/CycloneDxCbomGenerator.cs`, `Entities/CodeFramework/CryptoAlgorithmRecipe.cs`.
- OpenSSL: `/opt/homebrew/opt/openssl@3/include/openssl/{evp,des,obj_mac}.h` (3.5.2);
  https://github.com/openssl/openssl/blob/master/providers/implementations/include/prov/names.h ;
  https://github.com/openssl/openssl/blob/master/crypto/evp/c_allc.c
- BoringSSL: https://github.com/google/boringssl/blob/main/include/openssl/cipher.h , include/openssl/des.h,
  crypto/cipher/get_cipher.cc, decrepit/evp/evp_do_all.cc
- LibreSSL: https://github.com/libressl/openbsd/blob/master/src/lib/libcrypto/evp/evp.h , src/lib/libcrypto/des/des.h
- wolfSSL: https://github.com/wolfSSL/wolfssl/blob/master/wolfssl/wolfcrypt/des3.h , wolfssl/openssl/evp.h
- Windows: https://github.com/mingw-w64/mingw-w64/tree/master/mingw-w64-headers/include (`bcrypt.h`, `ncrypt.h`,
  `wincrypt.h`); https://learn.microsoft.com/en-us/windows/win32/seccng/cng-algorithm-identifiers ;
  https://learn.microsoft.com/en-us/windows/win32/seccng/cng-algorithm-pseudo-handles ;
  https://learn.microsoft.com/en-us/windows/win32/seccrypto/alg-id
- Crypto++: https://github.com/weidai11/cryptopp/blob/master/des.h , des.cpp, default.h, modes.h, cmac.h, cbcmac.h
- Mbed TLS: https://github.com/Mbed-TLS/mbedtls/blob/mbedtls-3.6/include/mbedtls/des.h , include/mbedtls/cipher.h,
  library/cipher_wrap.c, library/cipher.c, include/psa/crypto_values.h;
  https://github.com/Mbed-TLS/TF-PSA-Crypto/blob/development/ChangeLog ("Removed DES (including 3DES)")
- Botan: https://github.com/randombit/botan/blob/master/src/lib/block/block_cipher.cpp , src/lib/block/des/{des.h,info.txt},
  src/lib/modes/cipher_mode.cpp (3.6.1 and 3.14.1 tags too), src/lib/modes/aead/aead.cpp, src/lib/stream/stream_cipher.cpp,
  src/lib/mac/mac.cpp, src/lib/ffi/ffi.h; release-2 branch src/lib/block/des/des.h, src/lib/block/block_cipher.cpp,
  src/lib/modes/cipher_mode.h, src/lib/filters/filters.h
- libgcrypt / Nettle / CommonCrypto: `/opt/homebrew/include/gcrypt.h` (1.12.2), `/opt/homebrew/include/nettle/des.h`,
  `MacOSX.sdk/usr/include/CommonCrypto/CommonCryptor.h`
