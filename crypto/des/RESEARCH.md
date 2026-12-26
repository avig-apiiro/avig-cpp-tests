# DES (single DES, incl. DESX) from C++ - detection research

## Summary

DES is the 1977 64-bit-block Feistel cipher with a 64-bit key of which 56 bits are effective (8 parity bits). It is
broken by brute force and kept only for legacy interop. This research covers **single DES** in ECB, CBC, CFB (64/8/1),
OFB, PCBC and CTR modes, DES-based MACs (CBC-MAC, DMAC, CMAC over DES), and **DESX** (Rivest's whitened DES,
`K1 xor DES_K(x xor K2)`), which OpenSSL, Crypto++, Botan 2 and Windows still expose. LIM label:
`"algorithm": "DES"`. Every existing DES config in other languages except .NET also sets `"KeyLength": "56"`
statically (Java, Go, Python, Kotlin, Scala, Node); keep that for parity.

**3DES / TDEA / DES-EDE / DESede / TripleDES is a different label (`"algorithm": "DESede"`, see
`*.DesedeCryptographyAlgorithm.json` / `Dotnet.TripleDesCryptographyAlgorithm.json`) and must not match.** It is the
main trap: every library puts 3DES in the same header as DES, the 3DES symbols start with the DES symbols
(`EVP_des_` + `ede3_cbc`, `mbedtls_des` + `3_`, `CryptoPP::DES` + `_EDE3`, `"DES"` + `-EDE3-CBC`), and some key-setup
helpers (`DES_set_key*`, `mbedtls_des_key_set_parity`, `CryptoPP::DES::CorrectKeyParityBits`) are called by 3DES code
too.

Parity notes from the other-language configs: Java matches `Cipher/KeyGenerator/SecretKeyFactory.getInstance("DES")`
(with `ArgumentParsing: CryptoRecipe` for the mode/padding), Node matches `createCipheriv` names with
`^(des)(?:-(?:cbc|cfb|cfb1|cfb8|ecb|ofb|ctr))?$` (two patterns, lower and upper case), Go matches
`crypto/des.NewCipher`, Python matches `Crypto.Cipher.DES.new`, .NET matches `DES.Create` and BouncyCastle
`DesEngine`. None of them covers DESX.

## Libraries chosen

| Library | Version checked | Header(s) | Why chosen |
|---|---|---|---|
| OpenSSL 3.x (+ LibreSSL, BoringSSL deltas) | 3.5.2 local (Homebrew); BoringSSL main 2026-12-25 (local clone) | `openssl/evp.h`, `openssl/des.h`, `openssl/objects.h`/`obj_mac.h`; BoringSSL `openssl/cipher.h` | The default C/C++ crypto library on every distro and in most legacy code that still uses DES; both the EVP and the deprecated `DES_*` low-level API are in wide use |
| Crypto++ | 8.9.0 (`CRYPTOPP_VERSION 890`, master clone) | `cryptopp/des.h`, `cryptopp/modes.h`, `cryptopp/cbcmac.h`, `cryptopp/dmac.h` (Debian/Ubuntu also ship `crypto++/...`) | The most used pure-C++ crypto library; exposes DES and DESX as classes and templates |
| Botan | 3.x master and 2.x (`release-2` branch) | Botan 3: `botan/block_cipher.h`, `botan/cipher_mode.h`, `botan/stream_cipher.h`, `botan/mac.h`, `botan/filters.h`, `botan/ffi.h`; Botan 2 also `botan/des.h`, `botan/desx.h` | Main modern C++ crypto library; shows the string-named shape and the Botan 2 to 3 header change |
| Mbed TLS | 3.6.8 LTS (clone); 4.x / TF-PSA-Crypto 1.x checked for removal | `mbedtls/des.h`, `mbedtls/cipher.h`, `psa/crypto.h` | Dominant embedded crypto library, common in firmware/IoT C++ that still talks DES (smart cards, payment terminals) |
| Windows CNG + CryptoAPI | Windows SDK as documented on learn.microsoft.com (2026-05); symbol spellings cross-checked in mingw-w64 master headers | `bcrypt.h`, `ncrypt.h`, `wincrypt.h` | The usual way Windows-native C++ code gets DES; very common in legacy desktop/enterprise code |

Others that implement DES, facts only (no samples), in [Other implementations](#other-implementations): wolfSSL
native, libgcrypt, Nettle, Apple CommonCrypto. Not implemented: libsodium (no DES), Qt (no ciphers), Poco::Crypto
(wraps OpenSSL names, `Poco::Crypto::CipherKey("des-cbc", ...)` - see the OpenSSL string regex).

## Per-library detection facts

### OpenSSL 3.x - EVP (current API)

- Include: `openssl/evp` (getters, fetch, by-name); `openssl/objects` / `openssl/obj_mac` for `SN_`/`LN_`/`NID_` macros.
  DES in OpenSSL 3 lives in the **legacy provider**, so DES code usually also calls `OSSL_PROVIDER_load(NULL, "legacy")`
  (`openssl/provider`) - algorithm-agnostic, do not match.
- **Named by symbol** (getter functions, all `const EVP_CIPHER *f(void)`, declared in `evp.h`; not deprecated):

  | Getter | Mode |
  |---|---|
  | `EVP_des_ecb` | ECB |
  | `EVP_des_cbc` | CBC |
  | `EVP_des_cfb64` and macro `EVP_des_cfb` (`#define EVP_des_cfb EVP_des_cfb64`) | CFB (64-bit) |
  | `EVP_des_cfb1` | CFB1 |
  | `EVP_des_cfb8` | CFB8 |
  | `EVP_des_ofb` | OFB |
  | `EVP_desx_cbc` | DESX, CBC |

  Getters are passed to `EVP_EncryptInit_ex`, `EVP_DecryptInit_ex`, `EVP_CipherInit_ex(2)`, `PEM_write_*PrivateKey`,
  `PKCS8_encrypt`, `PKCS5_pbe2_set`, `PEM_write_bio_*`, `SMIME`/`CMS_encrypt`, etc. C++ shapes: stored in
  `const EVP_CIPHER *` / `auto`, member initializers, function pointer `&EVP_des_cbc` of type
  `const EVP_CIPHER *(*)()`, `#define` aliases.
- **Named by string** (`EVP_CIPHER_fetch(libctx, name, propq)`, `EVP_get_cipherbyname(name)`; also
  `OSSL_PARAM` cipher names for `EVP_MAC` "CMAC"): **case-insensitive**. Exact names accepted by OpenSSL 3.5.2
  (`openssl list -cipher-algorithms`, legacy provider):

  | Name(s) | Meaning |
  |---|---|
  | `DES-ECB`, `1.3.14.3.2.6` | DES ECB |
  | `DES-CBC`, `DES` (alias), `1.3.14.3.2.7` | DES CBC |
  | `DES-CFB`, `1.3.14.3.2.9` | DES CFB64 |
  | `DES-CFB1`, `DES-CFB8` | DES CFB1/8 |
  | `DES-OFB`, `1.3.14.3.2.8` | DES OFB |
  | `DESX-CBC`, `DESX` | DESX CBC |

  Macros that expand to these strings: `SN_des_ecb` "DES-ECB", `LN_des_ecb` "des-ecb", `SN_des_cbc`, `LN_des_cbc`,
  `SN_des_cfb64` "DES-CFB", `SN_des_cfb1`, `SN_des_cfb8`, `SN_des_ofb64` "DES-OFB", `SN_desx_cbc` "DESX-CBC",
  `LN_desx_cbc`.
- **Named by NID** (`EVP_get_cipherbynid(nid)`, `OBJ_nid2sn`, PBE): `NID_des_ecb` (29), `NID_des_cbc` (31),
  `NID_des_cfb64` (30), `NID_des_ofb64` (45), `NID_des_cfb1` (656), `NID_des_cfb8` (657), `NID_desx_cbc` (80).
  PKCS#5 v1.5 PBE with DES-CBC: `NID_pbeWithMD2AndDES_CBC` (`SN` "PBE-MD2-DES"), `NID_pbeWithMD5AndDES_CBC`
  ("PBE-MD5-DES"), `NID_pbeWithSHA1AndDES_CBC` ("PBE-SHA1-DES") - passed as `pbe_nid` to `PKCS8_encrypt` /
  `PKCS12_create`.
- Properties: mode is in the getter name / NID name / string; KeyLength is always 56 (DESX: 3 x 64-bit key material,
  see DESX below); padding is a separate `EVP_CIPHER_CTX_set_padding` call (default PKCS#7).

### OpenSSL / LibreSSL - low-level `openssl/des.h` (deprecated in 3.0, still common)

- Include: `openssl/des`. All functions are `OSSL_DEPRECATEDIN_3_0` in OpenSSL 3; LibreSSL ships the same API
  undeprecated. OpenSSL < 1.1.0 also had `des_*` lowercase compat names in `openssl/des_old.h` (removed in 1.1.0;
  ignore).
- **Single-DES operations (match these):** `DES_ecb_encrypt` (ECB), `DES_cbc_encrypt` (CBC, IV not updated),
  `DES_ncbc_encrypt` (CBC), `DES_pcbc_encrypt` (PCBC), `DES_cfb_encrypt` (CFB, n-bit), `DES_cfb64_encrypt` (CFB),
  `DES_ofb_encrypt` (OFB, n-bit), `DES_ofb64_encrypt` (OFB), `DES_xcbc_encrypt` (**DESX** CBC), `DES_encrypt1` (one
  block), `DES_cbc_cksum` (DES CBC-MAC).
- **Judgement call:** `DES_crypt` / `DES_fcrypt` implement traditional Unix `crypt(3)` (25 x modified DES with a
  12-bit salt). They run DES with a 56-bit key derived from the password; recommend matching them as DES (they are
  exactly what a CBOM reviewer wants flagged), with no mode.
- **Shared with 3DES (do not match on their own):** `DES_set_key`, `DES_set_key_checked`, `DES_set_key_unchecked`,
  `DES_key_sched`, `DES_random_key`, `DES_set_odd_parity`, `DES_fixup_key_parity` (macro), `DES_check_key_parity`,
  `DES_is_weak_key`, `DES_string_to_key`, `DES_string_to_2keys`, types `DES_cblock`, `const_DES_cblock`,
  `DES_key_schedule`, `DES_LONG`, macros `DES_ENCRYPT`, `DES_DECRYPT`, `DES_KEY_SZ`.
- **3DES in the same header (DESede, must not match):** `DES_ecb3_encrypt`, `DES_ede3_cbc_encrypt`,
  `DES_ede3_cfb64_encrypt`, `DES_ede3_cfb_encrypt`, `DES_ede3_ofb64_encrypt`, `DES_encrypt2`, `DES_encrypt3`,
  `DES_decrypt3`, and the macros `DES_ecb2_encrypt`, `DES_ede2_cbc_encrypt`, `DES_ede2_cfb64_encrypt`,
  `DES_ede2_ofb64_encrypt`.
- Not DES: `DES_quad_cksum` (Kerberos v4 quad checksum, no DES cipher), `DES_options` (build string).

### BoringSSL deltas

- Getters are in `openssl/cipher.h` (pulled in by `openssl/evp.h`): only `EVP_des_cbc`, `EVP_des_ecb` for single DES
  (3DES: `EVP_des_ede`, `EVP_des_ede3`, `EVP_des_ede_cbc`, `EVP_des_ede3_cbc`, deprecated `EVP_des_ede3_ecb`). No
  CFB/OFB/DESX, no `EVP_CIPHER_fetch`.
- `EVP_get_cipherbyname` knows `"des-cbc"`, `"des-ecb"` (case-insensitive; also `"3des"` -> 3DES).
  `EVP_get_cipherbynid(NID_des_cbc / NID_des_ecb)` works; NIDs come from `openssl/nid.h`.
- Low-level `openssl/des.h` ("deprecated and retained for legacy reasons only"): single DES `DES_ecb_encrypt`,
  `DES_ncbc_encrypt`; key setup `DES_set_key`, `DES_set_key_unchecked`, `DES_set_odd_parity`; 3DES
  `DES_ecb3_encrypt`, `DES_ede3_cbc_encrypt`, `DES_ede2_cbc_encrypt`, `DES_ede3_cfb64_encrypt`, `DES_ede3_cfb_encrypt`.

### Crypto++ 8.9

- Include: `cryptopp/des` (Debian/Ubuntu packages also install `crypto++/des`); modes in `cryptopp/modes`, MACs in
  `cryptopp/cbcmac`, `cryptopp/dmac`, `cryptopp/cmac`.
- Namespace `CryptoPP`. **Named by symbol** (class or template argument):
  - `CryptoPP::DES` (`DES_Info`: `FixedBlockSize<8>`, `FixedKeyLength<8>`, `StaticAlgorithmName()` = "DES"). Used as
    `DES::Encryption`, `DES::Decryption` (both `BlockCipherFinal<...>`), and as a template argument:
    `ECB_Mode<DES>::Encryption`, `CBC_Mode<DES>::Encryption/Decryption`, `CFB_Mode<DES>`, `OFB_Mode<DES>`,
    `CTR_Mode<DES>`, `CBC_CTS_Mode<DES>`, `CBC_MAC<DES>`, `DMAC<DES>`, `CMAC<DES>`.
  - Typedefs: `CryptoPP::DESEncryption`, `CryptoPP::DESDecryption`.
  - **DESX:** `CryptoPP::DES_XEX3` (`StaticAlgorithmName()` "DES-XEX3", `FixedKeyLength<24>`), typedefs
    `DES_XEX3_Encryption`, `DES_XEX3_Decryption`.
  - Static helpers `DES::CorrectKeyParityBits`, `DES::CheckKeyParityBits` - key utilities that 3DES code also calls
    on each key part; do not match alone.
  - Internal `CryptoPP::RawDES` - implementation base class; ignore.
- Mode is the outer template name; padding comes from `StreamTransformationFilter`'s `BlockPaddingScheme` argument
  (default PKCS#7). C++ shapes: `using DesCbc = CBC_Mode<DES>;`, `typename CBC_Mode<T>::Encryption` in a user
  template instantiated with `DES`, `auto enc = DesCbc::Encryption(...)`, `new DES::Encryption` into
  `std::unique_ptr<BlockCipher>`, unqualified names after `using namespace CryptoPP;`.
- **3DES (must not match):** `DES_EDE2`, `DES_EDE3` (+ `::Encryption/Decryption`, typedefs `DES_EDE2_Encryption`,
  `DES_EDE2_Decryption`, `DES_EDE3_Encryption`, `DES_EDE3_Decryption`), `*_Info` structs. A `Class`/`Name` match on
  `DES` must be exact, never a prefix.

### Botan 3 (current) and Botan 2

- **Botan 3: no public DES class.** `src/lib/block/des/info.txt` declares no public header; `des.h` is internal. DES
  is reachable only by **case-sensitive** algorithm-name strings (`algo == "DES"`; `"des"` returns `nullptr`/throws).
  Botan 3 has no DESX, no ECB mode and no CBC-MAC.
  - `Botan::BlockCipher::create("DES")`, `create_or_throw("DES")` (`botan/block_cipher`).
  - `Botan::Cipher_Mode::create(spec, Botan::Cipher_Dir::Encryption|Decryption)`, `create_or_throw(...)`
    (`botan/cipher_mode`); spec format `"<cipher>/<mode>[/<padding>]"`: `"DES/CBC/PKCS7"` (CBC default padding is
    PKCS7, so `"DES/CBC"` works), `"DES/CBC/NoPadding"`, `"DES/CBC/OneAndZeros"`, `"DES/CBC/X9.23"`, `"DES/CBC/ESP"`,
    `"DES/CBC/CTS"`, `"DES/CFB"`, `"DES/CFB(<bits>)"`. Stream modes in mode form are also accepted (`"DES/CTR-BE"`).
  - `Botan::StreamCipher::create("OFB(DES)")`, `create("CTR-BE(DES)")` / `"CTR(DES)"` (`botan/stream_cipher`).
  - `Botan::MessageAuthenticationCode::create("CMAC(DES)")` / `"OMAC(DES)"` (`botan/mac`).
  - `Botan::get_cipher(spec, key, iv, Cipher_Dir)` filter for `Botan::Pipe` (`botan/filters`).
  - FFI (`botan/ffi`): `botan_block_cipher_init(&bc, "DES")`, `botan_cipher_init(&c, "DES/CBC/PKCS7",
    BOTAN_CIPHER_INIT_FLAG_ENCRYPT)`.
- **Botan 2:** headers `botan/des.h` (classes `Botan::DES`, `Botan::TripleDES`) and `botan/desx.h`
  (`Botan::DESX`, `name()` "DESX") are installed (marked `BOTAN_FUTURE_INTERNAL_HEADER`). Factories as above plus
  `"DESX"`, legacy `Botan::get_cipher_mode(spec, Botan::ENCRYPTION)`, enum `Botan::ENCRYPTION`/`DECRYPTION`, and
  `"CBC-MAC(DES)"`. No ECB in Botan 2's `Cipher_Mode` either.
- Properties: mode = second `/` segment, padding = third segment, or the outer function name in `OFB(DES)`.
- **3DES (must not match):** `"TripleDES"`, `"3DES"`, `"DES-EDE"` (block cipher names), class `Botan::TripleDES`.
  `"DES-EDE/CBC/..."` starts with `DES`, and `"TripleDES/CBC/..."` contains `DES/`, so the regex must anchor the
  whole first segment.
- `"X9.19-MAC"` (ANSI retail MAC: DES CBC-MAC with a 2-key 3DES final block, 16-byte key). Recommend **not** DES
  (it is closer to DESede and its key is 112-bit); listed in `not_des.cpp`.

### Mbed TLS 3.6 LTS (and 2.x)

- **Removed in Mbed TLS 4.0 / TF-PSA-Crypto 1.0** ("The library no longer supports DES (including 3DES)";
  `mbedtls/des.h` is in the "no longer available" list). Everything below is 2.x/3.x code, which is still what most
  firmware ships.
- Include: `mbedtls/des` (legacy), `mbedtls/cipher` (generic), `psa/crypto` (PSA).
- **Legacy single DES (named by symbol):** type `mbedtls_des_context`; `mbedtls_des_init`, `mbedtls_des_free`,
  `mbedtls_des_setkey_enc`, `mbedtls_des_setkey_dec`, `mbedtls_des_crypt_ecb` (ECB), `mbedtls_des_crypt_cbc` (CBC),
  `mbedtls_des_setkey` (raw key expansion, exposed for `MBEDTLS_DES_SETKEY_ALT`). Shared helpers (do not match
  alone): `mbedtls_des_key_set_parity`, `mbedtls_des_key_check_key_parity`, `mbedtls_des_key_check_weak`, macros
  `MBEDTLS_DES_KEY_SIZE`, `MBEDTLS_DES_ENCRYPT`, `MBEDTLS_DES_DECRYPT`.
- **3DES in the same header (must not match):** `mbedtls_des3_context`, `mbedtls_des3_init`, `mbedtls_des3_free`,
  `mbedtls_des3_set2key_enc/dec`, `mbedtls_des3_set3key_enc/dec`, `mbedtls_des3_crypt_ecb`, `mbedtls_des3_crypt_cbc`.
  `mbedtls_des` is a prefix of `mbedtls_des3`.
- **Generic cipher API:**
  - enum `mbedtls_cipher_type_t`: `MBEDTLS_CIPHER_DES_ECB`, `MBEDTLS_CIPHER_DES_CBC` (DES); 3DES:
    `MBEDTLS_CIPHER_DES_EDE_ECB`, `_EDE_CBC`, `_EDE3_ECB`, `_EDE3_CBC`. Passed to `mbedtls_cipher_info_from_type`.
  - string names for `mbedtls_cipher_info_from_string` (**case-sensitive**, `strcmp`): `"DES-ECB"`, `"DES-CBC"`;
    3DES `"DES-EDE-ECB"`, `"DES-EDE-CBC"`, `"DES-EDE3-ECB"`, `"DES-EDE3-CBC"`.
  - `mbedtls_cipher_info_from_values(cipher_id, key_bitlen, mode)`: **`MBEDTLS_CIPHER_ID_DES` is also the base of
    2-key 3DES** (`des_ede_info` uses `MBEDTLS_CIPHER_ID_DES` with 128 bits); only `key_bitlen` 64
    (`MBEDTLS_KEY_LENGTH_DES`) means single DES. `MBEDTLS_CIPHER_ID_3DES` is 3-key 3DES.
  - Key lengths include parity: `MBEDTLS_KEY_LENGTH_DES` = 64, `_DES_EDE` = 128, `_DES_EDE3` = 192.
- **PSA (3.x):** `PSA_KEY_TYPE_DES` covers single DES and 3DES; the size is a separate
  `psa_set_key_bits(&attr, 64 | 128 | 192)` call. Recommend not matching `PSA_KEY_TYPE_DES` unless the
  implementation can read the 64-bit size from the same function (sample marks it NOT detected).

### Windows CNG and CryptoAPI

- **CNG** (`bcrypt.h`, `ncrypt.h`), algorithm named by a wide-string constant or pseudo-handle:
  - `BCRYPT_DES_ALGORITHM` = `L"DES"`, `BCRYPT_DESX_ALGORITHM` = `L"DESX"` - passed as `pszAlgId` to
    `BCryptOpenAlgorithmProvider`. Literal `L"DES"` / `L"DESX"` is also common. CNG compares algorithm ids
    case-insensitively, but code almost always uses the macro or uppercase literal.
  - NCrypt aliases: `NCRYPT_DES_ALGORITHM` (= `BCRYPT_DES_ALGORITHM`), `NCRYPT_DESX_ALGORITHM`
    (`NCryptCreatePersistedKey`).
  - Pseudo-handles (Windows 10+, passed where a `BCRYPT_ALG_HANDLE` goes, e.g. `BCryptGenerateSymmetricKey`):
    `BCRYPT_DES_CBC_ALG_HANDLE`, `BCRYPT_DES_ECB_ALG_HANDLE`, `BCRYPT_DES_CFB_ALG_HANDLE` (documented), and
    `BCRYPT_DESX_CBC_ALG_HANDLE`, `BCRYPT_DESX_ECB_ALG_HANDLE`, `BCRYPT_DESX_CFB_ALG_HANDLE` (present in SDK /
    mingw-w64 headers, missing from the docs page). Mode is in the handle name.
  - Otherwise the mode is a separate `BCryptSetProperty(h, BCRYPT_CHAINING_MODE, BCRYPT_CHAIN_MODE_ECB|CBC|CFB, ...)`
    call; default is CBC.
  - **3DES (must not match):** `BCRYPT_3DES_ALGORITHM` `L"3DES"`, `BCRYPT_3DES_112_ALGORITHM` `L"3DES_112"`,
    `NCRYPT_3DES_ALGORITHM`, `NCRYPT_3DES_112_ALGORITHM`, `BCRYPT_3DES_*_ALG_HANDLE`, `BCRYPT_3DES_112_*_ALG_HANDLE`.
    `NCRYPT_DES_ALGORITHM_GROUP` (`L"DES"`) is an algorithm-group property value, not a cipher selection.
- **CryptoAPI** (`wincrypt.h`), algorithm named by `ALG_ID` constant:
  - `CALG_DES` (0x6601), `CALG_DESX` (0x6604), `CALG_CYLINK_MEK` (0x660c, "40-bit DES key" -> DES with
    KeyLength=40). Passed to `CryptGenKey`, `CryptDeriveKey`, assigned to `BLOBHEADER::aiKeyAlg` before
    `CryptImportKey`, or stored in an `ALG_ID` variable/constant. `ALG_SID_DES` / `ALG_SID_DESX` are the sub-ids used
    to build them.
  - CMS/PKCS#7 by OID string: `szOID_OIWSEC_desCBC` "1.3.14.3.2.7", `szOID_OIWSEC_desECB` "1.3.14.3.2.6" (e.g.
    `CRYPT_ENCRYPT_MESSAGE_PARA::ContentEncryptionAlgorithm.pszObjId` for `CryptEncryptMessage`).
  - Mode: `CryptSetKeyParam(key, KP_MODE, &CRYPT_MODE_ECB|CBC|CFB|OFB)`; default CBC.
  - **Not DES:** `CALG_3DES`, `CALG_3DES_112`, `szOID_RSA_DES_EDE3_CBC` (3DES); `CALG_MAC` (generic block-cipher MAC,
    the cipher comes from the key handle).

### DESX key length

DESX takes 3 x 64 bits of key material (24 bytes in OpenSSL `EVP_desx_cbc`, Crypto++ `DES_XEX3`, Botan 2 `DESX`;
CNG/CAPI the same). Effective strength is debated (~119 bits against brute force). LIM has no property for "variant";
the samples write `Variant=DESX` only as a hint. Recommendation: put DESX symbols in their own `Methods` entries or
config with `"algorithm": "DES"` and **no** static `KeyLength` (or `"KeyLength": "184"`, 64+56+64, if a number is
required), so they do not inherit `56`.

## False-positive traps (summary)

1. **3DES everywhere** - see each library above. Never match by include alone (`openssl/des`, `mbedtls/des`,
   `cryptopp/des`, `wolfssl/wolfcrypt/des3`, `nettle/des` all serve both). Never prefix-match symbol names.
2. **String regexes must anchor the whole name**: `DES` is a prefix of `DES-EDE3-CBC`, `DES-EDE`, `DESX` (DESX is
   in-label, EDE is not) and a substring of `3DES`, `TripleDES`, `PBE-SHA1-3DES`.
3. **Shared key helpers**: `DES_set_key*`, `DES_set_odd_parity`, `DES_random_key`, `DES_is_weak_key`,
   `mbedtls_des_key_set_parity/check_*`, `CryptoPP::DES::CorrectKeyParityBits`, `wc_Des_SetKey` is fine (wolfSSL
   names 3DES `wc_Des3_*`) but nettle `des_fix_parity`/`des_check_parity` are shared.
4. **Ambiguous ids whose meaning depends on another argument**: `MBEDTLS_CIPHER_ID_DES` (64 vs 128 bits),
   `PSA_KEY_TYPE_DES` (64/128/192 bits), `NCRYPT_DES_ALGORITHM_GROUP`.
5. **Non-cipher "des" substrings**: `EVP_CIPHER_get0_description`, `EVP_MD_get0_description`, `DESCRIPTION`,
   `destroy`, `deserialize`, `OPENSSL_NO_DES` feature macro, `DES_quad_cksum` (not DES), user functions named
   `des_encrypt` in other namespaces.
6. Judgement items: `DES_crypt`/`DES_fcrypt` (recommend DES), `DES_cbc_cksum` (DES, MAC), `X9.19-MAC` (recommend
   not DES), `CALG_CYLINK_MEK` (DES, KeyLength=40).

## Suggested detection rules (LIM config terms, a sketch - not a config file)

Common: `"Language": "CPlusPlus"`, `"Types": ["EncryptionAlgorithm"]`,
`"AdditionalProperties": {"algorithm": "DES", "KeyLength": "56"}` (DESX entries without `KeyLength`, CYLINK_MEK with
`"40"`). No `Imports`-only entries (see trap 1).

**OpenSSL / LibreSSL / BoringSSL**
- `Methods` (Import `openssl/evp`; BoringSSL `openssl/cipher`): `EVP_des_ecb`, `EVP_des_cbc`, `EVP_des_cfb64`,
  `EVP_des_cfb` (macro), `EVP_des_cfb1`, `EVP_des_cfb8`, `EVP_des_ofb`; DESX entry `EVP_desx_cbc`. Mode can be a
  static property per entry if LIM allows per-method properties; otherwise derive from the name suffix.
- `Methods` (Import `openssl/des`): `DES_ecb_encrypt`, `DES_cbc_encrypt`, `DES_ncbc_encrypt`, `DES_pcbc_encrypt`,
  `DES_cfb_encrypt`, `DES_cfb64_encrypt`, `DES_ofb_encrypt`, `DES_ofb64_encrypt`, `DES_encrypt1`, `DES_cbc_cksum`,
  `DES_crypt`, `DES_fcrypt`; DESX entry `DES_xcbc_encrypt`.
- `MethodsWithArguments` (Import `openssl/evp`), names `EVP_CIPHER_fetch` (argument index 1) and
  `EVP_get_cipherbyname` (index 0), `ArgumentParsing: Regexp`, case-insensitive (split into lower/upper patterns
  like the Node config if LIM's regex is case-sensitive):
  `^(?i)(DES(-(ECB|CBC|CFB|CFB1|CFB8|OFB))?|1\.3\.14\.3\.2\.[6-9])$`; DESX: `^(?i)DESX(-CBC)?$`. Also accept the
  macro identifiers `SN_des_*`, `LN_des_*`, `SN_desx_cbc`, `LN_desx_cbc` as argument text if LIM sees the
  unexpanded token.
- `MethodsWithArguments`: `EVP_get_cipherbynid` with argument `^NID_des_(ecb|cbc|cfb64|ofb64|cfb1|cfb8)$` /
  `^NID_desx_cbc$`; `PKCS8_encrypt`/`PKCS12_create` with `^NID_pbeWith(MD2|MD5|SHA1)AndDES_CBC$`.

**Crypto++**
- `Methods` Import `cryptopp/des` (and `crypto++/des`), Class `DES` (exact) with any member (`Encryption`,
  `Decryption`), plus names `DESEncryption`, `DESDecryption`; DESX: Class `DES_XEX3`, names `DES_XEX3_Encryption`,
  `DES_XEX3_Decryption`. Exclude `CorrectKeyParityBits` / `CheckKeyParityBits`.
- Template argument: `CryptoPP::(ECB|CBC|CFB|OFB|CTR|CBC_CTS)_Mode<DES>`, `CBC_MAC<DES>`, `DMAC<DES>`,
  `CMAC<DES>` - needs the extractor to see template arguments (the Rust work in LIM-51601 added a TypeArguments
  engine change; the C++ extractor needs the equivalent). Mode = template name.

**Botan**
- `MethodsWithArguments`, `ArgumentParsing: Regexp`, case-sensitive:
  - `BlockCipher::create` / `create_or_throw` (Import `botan/block_cipher`), `botan_block_cipher_init` (Import
    `botan/ffi`, argument index 1): `^DESX?$`.
  - `Cipher_Mode::create` / `create_or_throw` (Import `botan/cipher_mode`), `get_cipher_mode` (Botan 2),
    `get_cipher` (Import `botan/filters`), `botan_cipher_init` (index 1): `^(DESX?)/([A-Za-z0-9-]+(\(\d+\))?)(/(.+))?$`
    -> mode = group 2, padding = group 5.
  - `StreamCipher::create(_or_throw)` (Import `botan/stream_cipher`): `^(OFB|CTR|CTR-BE)\(DES\)$`;
    `MessageAuthenticationCode::create(_or_throw)` (Import `botan/mac`): `^(CMAC|OMAC|CBC-MAC)\(DES\)$`.
- Botan 2 only: `Methods` Import `botan/des` Class/Name `DES` (exact, not `TripleDES`), Import `botan/desx` `DESX`.

**Mbed TLS (2.x/3.x)**
- `Methods` Import `mbedtls/des`: `mbedtls_des_setkey_enc`, `mbedtls_des_setkey_dec`, `mbedtls_des_crypt_ecb`,
  `mbedtls_des_crypt_cbc`, `mbedtls_des_init`, `mbedtls_des_setkey` (exact names; never `mbedtls_des3_*`; exclude
  `mbedtls_des_key_*`). Type `mbedtls_des_context` if the extractor records declared types.
- `MethodsWithArguments` Import `mbedtls/cipher`: `mbedtls_cipher_info_from_type` argument
  `^MBEDTLS_CIPHER_DES_(ECB|CBC)$`; `mbedtls_cipher_info_from_string` argument `^DES-(ECB|CBC)$`;
  `mbedtls_cipher_info_from_values` only when argument 0 is `MBEDTLS_CIPHER_ID_DES` **and** argument 1 is `64` or
  `MBEDTLS_KEY_LENGTH_DES` (skip if LIM cannot combine two argument conditions).

**Windows**
- `MethodsWithArguments` `BCryptOpenAlgorithmProvider` (Import `bcrypt`, argument index 1) and
  `NCryptCreatePersistedKey` (Import `ncrypt`, index 2): `^(BCRYPT_DES_ALGORITHM|NCRYPT_DES_ALGORITHM|L"DES")$`;
  DESX: `^(BCRYPT_DESX_ALGORITHM|NCRYPT_DESX_ALGORITHM|L"DESX")$`. If LIM resolves `L"DES"` to its value `DES`,
  use `^DESX?$`.
- Pseudo-handles: any argument equal to `^BCRYPT_DESX?_(CBC|ECB|CFB)_ALG_HANDLE$` (anchored; `BCRYPT_3DES_*` must
  fail) - e.g. on `BCryptGenerateSymmetricKey`, `BCryptEncrypt` is not needed.
- CryptoAPI: `CryptGenKey` / `CryptDeriveKey` (Import `wincrypt`, argument index 1): `^CALG_(DES|DESX|CYLINK_MEK)$`.
  `BLOBHEADER::aiKeyAlg = CALG_DES` and `constexpr ALG_ID x = CALG_DES` are assignments, not calls - a stretch unless
  the extractor records identifier references. OID: `^szOID_OIWSEC_des(CBC|ECB)$` or `^1\.3\.14\.3\.2\.[67]$`.

## Other implementations

Facts only, no samples:
- **wolfSSL native** (`wolfssl/wolfcrypt/des3`, file name says des3 but holds both): single DES `Des` type,
  `wc_Des_SetKey`, `wc_Des_SetIV`, `wc_Des_CbcEncrypt`, `wc_Des_CbcDecrypt`, `wc_Des_EcbEncrypt`,
  `wc_Des_EcbDecrypt` (often a macro alias of `wc_Des_EcbEncrypt`); 3DES `Des3`, `wc_Des3_*`, `wc_Des3Init`,
  `wc_Des3Free`. Guard `NO_DES3` removes both. wolfSSL's OpenSSL compat layer (`wolfssl/openssl/evp`,
  `wolfssl/openssl/des`) reuses the OpenSSL names as macros.
- **libgcrypt** 1.12 (`gcrypt`): `gcry_cipher_open(&h, GCRY_CIPHER_DES, GCRY_CIPHER_MODE_CBC|ECB|CFB|OFB|CTR, 0)`;
  `GCRY_CIPHER_DES` = 302 ("single key 56 bit DES"); `GCRY_CIPHER_DES_SK` = 6 (reserved, not implemented); 3DES is
  `GCRY_CIPHER_3DES`, `GCRY_MAC_CMAC_3DES`. Name lookup `gcry_cipher_map_name("DES")`.
- **Nettle** 4.0 (`nettle/des`): `struct des_ctx`, `des_set_key`, `des_encrypt`, `des_decrypt` (macros for
  `nettle_des_*`); shared `des_check_parity`, `des_fix_parity`; 3DES `struct des3_ctx`, `des3_*`. Modes via
  `nettle/cbc` `CBC_ENCRYPT(&ctx, des_encrypt, ...)` macros.
- **Apple CommonCrypto** (`CommonCrypto/CommonCryptor`): `kCCAlgorithmDES` (3DES is `kCCAlgorithm3DES`),
  `kCCKeySizeDES` = 8, `kCCBlockSizeDES` = 8, passed to `CCCrypt`, `CCCryptorCreate`, `CCCryptorCreateWithMode`.

## Compile checks

| Sample | Checked how |
|---|---|
| `openssl/des_evp.cpp`, `openssl/des_lowlevel.cpp`, `openssl/not_des.cpp` | `c++ -std=c++20 -fsyntax-only -Wno-deprecated-declarations` against Homebrew OpenSSL 3.5.2: clean |
| `openssl/des_boringssl.cpp` | same, against a sparse clone of BoringSSL `include/` (main, 2026-12-25): clean |
| `cryptopp/*.cpp` | same, against a Crypto++ 8.9.0 master clone (headers only): clean |
| `mbedtls/*.cpp` | same, against Mbed TLS 3.6.8 `include/`: clean |
| `botan/*.cpp` | **not compiled** (Botan needs a configured `build.h`); checked against upstream `block_cipher.cpp`, `cipher_mode.cpp`, `mac.cpp`, `filters.h`, `ffi.h` (master) and `des.h`/`desx.h`/`block_cipher.cpp`/`mac.cpp` (release-2) |
| `windows/*.cpp` | **not compiled** (no Windows SDK); symbols checked against learn.microsoft.com and mingw-w64 master `bcrypt.h`, `ncrypt.h`, `wincrypt.h` |

Header clones used for checking live only in the session scratchpad; nothing was installed.

## Sources

- OpenSSL: local `/opt/homebrew/opt/openssl@3/include/openssl/{des,evp,obj_mac,pkcs12}.h`, `openssl list -cipher-algorithms`;
  https://docs.openssl.org/3.5/man3/EVP_des_cbc/ ; https://docs.openssl.org/3.5/man7/OSSL_PROVIDER-legacy/
- BoringSSL: https://github.com/google/boringssl/blob/main/include/openssl/des.h ,
  https://github.com/google/boringssl/blob/main/include/openssl/cipher.h ,
  https://github.com/google/boringssl/blob/main/crypto/cipher/get_cipher.cc
- Crypto++: https://github.com/weidai11/cryptopp/blob/master/des.h , https://www.cryptopp.com/wiki/TripleDES
- Botan: https://github.com/randombit/botan/blob/master/src/lib/block/block_cipher.cpp ,
  https://github.com/randombit/botan/blob/master/src/lib/modes/cipher_mode.cpp ,
  https://github.com/randombit/botan/blob/master/src/lib/mac/mac.cpp ,
  https://github.com/randombit/botan/blob/master/src/lib/filters/filters.h ,
  https://github.com/randombit/botan/blob/master/src/lib/ffi/ffi.h ,
  https://github.com/randombit/botan/blob/release-2/src/lib/block/des/des.h ,
  https://github.com/randombit/botan/blob/release-2/src/lib/block/des/desx.h ,
  https://github.com/randombit/botan/blob/release-2/src/lib/block/block_cipher.cpp
- Mbed TLS: https://github.com/Mbed-TLS/mbedtls/blob/mbedtls-3.6/include/mbedtls/des.h ,
  https://github.com/Mbed-TLS/mbedtls/blob/mbedtls-3.6/include/mbedtls/cipher.h ,
  https://github.com/Mbed-TLS/mbedtls/blob/mbedtls-3.6/library/cipher_wrap.c ,
  https://github.com/Mbed-TLS/mbedtls/blob/mbedtls-3.6/library/cipher.c ,
  https://github.com/Mbed-TLS/TF-PSA-Crypto/blob/main/docs/1.0-migration-guide.md
- Windows: https://learn.microsoft.com/en-us/windows/win32/seccng/cng-algorithm-identifiers ,
  https://learn.microsoft.com/en-us/windows/win32/seccng/cng-algorithm-pseudo-handles ,
  https://learn.microsoft.com/en-us/windows/win32/seccrypto/alg-id ,
  https://github.com/mingw-w64/mingw-w64/tree/master/mingw-w64-headers/include (`bcrypt.h`, `ncrypt.h`, `wincrypt.h`)
- wolfSSL: https://github.com/wolfSSL/wolfssl/blob/master/wolfssl/wolfcrypt/des3.h
- Apple: https://github.com/apple-oss-distributions/CommonCrypto/blob/main/include/CommonCryptor.h
- libgcrypt / Nettle: local `/opt/homebrew/include/gcrypt.h` (1.12.2), `/opt/homebrew/include/nettle/des.h` (4.0)
- LIM parity: `src/Lim.Common/Resources/FrameworkUsagesExtractors/{Java,Go,Node,Dotnet,Python.PyCrypto}*DesCryptographyAlgorithm.json`
