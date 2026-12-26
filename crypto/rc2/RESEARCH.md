# RC2 (ARC2, RFC 2268, incl. RC2-40/64/128) from C++ - detection research

## Summary

RC2 ("Rivest Cipher 2", published as "ARC2"/"alleged RC2" and later as RFC 2268) is a 64-bit-block cipher with a
variable key of 1..128 bytes **plus a separate "effective key bits" parameter (1..1024)** that caps the strength of
the expanded key. The export-grade names RC2-40 / RC2-64 / RC2-128 refer to the effective bits, not always to the
key length. RC2 is broken for practical purposes (40-bit variants brute-forceable) and today survives almost only in
legacy containers: **PKCS#12 / PFX files** (OpenSSL 1.1.1 and Windows encrypted cert bags with
`pbeWithSHA1And40BitRC2-CBC` by default), **S/MIME / PKCS#7 enveloped data** (RC2-40/128 CBC), and PKCS#8 PBES1
(`pbeWithMD5AndRC2-CBC`). LIM label: `"algorithm": "RC2"`.

Parity notes from the other-language configs (`*.Rc2CryptographyAlgorithm.json`,
`Python.PyCryptoRc2CryptographyAlgorithm.json`): Java/Kotlin/Scala match `Cipher/KeyGenerator/AlgorithmParameters
.getInstance("RC2")` (`CryptoRecipe` parsing for mode/padding), Node matches `createCipher(iv)` / `createDecipher(iv)`
names with `^(rc2)(?:-(?:40|64|128|40-cbc|64-cbc|cbc|cfb|ecb|ofb))?$` (plus an upper-case twin) and node-forge
`rc2.*`, Python matches `Crypto(dome).Cipher.ARC2` imports and `ARC2.new`, .NET matches `RC2.Create`. **None sets a
static `KeyLength`**; none covers PKCS#12/PBE identifiers. Go and Rust have no RC2 config.

Main traps: **RC4** (same "RC"+digit prefix, sits next to RC2 in every library: `EVP_rc4`, `CALG_RC4`,
`kCCAlgorithmRC4`, `BCRYPT_RC4_ALGORITHM`, `GCRY_CIPHER_ARCFOUR`, Nettle `arcfour` vs `arctwo`, PKCS#12
`...RC4` PBE ids), **RC5/RC6** (`EVP_rc5_32_12_16_*`, `CryptoPP::RC5/RC6`, `CALG_RC5`, `CKM_RC5_*`), release-candidate
strings (`"1.0.0-rc2"`), and `GCRY_MD_CRC24_RFC2440` (shares `RFC2` with `RFC2268`).

## Libraries chosen

| Library | Version checked | Header(s) | Why chosen |
|---|---|---|---|
| OpenSSL 3.x (+ LibreSSL, BoringSSL deltas) | 3.5.2 local (Homebrew); LibreSSL openbsd master (2025-06 `rc2.h`); BoringSSL main (local clone + `get_cipher.cc`) | `openssl/evp.h`, `openssl/rc2.h`, `openssl/obj_mac.h`, `openssl/pkcs12.h`, `openssl/pkcs7.h`, `openssl/core_names.h`; BoringSSL `openssl/cipher.h`, `openssl/nid.h` | The default C/C++ crypto library; the main producer/consumer of RC2 PKCS#12 and S/MIME; both EVP and the deprecated `RC2_*` API are in real code |
| Windows CryptoAPI + CNG | Windows SDK per learn.microsoft.com (2024-2026 pages); spellings cross-checked in mingw-w64 master `wincrypt.h`, `bcrypt.h`, `ncrypt.h` | `wincrypt.h`, `bcrypt.h`, `ncrypt.h` | `CALG_RC2` is the classic RC2 source in legacy Windows C++ (CryptoAPI sessions, `CryptEncryptMessage` S/MIME, PFX); CNG still ships `BCRYPT_RC2_ALGORITHM` |
| Crypto++ | 8.9.0 (`CRYPTOPP_VERSION 890`, master clone) | `cryptopp/rc2.h`, `cryptopp/modes.h`, `cryptopp/cbcmac.h`, `cryptopp/cmac.h` (Debian/Ubuntu also `crypto++/...`) | The most used pure-C++ crypto library; RC2 is a class used through mode templates |
| Apple CommonCrypto | macOS SDK in CommandLineTools (local, 2026) | `CommonCrypto/CommonCryptor.h` | The way Objective-C++/C++ code on Apple platforms gets RC2 (`kCCAlgorithmRC2`) |
| libgcrypt | 1.12.2 local (Homebrew) + master `cipher/rfc2268.c`, `cipher/cipher.c`, `cipher/mac-cmac.c` | `gcrypt.h` | GnuPG ecosystem library packaged by every distro; names RC2 "RFC2268" |

Also sampled (all compile-checked locally) in `other/`, because the headers were on this machine: **Nettle** 4.0
(`arctwo`), **GnuTLS** 3.8 (RC2-40 only), **NSS / PKCS#11** constants. Facts only, no samples:
wolfSSL native, Botan (removed), Poco, mbedTLS / libsodium / Qt (none) - see [Other implementations](#other-implementations).

## Per-library detection facts

### OpenSSL 3.x - EVP (current API)

- Include: `openssl/evp` (getters, fetch, by-name, `EVP_CTRL_SET_RC2_KEY_BITS`); `openssl/objects` / `openssl/obj_mac`
  for `SN_`/`LN_`/`NID_` macros; `openssl/core_names` for `OSSL_CIPHER_PARAM_RC2_KEYBITS`; `openssl/pkcs12`,
  `openssl/pkcs7`, `openssl/pem` for the container APIs. RC2 lives in the **legacy provider** in OpenSSL 3, so RC2 code
  often also calls `OSSL_PROVIDER_load(NULL, "legacy")` - algorithm-agnostic, do not match.
- Feature guard: all RC2 declarations are under `#ifndef OPENSSL_NO_RC2` (enabled in default builds).
- **Named by symbol** (getters, `const EVP_CIPHER *f(void)`, not deprecated):

  | Getter | Mode | Key / effective bits |
  |---|---|---|
  | `EVP_rc2_ecb` | ECB | 128 / 128 |
  | `EVP_rc2_cbc` | CBC | 128 / 128 |
  | `EVP_rc2_40_cbc` | CBC | 40 / 40 (5-byte key) |
  | `EVP_rc2_64_cbc` | CBC | 64 / 64 (8-byte key) |
  | `EVP_rc2_cfb64` and macro `EVP_rc2_cfb` (`#define EVP_rc2_cfb EVP_rc2_cfb64`) | CFB (64-bit) | 128 / 128 |
  | `EVP_rc2_ofb` | OFB | 128 / 128 |

  Getters are passed to `EVP_EncryptInit_ex`, `EVP_CipherInit_ex(2)`, `PKCS7_encrypt` (classic S/MIME:
  `EVP_rc2_40_cbc()`), `PEM_write_bio_PKCS8PrivateKey`, `PEM_write_bio_PrivateKey`, `PKCS8_encrypt` (cipher arg),
  `SMIME`/`CMS_encrypt`. C++ shapes: `auto c = EVP_rc2_cbc();`, member initializer, function pointer `&EVP_rc2_cbc`
  of type `const EVP_CIPHER *(*)()`, `#define` alias, `std::unique_ptr` around `EVP_CIPHER_CTX`.
- **Named by string** (`EVP_CIPHER_fetch(libctx, name, propq)` - name is argument index 1;
  `EVP_get_cipherbyname(name)` - index 0): **case-insensitive**. Names accepted by OpenSSL 3.5.2
  (`openssl list -cipher-algorithms`, legacy provider):

  | Name(s) | Meaning |
  |---|---|
  | `RC2-CBC`, `RC2`, `RC2-128`, `1.2.840.113549.3.2` | RC2 CBC, 128 bits |
  | `RC2-40-CBC`, `RC2-40` | RC2 CBC, 40 effective bits |
  | `RC2-64-CBC`, `RC2-64` | RC2 CBC, 64 effective bits |
  | `RC2-ECB` | ECB |
  | `RC2-CFB` | CFB64 |
  | `RC2-OFB` | OFB |

  Macros that expand to these strings: `SN_rc2_cbc` "RC2-CBC", `LN_rc2_cbc` "rc2-cbc", `SN_rc2_ecb`/`LN_rc2_ecb`,
  `SN_rc2_cfb64` "RC2-CFB"/`LN_rc2_cfb64` "rc2-cfb", `SN_rc2_ofb64` "RC2-OFB"/`LN_rc2_ofb64` "rc2-ofb",
  `SN_rc2_40_cbc` "RC2-40-CBC"/`LN_rc2_40_cbc`, `SN_rc2_64_cbc` "RC2-64-CBC"/`LN_rc2_64_cbc`.
  Regex for both lookups: `^(?i)(RC2(-(40|64|128))?(-(CBC|ECB|CFB|OFB))?|1\.2\.840\.113549\.3\.2)$` (this also
  admits a few combinations OpenSSL rejects, e.g. `RC2-40-ECB`; harmless). Same strings appear in
  `Poco::Crypto::CipherKey("rc2-cbc", ...)` and in command lines (`openssl pkcs12 -certpbe PBE-SHA1-RC2-40`).
- **Named by NID** (`EVP_get_cipherbynid`, `OBJ_nid2sn`): `NID_rc2_cbc` (37), `NID_rc2_ecb` (38), `NID_rc2_cfb64` (39),
  `NID_rc2_ofb64` (40), `NID_rc2_40_cbc` (98), `NID_rc2_64_cbc` (166).
- **PBE identifiers** (the most common RC2 use in practice) - NIDs passed to `PKCS12_create` (`nid_key`, `nid_cert` =
  arguments 5 and 6), `PKCS8_encrypt` / `PKCS8_encrypt_ex` (argument 0), `PKCS12_pack_p7encdata`,
  `PKCS12_add_safe`, `PKCS5_pbe_set`, `EVP_PBE_CipherInit`:

  | NID | SN string | Meaning |
  |---|---|---|
  | `NID_pbe_WithSHA1And40BitRC2_CBC` (149) | `PBE-SHA1-RC2-40` | PKCS#12 PBE, 40-bit RC2 (OpenSSL 1.1.1 default for cert bags) |
  | `NID_pbe_WithSHA1And128BitRC2_CBC` (148) | `PBE-SHA1-RC2-128` | PKCS#12 PBE, 128-bit RC2 |
  | `NID_pbeWithMD2AndRC2_CBC` (168) | `PBE-MD2-RC2-64` | PKCS#5 v1.5 PBES1, 64-bit RC2 |
  | `NID_pbeWithMD5AndRC2_CBC` (169) | `PBE-MD5-RC2-64` | PKCS#5 v1.5 PBES1, 64-bit RC2 |
  | `NID_pbeWithSHA1AndRC2_CBC` (68) | `PBE-SHA1-RC2-64` | PKCS#5 v1.5 PBES1, 64-bit RC2 |
  | `NID_id_smime_alg_RC2wrap` (244), `NID_id_smime_alg_CMSRC2wrap` (247), `NID_id_smime_alg_ESDHwithRC2` (242) | `id-smime-alg-*RC2*` | CMS key wrap / ESDH with RC2 (rare) |

  `PKCS12_create(..., 0, 0, ...)` (default PBE) is RC2-40 on OpenSSL <= 1.1.1 and AES-256-CBC/PBKDF2 on 3.x - not
  statically detectable, do not try.
- **Effective key bits / key length** (property carriers, not detections by themselves):
  `EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_SET_RC2_KEY_BITS, bits, NULL)` (argument 2 = effective bits;
  `EVP_CTRL_GET_RC2_KEY_BITS` reads it); OpenSSL 3 param `OSSL_CIPHER_PARAM_RC2_KEYBITS` (`"keybits"`, `size_t`) in an
  `OSSL_PARAM` array to `EVP_EncryptInit_ex2` / `EVP_CIPHER_CTX_set_params`; `EVP_CIPHER_CTX_set_key_length(ctx, n)`
  (bytes). `EVP_CTRL_SET_RC2_KEY_BITS` and `OSSL_CIPHER_PARAM_RC2_KEYBITS` only apply to RC2, so matching them as
  RC2 is safe if wanted, but the getter/fetch on the same context already reports the usage.

### OpenSSL / LibreSSL - low-level `openssl/rc2.h` (deprecated in OpenSSL 3.0, still in old code)

- Include `openssl/rc2`. All functions `OSSL_DEPRECATEDIN_3_0` in OpenSSL 3.x; **not** deprecated in LibreSSL.
  BoringSSL has **no** `rc2.h`.
- Functions (all name RC2 in the symbol): `RC2_set_key(RC2_KEY *key, int len, const unsigned char *data, int bits)`
  (argument 3 = effective bits; `len` = key bytes), `RC2_ecb_encrypt`, `RC2_encrypt`, `RC2_decrypt`,
  `RC2_cbc_encrypt`, `RC2_cfb64_encrypt`, `RC2_ofb64_encrypt`. Mode is in the function name.
- Type `RC2_KEY` (`struct rc2_key_st`), constants `RC2_BLOCK` (8), `RC2_KEY_LENGTH` (16), `RC2_ENCRYPT`,
  `RC2_DECRYPT`, typedef `RC2_INT` - constants alone are not usages.

### LibreSSL deltas

- Same getters (`EVP_rc2_ecb/cbc/40_cbc/64_cbc/cfb64/ofb`, macro `EVP_rc2_cfb`) and same low-level API.
- Name table (`evp_names.c`): `RC2`, `RC2-40-CBC`, `RC2-64-CBC`, `RC2-CBC`, `RC2-CFB`, `RC2-ECB`, `RC2-OFB` and
  lower-case `rc2`, `rc2-40-cbc`, `rc2-64-cbc`, `rc2-cbc`, `rc2-cfb`, `rc2-ecb`, `rc2-ofb`. **No `RC2-40` / `RC2-64` /
  `RC2-128` short aliases and no `EVP_CIPHER_fetch`.** The OpenSSL regex above is a superset - fine.

### BoringSSL deltas

- Header `openssl/cipher.h` (not `evp.h`, though `evp.h` includes it). Only **two** getters: `EVP_rc2_cbc` and
  `EVP_rc2_40_cbc` (both "decrepit", kept for PKCS#12). No ECB/CFB/OFB/64-bit getters, no `rc2.h`, no
  `EVP_CIPHER_fetch`.
- `EVP_get_cipherbyname`: case-insensitive (`OPENSSL_strcasecmp`), the only RC2 entry is `"rc2-cbc"`.
  `EVP_get_cipherbynid(NID_rc2_cbc)` works. `EVP_CTRL_SET_RC2_KEY_BITS` exists. NIDs/SNs in `openssl/nid.h` are the
  same as OpenSSL (`NID_pbe_WithSHA1And40BitRC2_CBC`, ...).

### Crypto++ 8.9

- Include `cryptopp/rc2` (Debian/Ubuntu: `crypto++/rc2`), namespace `CryptoPP`. Since Crypto++ 3.0.
- **Named by symbol**: `CryptoPP::RC2` (class, `BlockCipherDocumentation`), nested `RC2::Encryption`,
  `RC2::Decryption`; typedefs `CryptoPP::RC2Encryption`, `CryptoPP::RC2Decryption`; info struct `RC2_Info`
  (`StaticAlgorithmName()` = `"RC2"`, `VariableKeyLength<16, 1, 128>`, `DEFAULT_EFFECTIVE_KEYLENGTH` = 1024,
  `MAX_EFFECTIVE_KEYLENGTH` = 1024).
- Constructors: `Encryption(const byte *key, size_t keyLen = 16)` and
  `Encryption(const byte *key, size_t keyLen, int effectiveKeyLen)` - **third argument = effective bits** (same for
  `Decryption`). Default effective length is **1024 bits**, not keyLen*8 (Crypto++ differs from OpenSSL here).
- Modes via templates: `CryptoPP::ECB_Mode<RC2>`, `CBC_Mode<RC2>`, `CFB_Mode<RC2>`, `OFB_Mode<RC2>`,
  `CTR_Mode<RC2>`, `CBC_CTS_Mode<RC2>` with `::Encryption` / `::Decryption`; external-cipher form
  `CBC_Mode_ExternalCipher::Encryption(rc2Enc, iv)` where `rc2Enc` is an `RC2::Encryption`. MACs: `CBC_MAC<RC2>`,
  `CMAC<RC2>`. Mode = template name; RC2 = template argument.
- Effective bits through parameters: `MakeParameters(Name::EffectiveKeyLength(), 64)` or
  `MakeParameters("EffectiveKeyLength", 64)` passed to `SetKey(key, len, params)` (`argnames.h`:
  `CRYPTOPP_DEFINE_NAME_STRING(EffectiveKeyLength)`).
- C++ shapes in the sample: `using Rc2Cbc = CBC_Mode<RC2>;`, `auto enc = RC2::Encryption(...)`,
  `std::unique_ptr<BlockCipher>(new RC2::Encryption(...))`, `using namespace CryptoPP;` with unqualified `RC2`.
- Traps: `CryptoPP::RC5`, `CryptoPP::RC6` (`rc5.h`, `rc6.h`, same `RC5Encryption`/`RC6Encryption` typedef shape),
  `CryptoPP::Weak::ARC4` / `MARC4` (`arc4.h`, namespace `Weak1`/`Weak`).

### Windows CryptoAPI (`wincrypt.h`, deprecated) and CNG (`bcrypt.h`, `ncrypt.h`)

- **CryptoAPI**, all by constant (named by symbol, passed as an argument or assigned to a struct field):
  - `CALG_RC2` (`ALG_CLASS_DATA_ENCRYPT|ALG_TYPE_BLOCK|ALG_SID_RC2`; `ALG_SID_RC2` = 2) - argument index 1 of
    `CryptGenKey` and `CryptDeriveKey`; field `BLOBHEADER::aiKeyAlg` for `CryptImportKey`; return of
    `CertOIDToAlgId`. Key length in bits is in the **upper 16 bits of `dwFlags`** (`(128 << 16) | CRYPT_EXPORTABLE`,
    `0x00280000` = 40).
  - `KP_EFFECTIVE_KEYLEN` (19) in `CryptSetKeyParam` / `CryptGetKeyParam`: RC2-only effective bits; docs: Base provider
    max 40, Enhanced provider 1..1024 and still defaults to **40** for backward compatibility unless set.
  - OIDs: `szOID_RSA_RC2CBC` = `"1.2.840.113549.3.2"` (S/MIME content encryption, e.g.
    `CRYPT_ENCRYPT_MESSAGE_PARA::ContentEncryptionAlgorithm.pszObjId` for `CryptEncryptMessage`, `CryptMsgOpenToEncode`);
    `szOID_PKCS_12_pbeWithSHA1And40BitRC2` = `"1.2.840.113549.1.12.1.6"`, `szOID_PKCS_12_pbeWithSHA1And128BitRC2` =
    `"1.2.840.113549.1.12.1.5"`; `szOID_RSA_SMIMEalgCMSRC2wrap` = `"1.2.840.113549.1.9.16.3.7"`.
  - RC2 parameter structs/constants: `CMSG_RC2_AUX_INFO` (`dwBitLen` = effective bits, set as
    `pvEncryptionAuxInfo`), `CRYPT_RC2_CBC_PARAMETERS` with `dwVersion` = `CRYPT_RC2_40BIT_VERSION` (160) /
    `CRYPT_RC2_56BIT_VERSION` (52) / `CRYPT_RC2_64BIT_VERSION` (120) / `CRYPT_RC2_128BIT_VERSION` (58), encoded with
    struct type `PKCS_RC2_CBC_PARAMETERS` (41).
  - `PFXExportCertStoreEx` uses RC2-40 for cert bags on older Windows by default - not statically visible.
- **CNG**: `BCRYPT_RC2_ALGORITHM` = `L"RC2"` (argument index 1 of `BCryptOpenAlgorithmProvider`; literal `L"RC2"` also
  common), `NCRYPT_RC2_ALGORITHM` (= `BCRYPT_RC2_ALGORITHM`), `NCRYPT_RC2_ALGORITHM_GROUP`. Pseudo-handles (Windows
  10+): `BCRYPT_RC2_CBC_ALG_HANDLE`, `BCRYPT_RC2_ECB_ALG_HANDLE`, `BCRYPT_RC2_CFB_ALG_HANDLE` (typically argument 0 of
  `BCryptGenerateSymmetricKey`). Mode default CBC; changed with `BCryptSetProperty(h, BCRYPT_CHAINING_MODE,
  BCRYPT_CHAIN_MODE_ECB|CFB|CBC, ...)`. Effective bits: `BCryptSetProperty(h, BCRYPT_EFFECTIVE_KEY_LENGTH /
  L"EffectiveKeyLength", &dword, ...)` - RC2-only property.
- Traps: `CALG_RC4`, `CALG_RC5`, `BCRYPT_RC4_ALGORITHM` / `L"RC4"` / `BCRYPT_RC4_ALG_HANDLE`, `szOID_RSA_RC4`
  (`1.2.840.113549.3.4`, same `.3.` arc), `szOID_RSA_RC5_CBCPad`, `szOID_PKCS_12_pbeWithSHA1And128BitRC4`.

### Apple CommonCrypto

- Include `CommonCrypto/CommonCryptor`. Named by the enumerator `kCCAlgorithmRC2` (anonymous enum, value 5,
  `typedef uint32_t CCAlgorithm`) passed as argument index 1 of `CCCrypt` and `CCCryptorCreate`, argument index 2 of
  `CCCryptorCreateWithMode` (index 1 there is the `CCMode`: `kCCModeECB/CBC/CFB/OFB/CFB8/CTR`).
- Mode: `CCCrypt` / `CCCryptorCreate` default to CBC; `kCCOptionECBMode` in the options argument means ECB;
  `kCCOptionPKCS7Padding` = PKCS#7 padding. Key length = `keyLength` argument (bytes); **no effective-bits control**.
- Size constants: `kCCBlockSizeRC2` (8), `kCCKeySizeMinRC2` (1), `kCCKeySizeMaxRC2` (128 bytes).
- Traps: `kCCAlgorithmRC4` (enumerator right before RC2), `kCCModeRC4`, `kCCKeySizeMinRC4`/`MaxRC4`.

### libgcrypt 1.12

- Include `gcrypt`. Named by enum constants `GCRY_CIPHER_RFC2268_40` (307) and `GCRY_CIPHER_RFC2268_128` (308) -
  argument index 1 of `gcry_cipher_open(&h, algo, mode, flags)`; mode at index 2 (`GCRY_CIPHER_MODE_ECB/CBC/CFB/
  CFB8/OFB/CTR`). The 40/128 is the effective-bits **label**; the code actually derives effective bits from the key
  length passed to `gcry_cipher_setkey` (5..128 bytes).
- By name: `gcry_cipher_map_name(name)`, **case-insensitive** (`stricmp`), names `"RFC2268_40"`, `"RFC2268_128"`
  (no aliases). By OID through the same function (prefix `oid.`/`OID.` optional): `"1.2.840.113549.1.12.1.6"` ->
  RFC2268_40, `"1.2.840.113549.1.12.1.5"` -> RFC2268_128. The plain rc2-cbc OID `1.2.840.113549.3.2` is commented out
  in `rfc2268.c` (returns 0).
- MAC: `GCRY_MAC_CMAC_RFC2268` (209), name `"CMAC_RFC2268"` (`gcry_mac_open`, `gcry_mac_map_name`), uses RC2-128.
- Traps: `GCRY_CIPHER_ARCFOUR` / `"ARCFOUR"` (RC4), `GCRY_MD_CRC24_RFC2440` (anchored match on `RFC2268` avoids it).

## False-positive traps (summary)

1. RC4 everywhere: `EVP_rc4*`, `NID_rc4`, `"RC4"`, `NID_pbe_WithSHA1And(128|40)BitRC4`, `RC4_set_key`, `CALG_RC4`,
   `BCRYPT_RC4_*`, `kCCAlgorithmRC4`, `GCRY_CIPHER_ARCFOUR`, Nettle `arcfour_*`, GnuTLS `GNUTLS_CIPHER_ARCFOUR_*`,
   `CKM_RC4`, `CryptoPP::Weak::ARC4`. Any regex must use `RC2`/`rc2`/`arctwo`/`RFC2268` literally - never `RC\d`.
2. RC5/RC6: `EVP_rc5_32_12_16_*` (`OPENSSL_NO_RC5` in default OpenSSL builds but still in source), `RC5_32_set_key`,
   `CryptoPP::RC5/RC6`, `CALG_RC5`, `CKM_RC5_*`, `SEC_OID_RC5_CBC_PAD`, `szOID_RSA_RC5_CBCPad`.
3. Substrings: `rc2` inside identifiers (`crc2_update`, a variable named `rc2`), version strings `"1.2.0-rc2"`,
   `RFC2440` vs `RFC2268`, `L"RC2_LOG_LEVEL"`-style strings. Anchor string regexes (`^...$`) and match identifiers
   exactly.
4. Effective-bits carriers without an algorithm (`EVP_CTRL_SET_RC2_KEY_BITS`, `KP_EFFECTIVE_KEYLEN`,
   `BCRYPT_EFFECTIVE_KEY_LENGTH`, `OSSL_CIPHER_PARAM_RC2_KEYBITS`) are RC2-only but redundant with the main usage;
   use them for `KeyLength`, or as standalone RC2 hits only if property extraction is impossible.
5. TLS cipher-suite ids (`TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5`, NSS `SSL_CK_RC2_128_CBC_WITH_MD5`) describe TLS
   configuration, not a cipher call - leave them to TLS detection.
6. Algorithm-agnostic plumbing: `OSSL_PROVIDER_load(..., "legacy")`, `EVP_CIPHER_CTX_*`, `CryptEncrypt`,
   `BCryptEncrypt`, `CCCryptorUpdate`, `gcry_cipher_setkey`.

## Suggested detection rules (LIM config terms, a sketch - not a config file)

Common: `"Language": "CPlusPlus"`, `"Types": ["EncryptionAlgorithm"]`, `"AdditionalProperties": {"algorithm": "RC2"}`.
No static `KeyLength` in `AdditionalProperties` (parity with other languages; RC2's strength depends on the effective
bits). If per-method static properties are possible, add `KeyLength` 40/64/128 for the explicit-size entries listed
below. No `Imports`-only entries (RC2 headers are also pulled in transitively, e.g. `openssl/evp.h` declares RC2
and RC4 together).

**OpenSSL / LibreSSL / BoringSSL**
- `Methods` Import `openssl/evp` (BoringSSL also `openssl/cipher`): `EVP_rc2_ecb`, `EVP_rc2_cbc`, `EVP_rc2_40_cbc`
  (KeyLength 40), `EVP_rc2_64_cbc` (KeyLength 64), `EVP_rc2_cfb64`, `EVP_rc2_cfb` (macro), `EVP_rc2_ofb`. Mode from the
  name suffix. Must also fire when the getter is only referenced (`&EVP_rc2_cbc`) - stretch.
- `Methods` Import `openssl/rc2`: `RC2_set_key` (KeyLength = argument 3 if numeric), `RC2_ecb_encrypt`,
  `RC2_cbc_encrypt`, `RC2_cfb64_encrypt`, `RC2_ofb64_encrypt`, `RC2_encrypt`, `RC2_decrypt`.
- `MethodsWithArguments` Import `openssl/evp`, `ArgumentParsing: Regexp`: `EVP_CIPHER_fetch` (argument index 1) and
  `EVP_get_cipherbyname` (index 0), pattern `^(?i)(RC2(-(40|64|128))?(-(CBC|ECB|CFB|OFB))?|1\.2\.840\.113549\.3\.2)$`
  (split into lower/upper twins like the Node config if LIM regexes are case-sensitive); KeyLength = the 40/64/128
  group, Mode = the mode group (default CBC). Also accept the unexpanded tokens `^(SN|LN)_rc2_(cbc|ecb|cfb64|ofb64|40_cbc|64_cbc)$`.
- `MethodsWithArguments`: `EVP_get_cipherbynid` argument `^NID_rc2_(cbc|ecb|cfb64|ofb64|40_cbc|64_cbc)$`;
  `PKCS12_create` (argument index 5 or 6), `PKCS8_encrypt` / `PKCS8_encrypt_ex` (index 0), `PKCS5_pbe_set`
  (index 0), `PKCS12_pack_p7encdata` (index 0) with
  `^NID_(pbe_WithSHA1And(40|128)BitRC2_CBC|pbeWith(MD2|MD5|SHA1)AndRC2_CBC)$` (KeyLength 40/128 from the name, 64 for
  PBES1).

**Crypto++**
- `Methods` Import `cryptopp/rc2` (and `crypto++/rc2`): Class `RC2` (exact; namespace `CryptoPP`) with members
  `Encryption`, `Decryption`; names `RC2Encryption`, `RC2Decryption`. KeyLength = 3rd constructor argument when
  present.
- Template argument `RC2` in `CryptoPP::(ECB|CBC|CFB|OFB|CTR|CBC_CTS)_Mode<...>`, `CBC_MAC<...>`, `CMAC<...>` - needs
  the extractor to record template arguments (same requirement as the DES/AES Crypto++ rules). Mode = template name.
  Must not fire for `RC5`, `RC6`, `ARC4`, `MARC4`.

**Windows**
- `MethodsWithArguments` Import `wincrypt`: `CryptGenKey`, `CryptDeriveKey` (argument index 1) `^CALG_RC2$`;
  `CertOIDToAlgId` / any call argument `^(szOID_RSA_RC2CBC|szOID_PKCS_12_pbeWithSHA1And(40|128)BitRC2)$`. Field
  assignments (`aiKeyAlg = CALG_RC2`, `pszObjId = szOID_RSA_RC2CBC`) are not calls - stretch.
- `MethodsWithArguments` Import `bcrypt`: `BCryptOpenAlgorithmProvider` (index 1)
  `^(BCRYPT_RC2_ALGORITHM|NCRYPT_RC2_ALGORITHM|L"RC2")$` (or `^RC2$` if LIM resolves `L"..."`);
  `BCryptGenerateSymmetricKey` (index 0) `^BCRYPT_RC2_(CBC|ECB|CFB)_ALG_HANDLE$`.

**CommonCrypto**
- `MethodsWithArguments` Import `CommonCrypto/CommonCryptor`: `CCCrypt` and `CCCryptorCreate` (argument index 1),
  `CCCryptorCreateWithMode` (index 2), argument `^kCCAlgorithmRC2$`. Mode: `kCCOptionECBMode` in the options
  argument -> ECB, otherwise CBC; for `CCCryptorCreateWithMode` the `kCCMode*` at index 1.

**libgcrypt**
- `MethodsWithArguments` Import `gcrypt`: `gcry_cipher_open` (index 1) `^GCRY_CIPHER_RFC2268_(40|128)$` (KeyLength from
  the suffix, Mode from index 2 `GCRY_CIPHER_MODE_(\w+)`); `gcry_cipher_map_name` (index 0)
  `^(?i)(RFC2268_(40|128)|(oid\.)?1\.2\.840\.113549\.1\.12\.1\.[56])$`; `gcry_mac_open` (index 1)
  `^GCRY_MAC_CMAC_RFC2268$`; `gcry_mac_map_name` (index 0) `^(?i)CMAC_RFC2268$`.

**Optional (other/ samples)**
- Nettle `Methods` Import `nettle/arctwo`: `arctwo_set_key`, `arctwo_set_key_ekb` (KeyLength = argument 3),
  `arctwo40_set_key`, `arctwo64_set_key`, `arctwo128_set_key`, `arctwo_set_key_gutmann`, `arctwo128_set_key_gutmann`,
  `arctwo_encrypt`, `arctwo_decrypt` (each also with the `nettle_` prefix the macros expand to); meta objects
  `nettle_arctwo40|64|128|_gutmann128` (Import `nettle/nettle-meta`) are references, not calls - stretch.
- GnuTLS Import `gnutls/crypto`: `gnutls_cipher_init` (index 1) `^GNUTLS_CIPHER_RC2_40_CBC$`;
  `gnutls_cipher_get_id` (index 0) `^(?i)RC2-40$`; PBE flags `^GNUTLS_(PKCS_PKCS12|PKCS_USE_PKCS12|PKCS8_USE_PKCS12)_RC2_40$`
  as argument of `gnutls_x509_privkey_export_pkcs8` (index 3) / `gnutls_pkcs12_bag_encrypt` (index 2).
- PKCS#11 / NSS: argument or `CK_MECHANISM.mechanism` value `^CKM_(RC2_(KEY_GEN|ECB|CBC|CBC_PAD|MAC|MAC_GENERAL)|PBE_SHA1_RC2_(40|128)_CBC|NSS_PBE_SHA1_(40|128)_BIT_RC2_CBC)$`,
  `CKK_RC2`, NSS `SEC_OID_RC2_CBC`, `SEC_OID_PKCS12_(V2_)?PBE_WITH_SHA1_AND_(40|128)_BIT_RC2_CBC` (common args:
  `PK11_KeyGen` / `PK11_CreateContextBySymKey` (mechanism at index 1 / 0), `SEC_PKCS7CreateEncryptedData` (SECOidTag at
  index 0), `SEC_PKCS12AddKeyForCert`). Lower priority.

## Other implementations

Facts only, no samples:
- **wolfSSL native** (`wolfssl/wolfcrypt/rc2`, only when built with `WC_RC2` / `--enable-rc2`): type `Rc2`,
  `wc_Rc2SetKey(Rc2*, const byte* key, word32 length, const byte* iv, word32 bits)` (last argument = effective bits),
  `wc_Rc2SetIV`, `wc_Rc2EcbEncrypt`, `wc_Rc2EcbDecrypt`, `wc_Rc2CbcEncrypt`, `wc_Rc2CbcDecrypt`, `wc_Rc2Free`;
  `RC2_BLOCK_SIZE` = 8, `RC2_MAX_KEY_SIZE` = 128. Mainly used by wolfSSL's own PKCS#12/PKCS#7 code. Whether the
  OpenSSL compat layer exports `EVP_rc2_*` was not verified.
- **Botan**: RC2 (with MARS, RC5, RC6, SAFER, TEA, MD2, ...) was **removed in 1.11.32 (2016)**; Botan 2 and 3 have no
  RC2 cipher. Only the PKCS#11 wrapper enum mentions it (`Botan::PKCS11::MechanismType::Rc2Cbc` etc. = `CKM_RC2_*`,
  `KeyType::Rc2` = `CKK_RC2`). Botan 1.10 code (`botan/rc2.h`, class `Botan::RC2`, `get_cipher("RC2/CBC/PKCS7")`)
  is end-of-life since 2018.
- **Poco::Crypto**: wraps OpenSSL; RC2 appears only as an OpenSSL name string (`Poco::Crypto::CipherKey("rc2-cbc",
  ...)`, `"RC2-40-CBC"`), covered by the OpenSSL string regex if Poco's `CipherKey` constructor is added as a method.
- **Not implemented**: Mbed TLS (no RC2 cipher in 2.x-4.x; `mbedtls/oid.h` only defines the OID byte strings
  `MBEDTLS_OID_PKCS5_PBE_(MD5|SHA1)_RC2_CBC`, `MBEDTLS_OID_PKCS12_PBE_SHA1_RC2_(40|128)_CBC` - not a usage), libsodium,
  Qt (`QCryptographicHash` is hashes only), Abseil, Boost.

## Compile checks

| Sample | Checked how |
|---|---|
| `openssl/rc2_evp.cpp`, `openssl/rc2_lowlevel.cpp`, `openssl/not_rc2.cpp` | `c++ -std=c++20 -fsyntax-only -Wno-deprecated-declarations` against Homebrew OpenSSL 3.5.2: clean (the RC5 part of `not_rc2.cpp` is under `#ifndef OPENSSL_NO_RC5`, so it was skipped by the preprocessor) |
| `openssl/rc2_boringssl.cpp` | `-fsyntax-only` against BoringSSL main `include/` (local clone): clean |
| `cryptopp/*.cpp` | `-fsyntax-only` against Crypto++ 8.9.0 headers (local clone): clean |
| `commoncrypto/*.cpp` | `-fsyntax-only` against the local macOS SDK: clean |
| `libgcrypt/*.cpp` | `-fsyntax-only` against Homebrew libgcrypt 1.12.2: clean |
| `other/rc2_nettle.cpp`, `other/rc2_gnutls.cpp`, `other/rc2_nss_pkcs11.cpp` | `-fsyntax-only` against Homebrew Nettle 4.0, GnuTLS, NSS/NSPR headers: clean |
| `windows/*.cpp` | `clang++ -target x86_64-w64-mingw32 -fsyntax-only` against mingw-w64 master headers with **stub** `<vector>`/`<memory>`/`<cstring>` (no Windows libc++ on this machine): clean; Windows symbols therefore checked, std usage only loosely. Not compiled against the real Windows SDK |

LibreSSL samples were not written separately (same API as `rc2_evp.cpp` / `rc2_lowlevel.cpp` minus `EVP_CIPHER_fetch`
and the `RC2-40`/`RC2-64`/`RC2-128` aliases); checked against upstream `rc2.h`, `evp.h`, `evp_names.c` only.

## Sources

- OpenSSL 3.5.2 headers (local): `evp.h`, `rc2.h`, `obj_mac.h`, `core_names.h`, `pkcs12.h`, `pkcs7.h`;
  `openssl list -cipher-algorithms`; https://docs.openssl.org/3.5/man3/EVP_rc2_cbc/
- LibreSSL: https://github.com/libressl/openbsd/blob/master/src/lib/libcrypto/rc2/rc2.h,
  https://github.com/libressl/openbsd/blob/master/src/lib/libcrypto/evp/evp.h,
  https://github.com/libressl/openbsd/blob/master/src/lib/libcrypto/evp/evp_names.c
- BoringSSL: `include/openssl/cipher.h`, `include/openssl/nid.h` (local clone),
  https://github.com/google/boringssl/blob/main/crypto/cipher/get_cipher.cc
- Crypto++ 8.9.0 `rc2.h`, `rc2.cpp`, `argnames.h`, `rc5.h`, `rc6.h`, `arc4.h` (local clone); https://www.cryptopp.com/wiki/RC2
- Windows: https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-cryptsetkeyparam,
  https://learn.microsoft.com/en-us/windows/win32/seccng/cng-algorithm-identifiers,
  https://learn.microsoft.com/en-us/windows/win32/seccng/cng-property-identifiers; mingw-w64 master `wincrypt.h`,
  `bcrypt.h`, `ncrypt.h`
- Apple: macOS SDK `CommonCrypto/CommonCryptor.h` (local)
- libgcrypt: `gcrypt.h` 1.12.2 (local), https://github.com/gpg/libgcrypt/blob/master/cipher/rfc2268.c,
  https://github.com/gpg/libgcrypt/blob/master/cipher/cipher.c, https://github.com/gpg/libgcrypt/blob/master/cipher/mac-cmac.c
- Nettle 4.0 `arctwo.h`, `nettle-meta.h` (local); GnuTLS `gnutls.h`, `x509.h` (local),
  https://gitlab.com/gnutls/gnutls/-/blob/master/lib/algorithms/ciphers.c; NSS `pkcs11t.h`, `secoidt.h`, `ciferfam.h` (local)
- wolfSSL: https://github.com/wolfSSL/wolfssl/blob/master/wolfssl/wolfcrypt/rc2.h
- Botan: `doc/old_news.rst` (release-2 branch, Version 1.11.32 entry), `src/lib/prov/pkcs11/p11.h` (master)
- RFC 2268: https://www.rfc-editor.org/rfc/rfc2268
