# RC4 (ARC4 / ARCFOUR) from C++ - detection research

## Summary

RC4 is Rivest's 1987 byte-oriented stream cipher (variable key of 1-256 bytes, no IV, no mode). It is broken (biased
keystream, RFC 7465 bans it from TLS) and survives only for legacy interop. Libraries name it **RC4**, **ARC4**
("alleged RC4", Crypto++/mbedTLS/wolfSSL/Botan/Python) or **ARCFOUR** (libgcrypt/Nettle/Java). Variants in scope:
**RC4-40** (40-bit export key), **RC4-HMAC-MD5** (OpenSSL's stitched RC4 + HMAC-MD5 TLS cipher), and
**RC4-drop[n]** (Crypto++ `MARC4`, Botan `MARK-4` / `RC4(n)`). LIM label: `"algorithm": "RC4"`.

Parity with existing configs (`*Rc4CryptographyAlgorithm.json`, `Python.PyCryptoArc4CryptographyAlgorithm.json`):
Java matches `Cipher.getInstance("RC4"|"ARCFOUR")` and `KeyGenerator.getInstance("ARCFOUR")`; Node matches
`createCipher[iv]`/`createDecipher[iv]` with `^(rc4)(?:-(?:40|hmac-md5))?$` and `^(RC4)(?:-(?:40|HMAC-MD5))?$`
(two case variants, `ArgumentParsing: Regexp`) plus crypto-js/rc4/arc4 packages; Go matches import `crypto/rc4` +
`rc4.NewCipher`; Python matches import `Crypto.Cipher.ARC4` + `ARC4.new`; .NET matches BouncyCastle `RC4Engine`.
**No existing config sets KeyLength or any other property for RC4** - the C++ properties below are optional extras.

Traps: **RC2 (`rc2`, `arctwo`, `RFC2268`), RC5, RC6** share the "RC"/"ARC" prefix; **TLS cipher-suite strings and
ids** (`RC4-SHA`, `TLS_RSA_WITH_RC4_128_SHA`, `MBEDTLS_TLS_RSA_WITH_RC4_128_SHA`, `SSL_TXT_RC4`) are TLS-CBOM
material, not EncryptionAlgorithm; Kerberos `rc4-hmac` enctypes are protocol selection (see [Traps](#false-positive-traps)).

## Libraries chosen

GitHub code-search counts (`<symbol> language:C++`, 2026-12-26) used to rank: `EVP_rc4` 1812, `Weak::ARC4` 1724,
`CALG_RC4` 888, `RC4_set_key` 726, `mbedtls_arc4_setup` 320, `GCRY_CIPHER_ARCFOUR` 163, `BCRYPT_RC4_ALGORITHM` 100,
`kCCAlgorithmRC4` 73, `arcfour_set_key` 39, `botan/rc4.h` 20, `wc_Arc4SetKey` 11.

| Library | Version checked | Header(s) | Why chosen |
|---|---|---|---|
| OpenSSL 3.x (+ BoringSSL, LibreSSL deltas) | 3.5.2 headers + runtime (Homebrew); BoringSSL main 2026-12-25 `include/`; LibreSSL openbsd master | `openssl/evp.h`, `openssl/rc4.h`, `openssl/obj_mac.h`, `openssl/pkcs12.h`; BoringSSL `openssl/cipher.h` | Top count for both the EVP and the deprecated low-level API; on every distro |
| Crypto++ | 8.9.0 (`CRYPTOPP_8_9_0`, headers) | `cryptopp/arc4.h` (Debian/Ubuntu: `crypto++/arc4.h`) | Second-highest count; the dominant pure-C++ library, ARC4 is also used there as a cheap RNG |
| Windows CryptoAPI + CNG | mingw-w64 master headers 2026-12-25; learn.microsoft.com | `wincrypt.h`, `bcrypt.h`, `schannel.h` | Third-highest count; legacy Windows C++ code (CALG_RC4 is the classic "obfuscate a file" cipher) |
| Mbed TLS 2.28 LTS | 2.28.10 | `mbedtls/arc4.h`, `mbedtls/cipher.h`, `psa/crypto.h` | Embedded/IoT; **ARC4 removed in 3.0**, so only 2.x code has it |
| libgcrypt | 1.12.2 headers + runtime (Homebrew) | `gcrypt.h` | GnuPG ecosystem, distro-packaged everywhere; more RC4 hits than the remaining candidates |

Others that implement RC4 - facts only, no samples - in [Other implementations](#other-implementations): wolfSSL,
Apple CommonCrypto, Nettle, Botan, Poco::Crypto.

## Per-library detection facts

### OpenSSL 3.x (and 1.1.1)

Includes as LIM sees them: `openssl/evp`, `openssl/rc4`, `openssl/obj_mac` / `openssl/objects`, `openssl/pkcs12`.
All RC4 code is compiled out under `OPENSSL_NO_RC4` (and `EVP_rc4_hmac_md5` also under `OPENSSL_NO_MD5`).
In 3.x every RC4 implementation is in the **legacy provider**: the getters still return an `EVP_CIPHER`, but
`EVP_EncryptInit_ex` fails unless `OSSL_PROVIDER_load(NULL, "legacy")` ran (verified at runtime).

Named by symbol (global C functions, no namespace):

| Symbol | Header | Properties |
|---|---|---|
| `EVP_rc4()` | `openssl/evp` | default key 16 bytes -> KeyLength=128 |
| `EVP_rc4_40()` | `openssl/evp` | KeyLength=40 (5-byte key) |
| `EVP_rc4_hmac_md5()` | `openssl/evp` | KeyLength=128, stitched RC4 + HMAC-MD5 (TLS record layer); MAC key set with `EVP_CTRL_AEAD_SET_MAC_KEY` |
| `RC4_KEY` (struct typedef), `RC4_set_key(RC4_KEY*, int len, const unsigned char*)`, `RC4(RC4_KEY*, size_t, const unsigned char*, unsigned char*)` | `openssl/rc4` | `OSSL_DEPRECATEDIN_3_0`; KeyLength = `len` argument (bytes, runtime) |
| `RC4_options()` | `openssl/rc4` | implementation-info string, not a use (harmless if import-level) |
| `NID_rc4` (5), `NID_rc4_40` (97), `NID_rc4_hmac_md5` (915); `SN_rc4` "RC4", `LN_rc4` "rc4", `SN_rc4_40` "RC4-40", `LN_rc4_40` "rc4-40", `SN_rc4_hmac_md5` "RC4-HMAC-MD5", `LN_rc4_hmac_md5` "rc4-hmac-md5" | `openssl/obj_mac` | macros used as arguments of `EVP_get_cipherbynid` / `EVP_get_cipherbyname` / `OBJ_*` |
| `NID_pbe_WithSHA1And128BitRC4` (144), `NID_pbe_WithSHA1And40BitRC4` (145); SN "PBE-SHA1-RC4-128" / "PBE-SHA1-RC4-40", LN "pbeWithSHA1And128BitRC4" / "pbeWithSHA1And40BitRC4" | `openssl/obj_mac` | PKCS#12 PBE, KeyLength=128/40, passed to `PKCS12_create` (args 5 and 6, 0-based) / `PKCS8_encrypt` (arg 0). Lower priority. |

Named by string (all verified at runtime against OpenSSL 3.5.2):

- `EVP_CIPHER_fetch(libctx, name, propq)` (name = arg 1) and `EVP_get_cipherbyname(name)` (arg 0) accept exactly
  `RC4`, `RC4-40`, `RC4-HMAC-MD5` and the OID `1.2.840.113549.3.4` (RC4 only). **Case-insensitive in 3.x** (`Rc4`
  works). `ARC4`, `ARCFOUR`, `RC4-128`, `RC4_40` all return NULL. OpenSSL 1.1.1 and LibreSSL are case-sensitive but
  register both SN and LN, so `RC4`/`rc4`, `RC4-40`/`rc4-40`, `RC4-HMAC-MD5`/`rc4-hmac-md5` work there.
- `EVP_get_cipherbynid(NID_rc4|NID_rc4_40|NID_rc4_hmac_md5)`.
- The property query `"provider=legacy"` (arg 2) is not RC4-specific.
- `OBJ_txt2nid("PBE-SHA1-RC4-128")` etc. for the PBE objects.

Properties: KeyLength is in the getter name (`_40`) or the string (`-40`); otherwise 128 by default, overridable at
runtime with `EVP_CIPHER_CTX_set_key_length(ctx, bytes)` / `OSSL_CIPHER_PARAM_KEYLEN` (stretch). No mode, padding or IV.

C++ shapes in the samples: `auto cipher = EVP_rc4_40();`, function pointer `CipherGetter getter = &EVP_rc4;` (address
taken, never called directly), `std::unique_ptr<EVP_CIPHER, decltype(&EVP_CIPHER_free)>` around `EVP_CIPHER_fetch`,
`constexpr const char *kRc4CipherName = "RC4";` later passed to fetch, `RC4_KEY` as a class member and via
`std::make_unique<RC4_KEY>()`, `EVP_rc4()` as an argument to `BIO_set_cipher` (a macro over `BIO_ctrl`) and
`EVP_BytesToKey`.

BoringSSL: `EVP_rc4()` is declared in `openssl/cipher.h` (pulled in by `openssl/evp.h`); no `EVP_rc4_40`, no
`EVP_rc4_hmac_md5`, no `EVP_CIPHER_fetch`. `EVP_get_cipherbyname` is case-insensitive and knows only `"rc4"`.
`openssl/rc4.h` keeps `RC4_KEY`, `RC4_set_key(RC4_KEY*, unsigned len, const uint8_t*)`, `RC4`, `RC4_options`
(not deprecated). LibreSSL: `EVP_rc4()`, `EVP_rc4_40()` and `openssl/rc4.h`; no `EVP_rc4_hmac_md5`.

### Crypto++ 8.9.0

Include: `cryptopp/arc4` (also `crypto++/arc4` on Debian/Ubuntu packages). The header is RC4-only.

- Declared in `namespace CryptoPP::Weak1`: `ARC4_Base`, `ARC4` (= `SymmetricCipherFinal<ARC4_Base>`, via
  `DOCUMENTED_TYPEDEF`), `MARC4_Base`, `MARC4` (drops 256 keystream bytes).
  `ARC4::Encryption` and `ARC4::Decryption` are typedefs of the same class (RC4 is self-inverting).
- Reachable names depend on a macro set before the include:
  - `#define CRYPTOPP_ENABLE_NAMESPACE_WEAK 1` (recommended): `CryptoPP::Weak::ARC4` (`namespace Weak { using
    namespace Weak1; }`) and `CryptoPP::Weak1::ARC4`.
  - not defined (old code, emits a `#warning`): `CryptoPP::ARC4` / `CryptoPP::MARC4` (`using namespace Weak1;` at
    CryptoPP scope) and `CryptoPP::Weak1::ARC4`.
  - With `using namespace CryptoPP;` the bare name `ARC4` appears.
- `StaticAlgorithmName()` returns `"ARC4"` / `"MARC4"` (no string-driven factory in the public API).
- KeyLength: runtime (`SetKey(key, len)` or constructor `(key, len)`), `VariableKeyLength<16, 1, 256>` (default 16
  bytes). Variant `MARC4` = RC4-drop[256]; the discard count is otherwise set with `NameValuePairs` `"DiscardBytes"`.
- C++ shapes in the samples: `CryptoPP::Weak::ARC4 c(key, len)`, `CryptoPP::Weak1::ARC4::Encryption enc;`,
  `using Rc4Cipher = CryptoPP::Weak::ARC4;`, namespace alias `namespace W = CryptoPP::Weak; W::ARC4`,
  `std::make_unique<W::ARC4>(...)` returned as `std::unique_ptr<CryptoPP::SymmetricCipher>`, as a template argument
  `run_stream<CryptoPP::Weak::ARC4>(...)`, as a class data member, inside a `StreamTransformationFilter` pipeline, and
  used as a `RandomNumberGenerator` (`GenerateBlock`) - still an RC4 use.

### Windows CryptoAPI (wincrypt.h) and CNG (bcrypt.h)

Includes: `windows`, `wincrypt`, `bcrypt`, `schannel`. All symbols are macros (no namespaces).

CryptoAPI:
- `CALG_RC4` (= `ALG_CLASS_DATA_ENCRYPT | ALG_TYPE_STREAM | ALG_SID_RC4`, `ALG_SID_RC4` = 1). It appears as the
  `Algid` argument of `CryptGenKey` / `CryptDeriveKey` (arg 1), assigned to `BLOBHEADER::aiKeyAlg` before
  `CryptImportKey` (struct field assignment, not a call argument), in a `constexpr ALG_ID` initializer, or in an
  `ALG_ID[]` given to `SCHANNEL_CRED::palgSupportedAlgs`.
- KeyLength: upper 16 bits of the `dwFlags` argument of `CryptGenKey`/`CryptDeriveKey`, in bits (`(128 << 16)`,
  `0x00800000`); 0 = provider default (40 for `MS_DEF_PROV`, 128 for `MS_ENHANCED_PROV`/`MS_STRONG_PROV`). For a
  `PLAINTEXTKEYBLOB` it is the blob's byte count.
- CMS/PKCS#7: `szOID_RSA_RC4` = `"1.2.840.113549.3.4"` in `CRYPT_ALGORITHM_IDENTIFIER::pszObjId`
  (`CRYPT_ENCRYPT_MESSAGE_PARA::ContentEncryptionAlgorithm`), KeyLength in `CMSG_RC4_AUX_INFO::dwBitLen`.
  `CMSG_RC4_NO_SALT_FLAG`, `CRYPT_RC4_KEY_STATE` are RC4-only helpers (rare).
- PKCS#12 PBE OIDs: `szOID_PKCS_12_pbeWithSHA1And128BitRC4` ("1.2.840.113549.1.12.1.1"),
  `szOID_PKCS_12_pbeWithSHA1And40BitRC4` ("1.2.840.113549.1.12.1.2") - lower priority, not in samples.

CNG:
- `BCRYPT_RC4_ALGORITHM` = `L"RC4"`, argument 1 of `BCryptOpenAlgorithmProvider`; also written as the literal
  `L"RC4"`.
- `BCRYPT_RC4_ALG_HANDLE` = `((BCRYPT_ALG_HANDLE) 0x00000071)` (Windows 10+ pseudo-handle), passed as arg 0 of
  `BCryptGenerateSymmetricKey` with no `BCryptOpenAlgorithmProvider` call at all.
- KeyLength: `cbSecret` of `BCryptGenerateSymmetricKey` (runtime bytes). No chaining mode.

### Mbed TLS 2.28 LTS (removed in 3.0)

Includes: `mbedtls/arc4` (RC4-only header), `mbedtls/cipher`, `psa/crypto`. Gate: `MBEDTLS_ARC4_C`.

- Low-level: `mbedtls_arc4_context`, `mbedtls_arc4_init`, `mbedtls_arc4_setup(ctx, key, keylen /*bytes*/)`,
  `mbedtls_arc4_crypt`, `mbedtls_arc4_free`, `mbedtls_arc4_self_test`; `MBEDTLS_ARC4_ALT` swaps the context.
- Cipher layer: `MBEDTLS_CIPHER_ARC4_128` (`mbedtls_cipher_type_t`, the only ARC4 type) for
  `mbedtls_cipher_info_from_type`; `MBEDTLS_CIPHER_ID_ARC4` (`mbedtls_cipher_id_t`) for
  `mbedtls_cipher_info_from_values(id, 128, MBEDTLS_MODE_STREAM)`; string **`"ARC4-128"`** for
  `mbedtls_cipher_info_from_string` (exact `strcmp`, case-sensitive). KeyLength=128 throughout.
- PSA (2.28): `PSA_KEY_TYPE_ARC4` (0x2002) with `PSA_ALG_STREAM_CIPHER`; deprecated alias `PSA_ALG_ARC4`
  (= `PSA_ALG_STREAM_CIPHER`, `psa/crypto_compat.h`). KeyLength from `psa_set_key_bits` / the imported key size.
- 3.0 ChangeLog: "Remove all support for MD2, MD4, RC4, Blowfish and XTEA" and "Drop support for RC4 TLS
  ciphersuites" - any `mbedtls_arc4_*` in a codebase implies 2.x.

### libgcrypt 1.12.2

Include: `gcrypt`.

- `GCRY_CIPHER_ARCFOUR` (enum `gcry_cipher_algos`, = 301), arg 1 of `gcry_cipher_open(&hd, algo, mode, flags)`;
  only valid with `GCRY_CIPHER_MODE_STREAM` (`GCRY_CIPHER_MODE_CBC` fails with an error, verified).
- By name: `gcry_cipher_map_name("ARCFOUR")` (case-insensitive; `"RC4"`, `"ARC4"` and the OID return 0, verified).
  `gcry_cipher_algo_name(GCRY_CIPHER_ARCFOUR)` returns `"ARCFOUR"`.
- KeyLength: `gcry_cipher_setkey(hd, key, keylen)` runtime bytes (`gcry_cipher_get_algo_keylen` = 16 default).

## False-positive traps

- **RC2**: OpenSSL `EVP_rc2_*`, `"RC2-CBC"`, `"rc2-40-cbc"` (the `-40` suffix is RC2-40, not RC4-40); Crypto++
  `CryptoPP::RC2`; `CALG_RC2`, `BCRYPT_RC2_ALGORITHM`/`L"RC2"`; libgcrypt `GCRY_CIPHER_RFC2268_40/128`,
  `"RFC2268_128"`; Nettle `nettle/arctwo.h`; CommonCrypto `kCCAlgorithmRC2`. **RC5/RC6**: `EVP_rc5_32_12_16_*`,
  `"RC5-CBC"`, `CryptoPP::RC5`/`RC6`, `CALG_RC5`. A string regex must be anchored on `RC4`/`ARC4`/`ARCFOUR`, never
  `RC\d` or `^ARC`.
- **TLS cipher suites** (TLS CBOM, not EncryptionAlgorithm): `SSL_CTX_set_cipher_list(ctx, "RC4-SHA:RC4-MD5")`,
  `"HIGH:!RC4"`, `SSL_TXT_RC4` (= `"RC4"` - a regex scoped to `EVP_CIPHER_fetch`/`EVP_get_cipherbyname` will not see
  it, a file-wide string scan would), `TLS1_TXT_*_RC4_*`, `TLS1_CK_*_RC4_*`, `MBEDTLS_TLS_*_WITH_RC4_*`,
  `mbedtls_ssl_get_ciphersuite_id("TLS-RSA-WITH-RC4-128-SHA")`, `mbedtls_ssl_conf_arc4_support`,
  `MBEDTLS_REMOVE_ARC4_CIPHERSUITES`, `BCryptAddContextFunction(..., L"TLS_RSA_WITH_RC4_128_SHA", ...)`.
  `SCHANNEL_CRED::palgSupportedAlgs = {CALG_RC4}` is borderline (it is TLS policy, but by the `CALG_RC4` symbol);
  the samples list it as a positive because a symbol rule cannot tell it apart.
- **Kerberos `rc4-hmac`** (`ENCTYPE_ARCFOUR_HMAC` in MIT `krb5.h`, `KERB_ETYPE_RC4_HMAC_NT` in `ntsecapi.h`) is an
  enctype selection, not a cipher call; out of scope here. Do not confuse with OpenSSL `RC4-HMAC-MD5` (a positive).
- **Same mode/algorithm id, other cipher**: `PSA_ALG_STREAM_CIPHER` (also ChaCha20), `MBEDTLS_MODE_STREAM`,
  `GCRY_CIPHER_MODE_STREAM` (also Salsa20/ChaCha20). Only the key type / algo constant says RC4.
- **Not uses**: `OSSL_PROVIDER_load(..., "legacy")`, `CRYPTOPP_ENABLE_NAMESPACE_WEAK`, `RC4_INT`, `RC4_options`,
  `CryptoPP::Weak::MD5` (same `Weak` namespace), `EVP_md5` next to `EVP_rc4`.
- OpenSSL rejects `"ARC4"`/`"ARCFOUR"`, libgcrypt rejects `"RC4"`, mbedTLS only knows `"ARC4-128"`: per-library
  regexes are tighter than one shared alias list, but a shared `RC4|ARC4|ARCFOUR` list causes no false positives in
  practice (the extra alias just never occurs in working code).

## Suggested detection rules (LIM terms; suggestion, not a config)

Static properties only where the symbol fixes them; existing RC4 configs set none, so KeyLength is optional.

OpenSSL / BoringSSL / LibreSSL:
- `Imports`: `openssl/rc4` (RC4-only header, like Go's `crypto/rc4`).
- `Methods` (Import `openssl/evp`; BoringSSL also `openssl/cipher`): `EVP_rc4` (KeyLength 128), `EVP_rc4_40`
  (KeyLength 40), `EVP_rc4_hmac_md5`. Must also match a bare reference (function pointer `&EVP_rc4`) if the extractor
  can see one.
- `Methods` (Import `openssl/rc4`): `RC4_set_key`, `RC4` (and type `RC4_KEY` if types are matchable).
- `MethodsWithArguments`, `ArgumentParsing: Regexp`: `EVP_CIPHER_fetch` (argument index 1) and
  `EVP_get_cipherbyname` (index 0) with `^(RC4)(?:-(?:40|HMAC-MD5))?$` and `^(rc4)(?:-(?:40|hmac-md5))?$` (Node
  parity; 3.x is fully case-insensitive, so `(?i)` is better if the engine allows it) plus the OID
  `^1\.2\.840\.113549\.3\.4$`. Same for argument values that are the macros `SN_rc4`, `LN_rc4`, `SN_rc4_40`,
  `LN_rc4_40`, `SN_rc4_hmac_md5`, `LN_rc4_hmac_md5` (identifier, not string), and `EVP_get_cipherbynid` with
  `NID_rc4|NID_rc4_40|NID_rc4_hmac_md5`.
- Optional: `PKCS12_create` / `PKCS8_encrypt` / `OBJ_txt2nid` with `NID_pbe_WithSHA1And(128|40)BitRC4` or
  `PBE-SHA1-RC4-(128|40)`.

Crypto++:
- `Imports`: `cryptopp/arc4`, `crypto++/arc4` (RC4-only header).
- `Methods` (Import `cryptopp/arc4`), Class/Name for constructor-like uses: `CryptoPP::Weak::ARC4`,
  `CryptoPP::Weak1::ARC4`, `CryptoPP::ARC4`, `CryptoPP::Weak::MARC4`, `CryptoPP::Weak1::MARC4`, `CryptoPP::MARC4`,
  with or without `::Encryption`/`::Decryption`; must resolve `using` aliases, namespace aliases, template
  arguments and `std::make_unique<...>`. The import-level rule alone already catches every sample.

Windows:
- No RC4-only include. `MethodsWithArguments` on `CryptGenKey` / `CryptDeriveKey` (Import `wincrypt`, argument
  index 1 = `CALG_RC4`), `BCryptOpenAlgorithmProvider` (Import `bcrypt`, index 1 = `BCRYPT_RC4_ALGORITHM` or the
  string `RC4`, regex `^RC4$` on the `L"..."` literal), `BCryptGenerateSymmetricKey` (index 0 =
  `BCRYPT_RC4_ALG_HANDLE`). The `BLOBHEADER::aiKeyAlg = CALG_RC4`, `constexpr ALG_ID = CALG_RC4`,
  `palgSupportedAlgs` and `szOID_RSA_RC4` shapes need constant-reference matching (identifier anywhere in the file,
  with `wincrypt` included); if the engine has no such rule, they are the known gap.
- Optional KeyLength: `(N << 16)` / `0xNNNN0000` in the `dwFlags` argument.

Mbed TLS 2.28:
- `Imports`: `mbedtls/arc4` (RC4-only header).
- `Methods` (Import `mbedtls/arc4`): `mbedtls_arc4_setup`, `mbedtls_arc4_crypt` (`mbedtls_arc4_init` is enough
  for a single hit per function).
- `MethodsWithArguments` (Import `mbedtls/cipher`): `mbedtls_cipher_info_from_type` with `MBEDTLS_CIPHER_ARC4_128`,
  `mbedtls_cipher_info_from_values` with `MBEDTLS_CIPHER_ID_ARC4` (index 0), `mbedtls_cipher_info_from_string`
  with `^ARC4-128$` (case-sensitive). (Import `psa/crypto`): `psa_set_key_type` with `PSA_KEY_TYPE_ARC4` (index 1).
  KeyLength 128.

libgcrypt:
- `MethodsWithArguments` (Import `gcrypt`): `gcry_cipher_open` with `GCRY_CIPHER_ARCFOUR` (index 1);
  `gcry_cipher_map_name` with `(?i)^ARCFOUR$` (index 0). The `constexpr int = GCRY_CIPHER_ARCFOUR` shape needs
  constant-reference matching.

## Other implementations

Facts only, verified against the listed headers; no samples.

| Library | Include | Symbols | Notes |
|---|---|---|---|
| wolfSSL (5.9.x) | `wolfssl/wolfcrypt/arc4` | `Arc4` struct, `wc_Arc4Init`, `wc_Arc4SetKey(Arc4*, const byte*, word32)`, `wc_Arc4Process`, `wc_Arc4Free`; `RC4_KEY_SIZE` = 16, `ARC4_ENC_TYPE` | Built only with `--enable-arc4` (`NO_RC4` default). OpenSSL compat `wolfssl/openssl/evp`: `#define EVP_rc4 wolfSSL_EVP_rc4`, `NID_rc4` - OpenSSL rules apply with that import |
| Apple CommonCrypto (macOS SDK 15.5) | `CommonCrypto/CommonCryptor` | `kCCAlgorithmRC4` (arg 1 of `CCCrypt`, `CCCryptorCreate`; arg 2 of `CCCryptorCreateWithMode` with `kCCModeRC4` = 9), `kCCKeySizeMinRC4` = 1, `kCCKeySizeMaxRC4` = 512, `kCCContextSizeRC4` | Trap: `kCCAlgorithmRC2`. KeyLength = `keyLength` argument (bytes) |
| Nettle (4.0) | `nettle/arcfour` (RC4-only) | `struct arcfour_ctx`, `arcfour_set_key` (`nettle_arcfour_set_key`), `arcfour128_set_key`, `arcfour_crypt`; `ARCFOUR_MIN_KEY_SIZE` 1, `ARCFOUR_MAX_KEY_SIZE` 256, `ARCFOUR_KEY_SIZE` / `ARCFOUR128_KEY_SIZE` 16 | `arcfour128_set_key` -> KeyLength=128. Trap: `nettle/arctwo` (RC2) |
| Botan (2.19.5, 3.9.0, master) | `botan/stream_cipher`, `botan/cipher_mode`; Botan 2 also `botan/rc4` | `Botan::StreamCipher::create` / `create_or_throw` with `"RC4"`, `"ARC4"`, `"RC4(n)"` (skip n bytes), `"MARK-4"` (= RC4 skip 256); `Botan::Cipher_Mode::create("RC4", dir)` wraps it as a stream mode; Botan 2 public class `Botan::RC4` (`BOTAN_FUTURE_INTERNAL_HEADER`) | Exact, case-sensitive names (`req.algo_name() == "RC4"`). Module lifecycle "Deprecated"; internal-only header in Botan 3 |
| Poco::Crypto | `Poco/Crypto/CipherKey` | `Poco::Crypto::CipherKey("rc4", ...)` - name goes to `EVP_get_cipherbyname` | Same strings as OpenSSL; not verified in a sample |

## Compile checks

| Sample | Checked how |
|---|---|
| `openssl/rc4_evp.cpp`, `rc4_lowlevel.cpp`, `rc4_pbe.cpp`, `not_rc4.cpp` | `c++ -std=c++20 -fsyntax-only -Wall -Wno-deprecated-declarations` against Homebrew OpenSSL 3.5.2: clean. Names/aliases additionally verified by running `EVP_CIPHER_fetch` / `EVP_get_cipherbyname` against libcrypto 3.5.2 |
| `openssl/rc4_boringssl.cpp` | same, against BoringSSL `include/` (main, 2026-12-25): clean |
| `cryptopp/*.cpp` | same, against Crypto++ 8.9.0 headers: clean (`rc4_cryptopp_noweak.cpp` gives arc4.h's intended `#warning`) |
| `mbedtls/*.cpp` | same, against Mbed TLS 2.28.10 `include/`: clean |
| `libgcrypt/*.cpp` | same, against Homebrew libgcrypt 1.12.2: clean. `gcry_cipher_map_name` names and the STREAM-only mode verified at runtime |
| `windows/*.cpp` | `-fsyntax-only -target x86_64-w64-windows-gnu` against mingw-w64 master headers (2026-12-25) with tiny local stubs for `<memory>`/`<type_traits>`: clean. **Not** compiled against the real Windows SDK; symbols also checked on learn.microsoft.com |

Header copies used for checking live only in the session scratchpad; nothing was installed.

## Sources

- OpenSSL: local `/opt/homebrew/opt/openssl@3/include/openssl/{evp,rc4,obj_mac,ssl,tls1,pkcs12}.h`,
  `openssl list -cipher-algorithms`; https://docs.openssl.org/3.5/man3/EVP_rc4/ ,
  https://docs.openssl.org/3.5/man7/OSSL_PROVIDER-legacy/
- BoringSSL: https://github.com/google/boringssl/blob/main/include/openssl/cipher.h ,
  https://github.com/google/boringssl/blob/main/include/openssl/rc4.h ,
  https://github.com/google/boringssl/blob/main/crypto/cipher/get_cipher.cc
- LibreSSL: https://github.com/libressl/openbsd/blob/master/src/lib/libcrypto/evp/evp.h ,
  https://github.com/libressl/openbsd/blob/master/src/lib/libcrypto/rc4/rc4.h
- Crypto++: https://github.com/weidai11/cryptopp/blob/master/arc4.h , https://cryptopp.com/wiki/ARC4
- Windows: https://learn.microsoft.com/en-us/windows/win32/seccrypto/alg-id ,
  https://learn.microsoft.com/en-us/windows/win32/seccng/cng-algorithm-identifiers ,
  https://learn.microsoft.com/en-us/windows/win32/seccng/cng-algorithm-pseudo-handles ,
  https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-cryptgenkey ,
  mingw-w64 `mingw-w64-headers/include/{wincrypt,bcrypt,ncrypt,schannel}.h`
- Mbed TLS: https://github.com/Mbed-TLS/mbedtls/blob/v2.28.10/include/mbedtls/arc4.h ,
  `include/mbedtls/cipher.h`, `library/cipher_wrap.c`, `library/cipher.c`, `include/psa/crypto_values.h`,
  `include/psa/crypto_compat.h` (v2.28.10); https://github.com/Mbed-TLS/mbedtls/blob/v3.0.0/ChangeLog
- libgcrypt: local `/opt/homebrew/include/gcrypt.h`; https://www.gnupg.org/documentation/manuals/gcrypt/Available-ciphers.html
- wolfSSL: https://github.com/wolfSSL/wolfssl/blob/master/wolfssl/wolfcrypt/arc4.h ,
  https://github.com/wolfSSL/wolfssl/blob/master/wolfssl/openssl/evp.h
- CommonCrypto: local macOS SDK `usr/include/CommonCrypto/CommonCryptor.h`
- Nettle: local `/opt/homebrew/include/nettle/arcfour.h`
- Botan: https://github.com/randombit/botan/blob/master/src/lib/stream/stream_cipher.cpp (and tags 3.9.0, 2.19.5),
  `src/lib/stream/rc4/info.txt`, `src/lib/modes/cipher_mode.cpp`
- RFC 7465 (RC4 prohibited in TLS): https://www.rfc-editor.org/rfc/rfc7465
