# MD5 from C++ - detection research

## Summary

MD5 (RFC 1321, 1992) is a 128-bit Merkle-Damgard hash. Collisions are practical since 2004-2008, so it is broken for
signatures and certificates, but it is still everywhere in C++ code as a checksum, cache key, ETag, legacy password
hash, HTTP Digest auth (RFC 2617), `openssl enc` key derivation (`EVP_BytesToKey`) and HMAC-MD5. LIM label:
`"algorithm": "MD5"`. Unlike ciphers there are no key length, mode or padding properties; the only property any
existing config sets is `.NET`'s `CryptoFunction` (`digest` for plain MD5, `mac` for HMAC-MD5).

Parity with existing configs (`*Md5CryptographyAlgorithm.json`, `Dotnet.HmacMd5CryptographyAlgorithm.json`):
**HMAC-MD5, HKDF-MD5 and PBKDF2-HMAC-MD5 are all labeled MD5.** Go matches `hmac.New(md5.New)` and
`hkdf.Key/Extract/Expand/New(md5.New)`; Node matches `createHash`/`createHmac`/`hash`/`pbkdf2[Sync]`/`hkdf[Sync]`
with `^(md5)$` and `^(MD5)$` (two case variants, `ArgumentParsing: Regexp`) plus crypto-js `MD5`/`HmacMD5`; Python
matches `hashlib.md5`, `hashlib.new`/`pbkdf2_hmac`/`file_digest`, `hmac.new`/`digest`/`HMAC` with
`(?i)^(?:hashlib\.)?md5$()`; Rust matches `Md5::new/digest`, `Hmac<Md5>`, `openssl::MessageDigest::md5`; Java/Kotlin/
Scala match `MessageDigest.getInstance("MD5"|"md5"|OID 1.2.840.113549.2.5|MessageDigestAlgorithms.MD5)`; .NET has two
configs (`MD5` with `CryptoFunction=digest`, `HMACMD5` with `CryptoFunction=mac`), both label MD5. No config uses a
`kdf` CryptoFunction value - leave CryptoFunction unset for KDF uses. Node's `RSA-MD5` signature strings go to the
**RSA** label (`Node.RsaSignature.json`), not MD5; all MD5 regexes are anchored, so `MD5-SHA1`/`RSA-MD5` never match.
UUID v3 (`UUID.nameUUIDFromBytes`, `uuid.uuid3`) is not counted in any language.

Traps: **MD4 / MD2** (adjacent everywhere: `EVP_md4`, `CALG_MD4`, `BCRYPT_MD4_ALGORITHM`, `QCryptographicHash::Md4`,
`Weak::MD4`, `MD4Init`), **MD5-SHA1** (TLS 1.0/1.1 handshake digest: `EVP_md5_sha1`, `"MD5-SHA1"`,
`CALG_SSL3_SHAMD5`), **RC4-HMAC-MD5** (RC4 label), TLS cipher strings (`"!MD5"`, `SSL_TXT_MD5`), signature-NID/OID
comparisons, `*_DIGEST_LENGTH` constants, and the many user identifiers named `md5`, `md5sum`, `MD5` (see
[False-positive traps](#false-positive-traps)).

## Libraries chosen

GitHub code-search counts (`"<symbol>" language:C++`, 2026-12-26; case-insensitive, so `MD5_Init` = `md5_init`):
`MD5_Init` 21056, `MD5_CTX` 20096, `MD5Init` 14960, `MD5Final` 14576, `QCryptographicHash::Md5` 10816, `EVP_md5`
9600, `md5_append` 6088, `md5_update(&ctx` 3216, `CALG_MD5` 2896, `Weak::MD5` 2756, `mbedtls_md5` 2476, `MD5Engine`
2152, `struct MD5Context` 1730, `boost/uuid/detail/md5.hpp` 1316, `CC_MD5` 1244, `name_generator_md5` 1166,
`BCRYPT_MD5_ALGORITHM` 828, `boost::uuids::detail::md5` 482, `GCRY_MD_MD5` 218, `kCCHmacAlgMD5` 96, `wc_InitMd5` 44.

| Library | Version checked | Header(s) (as LIM sees them) | Why chosen |
|---|---|---|---|
| OpenSSL 3.x (+ 1.1.1, BoringSSL, LibreSSL deltas) | 3.5.2 headers + runtime (Homebrew); BoringSSL main `include/openssl/{digest,md5}.h` | `openssl/evp`, `openssl/md5`, `openssl/hmac`, `openssl/kdf`, `openssl/core_names`, `openssl/obj_mac` | Top count for both the EVP and the deprecated low-level API; on every distro |
| Qt 5.15 / 6.x | qtbase `dev` (6.11) and `5.15` headers | `QCryptographicHash` / `QtCore/QCryptographicHash` / `qcryptographichash`, `QMessageAuthenticationCode`, `QtNetwork/QPasswordDigestor` | Second-highest single symbol; the default hashing API of every Qt app |
| Standalone vendored `md5.h` snippets (RFC 1321 / BSD libmd, Plumb, Deutsch, Openwall, Conte, Thilo/zedwood) + Boost.Uuid `detail::md5` | header texts from FreeBSD/libmd, OSSEC, libmd Aladdin compat, John the Ripper, B-Con, zedwood.com; Boost `develop` + 1.85 | `md5` (usually `#include "md5.h"`, any directory), `boost/uuid/detail/md5` | Together the largest share (`MD5Init` 15k, `md5_append` 6k, `md5_update` 3k...): copying an md5.c into the tree is the most common way C++ code gets MD5 |
| Windows CryptoAPI + CNG | mingw-w64 master headers (2026-12-25); learn.microsoft.com | `wincrypt`, `bcrypt`, `ncrypt` | `CALG_MD5` + `BCRYPT_MD5_ALGORITHM` ~3.7k; the OS API for Windows-native C++ |
| Crypto++ | 8.9.0 (`CRYPTOPP_VERSION 890`) | `cryptopp/md5` (Debian/Ubuntu: `crypto++/md5`), `cryptopp/hmac`, `cryptopp/hkdf`, `cryptopp/pwdbased` | Dominant pure-C++ crypto library; MD5 named by type, heavy template use |

Close runners-up (facts only, no samples) in [Other implementations](#other-implementations): Mbed TLS (2.5k),
Poco (2.2k), Apple CommonCrypto (1.2k), libgcrypt, Nettle, wolfSSL, Botan. libsodium has no MD5.

## Per-library detection facts

### OpenSSL 3.x (and 1.1.1)

Includes: `openssl/evp`, `openssl/md5`, `openssl/hmac`, `openssl/kdf`, `openssl/core_names`, `openssl/params`,
`openssl/obj_mac` / `openssl/objects`, `openssl/x509`. MD5 is in the **default** provider (not legacy). Everything is
compiled out under `OPENSSL_NO_MD5`. All symbols are global C functions/macros (no namespace).

Named by symbol:

| Symbol | Header | Notes |
|---|---|---|
| `EVP_md5()` | `openssl/evp` | The getter. Appears directly in `EVP_DigestInit_ex`, `EVP_Digest`, `HMAC`, `HMAC_Init_ex`, `EVP_DigestSignInit`, `EVP_PKEY_CTX_set_hkdf_md`, `EVP_PKEY_CTX_set_signature_md`, `PKCS5_PBKDF2_HMAC`, `EVP_BytesToKey`, `X509_digest`, `X509_sign`, `BIO_set_md` - matching the getter call alone catches all of these |
| `MD5(d, n, md)` | `openssl/md5` | one-shot, `OSSL_DEPRECATEDIN_3_0` |
| `MD5_Init`, `MD5_Update`, `MD5_Final`, `MD5_Transform`, type `MD5_CTX` (typedef of `struct MD5state_st`) | `openssl/md5` | `OSSL_DEPRECATEDIN_3_0`. Same names as the Openwall snippet, CommonCrypto's `COMMON_DIGEST_FOR_OPENSSL` macros, and wolfSSL's compat layer |
| `NID_md5` (4), `SN_md5` "MD5", `LN_md5` "md5", `OSSL_DIGEST_NAME_MD5` "MD5" | `openssl/obj_mac`, `openssl/core_names` | macros used as arguments to `EVP_get_digestbynid` / `EVP_get_digestbyname` / `EVP_MD_fetch` |
| `NID_hmac_md5` (780, SN "HMAC-MD5"), `NID_hmacWithMD5` (797, LN "hmacWithMD5") | `openssl/obj_mac` | PKCS#5 PRF / HMAC OIDs; not accepted by `EVP_MD_fetch` (verified); rare |

Named by string (verified at runtime against libcrypto 3.5.2):

- `EVP_MD_fetch(libctx, name, propq)` (name = arg 1) accepts `MD5`, `SSL3-MD5`, OID `1.2.840.113549.2.5`;
  **case-insensitive** (`Md5`, `ssl3-md5` work).
- `EVP_get_digestbyname(name)` (arg 0) accepts the same, plus the signature aliases `RSA-MD5` and
  `md5WithRSAEncryption` (both return the MD5 digest). In 1.1.1/LibreSSL it is case-sensitive but both `MD5` and `md5`
  are registered.
- `EVP_get_digestbynid(NID_md5)`.
- `EVP_Q_digest(libctx, "MD5", propq, data, len, md, &mdlen)` (name = arg 1, 3.0+).
- `EVP_Q_mac(libctx, "HMAC", propq, "MD5", params, key, ...)` - digest name is **arg 3** (verified case-insensitive).
- `EVP_DigestSignInit_ex(ctx, pctx, "MD5", libctx, propq, pkey, params)` / `EVP_DigestVerifyInit_ex` - mdname = arg 2.
- `OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST | OSSL_KDF_PARAM_DIGEST | "digest", "MD5", 0)` - the
  hash for `EVP_MAC_fetch(.., "HMAC", ..)` and `EVP_KDF_fetch(.., "HKDF"|"PBKDF2"|"TLS1-PRF", ..)`. The value is
  often a non-const `char[]` local (the API takes `char *`), as in the sample. HKDF-MD5 verified to derive.
- `"MD5-SHA1"` (`SN_md5_sha1`, `OSSL_DIGEST_NAME_MD5_SHA1`) resolves to the **separate** MD5-SHA1 digest - must not match.
- `HMAC-MD5`, `hmacWithMD5`, `MD-5`, `md5sum` all return NULL from both lookups.

Properties: `CryptoFunction=digest`, or `mac` when the getter/string is an argument of `HMAC`, `HMAC_Init_ex`,
`EVP_Q_mac`, an `EVP_MAC` param, or `EVP_DigestSignInit` with an HMAC key (the last cannot be told apart from an RSA
signature statically - leave it `digest` or unset).

C++ shapes in the samples: `auto md = EVP_md5();`, function pointer `DigestGetter getter = &EVP_md5;`,
`std::unique_ptr<EVP_MD, Deleter>` around `EVP_MD_fetch(nullptr, kMd5Name, nullptr)` with
`constexpr const char *kMd5Name = "MD5";`, `MD5_CTX` as a class member, `std::make_unique<MD5_CTX>()`, `EVP_md5()`
nested inside `HMAC(...)`, `PKCS5_PBKDF2_HMAC(...)`, `EVP_BytesToKey(...)`, `BIO_set_md` (a macro over `BIO_ctrl`).

BoringSSL: `EVP_md5()` and `EVP_md5_sha1()` are declared in `openssl/digest.h` (pulled in by `openssl/evp.h`);
`openssl/md5.h` has `MD5`, `MD5_Init/Update/Final/Transform` (not deprecated) plus `MD5_marshal_state` /
`MD5_parse_state`; no `EVP_MD_fetch`, `EVP_Q_*`, `EVP_KDF`/`EVP_MAC`. LibreSSL: 1.1.1-style API (`EVP_md5`, `MD5_*`),
no fetch.

### Qt (QtCore / QtNetwork) 5.15 and 6.x

Includes: `QCryptographicHash`, `QtCore/QCryptographicHash`, `qcryptographichash` (lowercase real header),
`QMessageAuthenticationCode` / `QtCore/QMessageAuthenticationCode` / `qmessageauthenticationcode`,
`QPasswordDigestor` / `QtNetwork/QPasswordDigestor` / `qpassworddigestor`. Qt includes have no `.h` in the common
forwarding-header form, so the include string is the class name itself.

MD5 is **only ever named by the enumerator `QCryptographicHash::Md5`** (`enum QCryptographicHash::Algorithm`,
value 1; `Md4` = 0, `Sha1` = 2). Calls that take it (the enum is always the *last* `Algorithm` parameter except for the
constructor and QPasswordDigestor):

| Call | Algorithm position | Function |
|---|---|---|
| `QCryptographicHash(QCryptographicHash::Algorithm)` (ctor, `explicit`) | arg 0 | digest |
| `QCryptographicHash::hash(QByteArrayView data, Algorithm)` (static) | arg 1 | digest |
| `QCryptographicHash::hashInto(buffer, data, Algorithm)` (static, Qt 6.8+) | arg 2 | digest |
| `QMessageAuthenticationCode(Algorithm, QByteArrayView key = {})` (ctor) | arg 0 | mac |
| `QMessageAuthenticationCode::hash(message, key, Algorithm)` (static) | arg 2 | mac |
| `QMessageAuthenticationCode::hashInto(buffer, message, key, Algorithm)` (6.8+) | arg 3 | mac |
| `QPasswordDigestor::deriveKeyPbkdf1(Algorithm, password, salt, iterations, dkLen)` (namespace function, 5.12+) | arg 0 | KDF |
| `QPasswordDigestor::deriveKeyPbkdf2(Algorithm, password, salt, iterations, dkLen)` | arg 0 | KDF |

Not uses: `QCryptographicHash::hashLength(Md5)`, `supportsAlgorithm(Md5)`, `algorithm()`. C++ shapes: `using Hash =
QCryptographicHash; Hash hasher(Hash::Md5);` (argument text `Hash::Md5`), `constexpr QCryptographicHash::Algorithm
kAlg = QCryptographicHash::Md5;` then `QCryptographicHash h(kAlg)` (needs constant propagation),
`std::make_unique<QCryptographicHash>(QCryptographicHash::Md5)`, brace member init `QCryptographicHash h_{QCryptographicHash::Md5};`.
`QUuid::createUuidV3` hashes with MD5 internally - not counted (UUID v3 parity).

### Standalone vendored md5.h snippets and Boost.Uuid

The most common source of MD5 in C++ repos is a copied `md5.c`/`md5.h`. The include is a project-relative `"md5.h"`
(`md5`, `util/md5`, `third_party/md5/md5`, `<md5.h>` for BSD libmd, `<bsd/md5.h>` for libbsd), so an
Import-anchored rule must match any include path whose last segment is `md5`. Function names are distinctive enough to
match on name alone, except the zedwood `MD5` class / `md5()` function:

| Variant | Context type | Functions | Seen in |
|---|---|---|---|
| RFC 1321 reference / BSD libmd | `MD5_CTX` (`struct MD5Context` in BSD) | `MD5Init`, `MD5Update`, `MD5Final(digest, ctx)`, `MD5Pad`, `MD5Transform`; BSD-only one-shots `MD5End`, `MD5Data`, `MD5File`, `MD5FileChunk` | FreeBSD/OpenBSD/macOS libc-adjacent, libmd, countless copies of the RFC code |
| Colin Plumb (public domain) | `struct MD5Context` (+ `typedef ... MD5_CTX`) | `MD5Init`, `MD5Update`, `MD5Final(digest, ctx)`, `MD5Transform` | OSSEC, Kamailio, OpenVAS, NuttX, rsync-era code |
| L. Peter Deutsch / Aladdin | `md5_state_t` (`struct md5_state_s`), `md5_byte_t` | `md5_init`, `md5_append`, `md5_finish(pms, digest)` | Ghostscript, libmicrohttpd, game engines; libmd provides it under `LIBMD_MD5_ALADDIN` |
| Solar Designer / Openwall (public domain) | `MD5_CTX`, `MD5_u32plus` | `MD5_Init`, `MD5_Update`, `MD5_Final(result, ctx)` - **same names as OpenSSL** | John the Ripper (prefixed `john_` via macros), Boost.Uuid internals, many small projects |
| Brad Conte crypto-algorithms | `MD5_CTX`, `BYTE`, `WORD` | `md5_init`, `md5_update`, `md5_final(ctx, hash)` | B-Con/crypto-algorithms copies |
| Frank Thilo (bzflag) / zedwood.com C++ class | `class MD5` (global namespace), `MD5::size_type` | `MD5()`, `MD5(const std::string&)`, `update`, `finalize`, `hexdigest`; free function `std::string md5(const std::string)` | very common in small C++ apps |
| Boost.Uuid `boost/uuid/detail/md5.hpp` | `boost::uuids::detail::md5` (class), `md5::digest_type` (`unsigned char[16]` since 1.86, `unsigned int[4]` before) | `process_byte`, `process_bytes`, `get_digest` | used as a "free" header-only MD5 despite `detail` |

Name collisions inside this group are all MD5 (`md5_init` is both Deutsch and Conte and Nettle's macro; `MD5Init` is
both RFC 1321 and Plumb), so they need no disambiguation. The zedwood free function `md5(...)` and class `MD5` are
too generic for name-only matching: require the `md5` include or the `hexdigest`/`finalize` member call. Not a use:
`boost::uuids::name_generator_md5` (UUID v3, `boost/uuid/name_generator_md5`).

### Windows CryptoAPI (wincrypt.h) and CNG (bcrypt.h / ncrypt.h)

Includes: `windows`, `wincrypt`, `bcrypt`, `ncrypt`. All names are macros in the global namespace.

- CryptoAPI: `CALG_MD5` (`ALG_CLASS_HASH | ALG_TYPE_ANY | ALG_SID_MD5` = 0x8003) as arg 1 of
  `CryptCreateHash(hProv, CALG_MD5, 0, 0, &hHash)`, arg 1 of `CryptHashCertificate(hProv, CALG_MD5, ...)`, or assigned
  to `HMAC_INFO::HashAlgid` for `CryptCreateHash(hProv, CALG_HMAC, hKey, ...)` (HMAC-MD5). An MD5 hash object fed to
  `CryptDeriveKey(hProv, CALG_RC4|CALG_3DES|..., hHash, ...)` is the classic CryptoAPI password KDF. Numeric literals
  `0x8003`/`32771` are out of scope.
- CNG: `BCRYPT_MD5_ALGORITHM` (`L"MD5"`; `NCRYPT_MD5_ALGORITHM` is the same macro) as arg 1 of
  `BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_MD5_ALGORITHM, impl, flags)` - with flags
  `BCRYPT_ALG_HANDLE_HMAC_FLAG` it is HMAC-MD5; as `BCRYPT_PKCS1_PADDING_INFO::pszAlgId` for RSA-PKCS#1 signing; as
  arg 0 of `CryptHashCertificate2(L"MD5", ...)`; as `BCRYPT_KDF_HASH_ALGORITHM` buffer value for `BCryptDeriveKey`.
  Code also writes the literal `L"MD5"` (case sensitivity of CNG algorithm ids is not documented; match the literal
  case-insensitively to be safe).
- CNG pseudo-handles (Windows 10+): `BCRYPT_MD5_ALG_HANDLE` (0x21) and `BCRYPT_HMAC_MD5_ALG_HANDLE` (0x91), used as
  arg 0 of `BCryptHash`, `BCryptCreateHash`, `BCryptDeriveKeyPBKDF2` (PBKDF2-HMAC-MD5).

Properties: `CryptoFunction=mac` for `BCRYPT_HMAC_MD5_ALG_HANDLE`, the HMAC flag, or `HMAC_INFO`; `digest` otherwise.

### Crypto++ 8.9.0

Includes: `cryptopp/md5` (also `crypto++/md5` on Debian/Ubuntu, and bare `md5` when the Crypto++ dir itself is on
the include path), `cryptopp/hmac`, `cryptopp/hkdf`, `cryptopp/pwdbased`.

- Class `CryptoPP::Weak1::MD5`. With `#define CRYPTOPP_ENABLE_NAMESPACE_WEAK 1` before the include it is also
  `CryptoPP::Weak::MD5` (`namespace Weak { using namespace Weak1; }`) - the documented spelling. Without the define md5.h
  does `using namespace Weak1;` into `CryptoPP` and emits `#warning`, so `CryptoPP::MD5` (or bare `MD5` after
  `using namespace CryptoPP;`) is common in older code. All three spellings must match.
- Named by the type, frequently as a **template argument**: `HMAC<Weak::MD5>` (mac), `HKDF<Weak::MD5>`,
  `PKCS5_PBKDF1<Weak::MD5>`, `PKCS5_PBKDF2_HMAC<Weak::MD5>`, `PKCS12_PBKDF<Weak::MD5>` (KDF),
  `RSASS<PKCS1v15, Weak::MD5>` (RSA-MD5 signatures; pkcspad.h has the MD5 DigestInfo decoration).
- Also as an object passed to `HashFilter(hash, ...)` / `HashVerificationFilter`, behind
  `std::unique_ptr<HashTransformation>(new Weak::MD5)`, as a data member, or via `using Md5 = CryptoPP::Weak::MD5;`.
- `Weak::MD5::StaticAlgorithmName()` returns `"MD5"`; `DIGESTSIZE` = 16 (constant, not a use).
- No string-based factory for hashes in Crypto++ core.

## False-positive traps

| Trap | Why it must not be MD5 |
|---|---|
| MD4 / MD2: `EVP_md4`, `MD4`, `"MD4"`, `CALG_MD4`, `CALG_MD2`, `BCRYPT_MD4_ALGORITHM`, `BCRYPT_MD4_ALG_HANDLE`, `QCryptographicHash::Md4`, `Weak::MD4`, `Weak::MD2`, `MD4Init`/`MD2Init` | Different algorithms, same naming pattern; regexes must be `MD5`, never `MD\d` |
| MD5-SHA1: `EVP_md5_sha1`, `"MD5-SHA1"`, `SN_md5_sha1`, `OSSL_DIGEST_NAME_MD5_SHA1`, `CALG_SSL3_SHAMD5` | Concatenated MD5\|\|SHA-1 TLS 1.0/1.1 handshake digest; distinct object, anchor the regex (`^MD5$`) and don't substring-match `md5` in getter names |
| `EVP_rc4_hmac_md5`, `"RC4-HMAC-MD5"` | Stitched cipher, RC4 label (Node parity: `rc4-hmac-md5` is only in the RC4 config) |
| TLS cipher strings: `SSL_CTX_set_cipher_list(ctx, "HIGH:!MD5")`, `SSL_TXT_MD5`, `"RC4-MD5"` | TLS configuration (and usually *excluding* MD5) - TLS CBOM, not EncryptionAlgorithm |
| `NID_md5WithRSAEncryption` / `szOID_RSA_MD5RSA` compared to a certificate's signature algorithm | Inspection, no hashing (Node maps `RSA-MD5` signing to the RSA label) |
| `MD5_DIGEST_LENGTH`, `CC_MD5_DIGEST_LENGTH`, `MD5_CBLOCK`, `MD5_BLOCK_SIZE`, `Weak::MD5::DIGESTSIZE`, `QCryptographicHash::hashLength(Md5)` | Constants / size queries; they sit next to real uses anyway |
| `CALG_HUGHES_MD5` | Obsolete key-exchange ALG_ID, never used for hashing |
| `CERT_MD5_HASH_PROP_ID` | Reads a cached cert property (optional rule; no parity elsewhere) |
| UUID v3: `boost::uuids::name_generator_md5`, `QUuid::createUuidV3` | MD5 inside UUID generation; Java `UUID.nameUUIDFromBytes` / Python `uuid.uuid3` are not counted either |
| User identifiers: `md5` variables/fields/functions, `md5sum_of`, `struct FileEntry { std::string md5; }`, a project `util::md5()` that uses SHA-256, `legacy::MD5` struct | Names that merely contain md5; never match bare identifiers without an include/namespace anchor |
| Strings `"md5"` in non-crypto calls (`QSettings::value("md5")`, `"Content-MD5"` header, registry value `L"md5"`) | Only string arguments of the listed crypto calls count |

## Suggested detection rules (LIM terms; suggestion, not a config)

Existing C++ configs only use `Imports` with include paths without extension (e.g. `Cpp.boost-uuid.json` imports
`boost/uuid`); `Methods` matching for C++ is new. Function-style C APIs have no class: use `Import` + `Name` only.

1. **OpenSSL** (`Vendor: OpenSSL`)
   - `Methods` (Import `openssl/evp`, Name): `EVP_md5`. (Import `openssl/md5`, Name): `MD5`, `MD5_Init`,
     `MD5_Update`, `MD5_Final`, `MD5_Transform`. Prefer matching the `MD5_Init`/`MD5_*` names also without the
     `openssl/` import (Openwall snippet, CommonCrypto compat, wolfSSL compat use the same names).
   - `MethodsWithArguments`, Regexp `(?i)^(?:MD5|SSL3-MD5|(?:OID\.)?1\.2\.840\.113549\.2\.5)$` (plus, optionally,
     `(?i)^(?:RSA-MD5|md5WithRSAEncryption)$` for `EVP_get_digestbyname` only): `EVP_MD_fetch` (arg 1),
     `EVP_get_digestbyname` (arg 0), `EVP_Q_digest` (arg 1), `EVP_Q_mac` (arg 3), `EVP_DigestSignInit_ex` /
     `EVP_DigestVerifyInit_ex` (arg 2), `OSSL_PARAM_construct_utf8_string` (arg 1, only when arg 0 is
     `OSSL_MAC_PARAM_DIGEST`/`OSSL_KDF_PARAM_DIGEST`/`"digest"` - if two-argument conditions are not supported, the
     arg-1 regex alone is still MD5-specific). Also argument regex `^(?:SN_md5|LN_md5|OSSL_DIGEST_NAME_MD5)$` for the
     macro form, and `^NID_md5$` for `EVP_get_digestbynid` (arg 0).
   - Do not match: `EVP_md5_sha1`, `EVP_rc4_hmac_md5`, `"MD5-SHA1"`.
2. **Qt** (`Vendor: Qt`) - `MethodsWithArguments`, Regexp `^(?:\w+::)*(?:QCryptographicHash|Hash\w*)::Md5$` or simply
   `^(?:\w+::)*Md5$` on the `Algorithm` argument of: `QCryptographicHash` ctor (arg 0), `QCryptographicHash::hash`
   (arg 1), `QCryptographicHash::hashInto` (arg 2), `QMessageAuthenticationCode` ctor (arg 0, mac),
   `QMessageAuthenticationCode::hash` (arg 2, mac), `QMessageAuthenticationCode::hashInto` (arg 3, mac),
   `QPasswordDigestor::deriveKeyPbkdf1/2` (arg 0). Imports: `QCryptographicHash`, `QtCore/QCryptographicHash`,
   `qcryptographichash` (and the QMessageAuthenticationCode / QPasswordDigestor equivalents). The regex must not match
   `Md4`.
3. **Standalone md5.h** (`Vendor: md5`) - `Methods` by Name (Import = any include whose last segment is `md5`, or no
   import constraint): `MD5Init`, `MD5Update`, `MD5Final`, `MD5End`, `MD5Data`, `MD5File`, `MD5FileChunk`,
   `MD5_Init`, `MD5_Update`, `MD5_Final`, `md5_init`, `md5_append`, `md5_finish`, `md5_update`, `md5_final`.
   Zedwood only with the `md5` include: Name `md5` (free function), class `MD5` ctor and `hexdigest`/`finalize`.
   Boost: Import `boost/uuid/detail/md5`, Class `boost::uuids::detail::md5` (any member or ctor); do not match
   `boost/uuid/name_generator_md5`.
4. **Windows** (`Vendor: Microsoft`) - argument regex `^(?:CALG_MD5)$` on `CryptCreateHash` (arg 1) and
   `CryptHashCertificate` (arg 1); `^(?:BCRYPT_MD5_ALGORITHM|NCRYPT_MD5_ALGORITHM|L"MD5")$` (case-insensitive on the
   literal) on `BCryptOpenAlgorithmProvider` (arg 1) and `CryptHashCertificate2` (arg 0);
   `^BCRYPT_(?:HMAC_)?MD5_ALG_HANDLE$` on `BCryptHash` / `BCryptCreateHash` / `BCryptDeriveKeyPBKDF2` (arg 0).
   Struct-field forms (`HMAC_INFO.HashAlgid = CALG_MD5`, `BCRYPT_PKCS1_PADDING_INFO{BCRYPT_MD5_ALGORITHM}`) need a
   "macro referenced anywhere" rule: matching the identifiers `CALG_MD5`, `BCRYPT_MD5_ALGORITHM`,
   `BCRYPT_MD5_ALG_HANDLE`, `BCRYPT_HMAC_MD5_ALG_HANDLE`, `NCRYPT_MD5_ALGORITHM` wherever they appear is simpler and
   has no known false positives.
5. **Crypto++** (`Vendor: Crypto++`) - Imports `cryptopp/md5`, `crypto++/md5` (MD5 is the only algorithm in that
   header, so an import rule alone is precise); or type references `^(?:CryptoPP::)?(?:Weak1?::)?MD5$` anywhere,
   including template arguments of `HMAC<>` (mac), `HKDF<>`, `PKCS5_PBKDF1<>`, `PKCS5_PBKDF2_HMAC<>`, `PKCS12_PBKDF<>`.
   A bare `MD5` type must be anchored to the Crypto++ include, or user `struct MD5` types will match.

## Other implementations

Facts verified against headers; no samples.

- **Mbed TLS** 2.28 / 3.6 (`mbedtls/md5`, `mbedtls/md`, `psa/crypto`): `mbedtls_md5_context`, `mbedtls_md5_init`,
  `mbedtls_md5_starts[_ret]`, `mbedtls_md5_update[_ret]`, `mbedtls_md5_finish[_ret]`, `mbedtls_md5[_ret]` one-shot
  (`_ret` names in 2.28, plain names in 3.x; 2.28's plain names are `MBEDTLS_DEPRECATED`); `MBEDTLS_MD_MD5` with
  `mbedtls_md_info_from_type` / `mbedtls_md_setup(..., hmac=1)` (HMAC-MD5) / `mbedtls_md_info_from_string("MD5")`;
  PSA `PSA_ALG_MD5`, `PSA_ALG_HMAC(PSA_ALG_MD5)`. In TF-PSA-Crypto / Mbed TLS 4 `md5.h` moved to `mbedtls/private/`.
- **Poco** (`Poco/MD5Engine`, `Poco/HMACEngine`, `Poco/PBKDF2Engine`, `Poco/Crypto/DigestEngine`):
  `Poco::MD5Engine`, `Poco::HMACEngine<Poco::MD5Engine>`, `Poco::PBKDF2Engine<Poco::HMACEngine<Poco::MD5Engine>>`
  (template-argument shapes); `Poco::Crypto::DigestEngine("MD5")` forwards the name to OpenSSL
  `EVP_get_digestbyname` (so OpenSSL's names/aliases apply).
- **Apple CommonCrypto** (`CommonCrypto/CommonDigest`, `CommonCrypto/CommonHMAC`): `CC_MD5(data, len, md)`,
  `CC_MD5_Init/Update/Final`, `CC_MD5_CTX` (all `API_DEPRECATED` since macOS 10.15 / iOS 13); `CCHmac(kCCHmacAlgMD5,
  ...)` / `CCHmacInit(&ctx, kCCHmacAlgMD5, ...)`. With `COMMON_DIGEST_FOR_OPENSSL` defined, `MD5_Init` etc. are macros
  for the `CC_` functions. `CCKeyDerivationPBKDF` has no MD5 PRF.
- **libgcrypt** 1.12.2 (`gcrypt`): `GCRY_MD_MD5` (1) in `gcry_md_open`, `gcry_md_hash_buffer[s]`, `gcry_kdf_derive(...,
  GCRY_KDF_PBKDF2, GCRY_MD_MD5, ...)`; `GCRY_MD_FLAG_HMAC` or `GCRY_MAC_HMAC_MD5` (106) for HMAC;
  `gcry_md_map_name("MD5")`. Rejected in FIPS mode.
- **Nettle** 4.0 (`nettle/md5`, `nettle/hmac`): `struct md5_ctx`, `md5_init`/`md5_update`/`md5_digest` (macros for
  `nettle_md5_*`), `nettle_md5` (`struct nettle_hash`), `struct hmac_md5_ctx`, `hmac_md5_set_key/update/digest`.
  `md5_init`/`md5_update` collide with the Conte/Deutsch snippet names (all MD5).
- **wolfSSL** (`wolfssl/wolfcrypt/md5`, `wolfssl/wolfcrypt/hash`, `wolfssl/wolfcrypt/hmac`): `wc_Md5`, `wc_InitMd5[_ex]`,
  `wc_Md5Update`, `wc_Md5Final`, `wc_Md5Hash[_ex]`, `WC_MD5` in `wc_HmacSetKey(&hmac, WC_MD5, ...)` / `wc_Hash(WC_HASH_TYPE_MD5, ...)`;
  OpenSSL compat layer reuses OpenSSL names.
- **Botan** 3.x: `Botan::HashFunction::create[_or_throw]("MD5")` (exact, case-sensitive), `MessageAuthenticationCode::create("HMAC(MD5)")`,
  `KDF::create("HKDF(MD5)")`, `PasswordHashFamily::create("PBKDF2(MD5)")` - string-named only (`botan/hash`, `botan/mac`, `botan/kdf`, `botan/pwdhash`).
- **libsodium**: no MD5.

## Compile checks

| Sample | Checked how |
|---|---|
| `openssl/*.cpp` | `c++ -std=c++20 -fsyntax-only -Wall -Wno-deprecated-declarations` against Homebrew OpenSSL 3.5.2: clean. String names/aliases, `EVP_Q_mac(... "md5" ...)` and HKDF-MD5 verified by running a probe against libcrypto 3.5.2 |
| `cryptopp/*.cpp` | same, against Crypto++ 8.9.0 headers: clean (`md5_cryptopp_noweak.cpp` gives md5.h's intended `#warning`) |
| `windows/*.cpp` | `clang++ -fsyntax-only --target=x86_64-w64-windows-gnu` against mingw-w64 master headers (2026-12-25) with tiny local stand-ins for `<vector>`/`<memory>`/`<cstring>`: clean apart from ignored `#pragma comment`. **Not** compiled against the Microsoft Windows SDK; names also checked on learn.microsoft.com |
| `standalone/{rfc1321-bsd,plumb,deutsch,openwall,conte,zedwood}/use_md5.cpp` | against their own `md5.h` (declarations written from the upstream header texts): clean |
| `standalone/boost-uuid/use_md5.cpp`, `standalone/not_md5.cpp` | against the subset of Boost `develop` headers they include (uuid, config, assert, throw_exception, type_traits), fetched to the scratchpad: clean |
| `qt/*.cpp` | **not compile-checked** (no Qt locally); every call checked against qtbase `dev` and `5.15` `qcryptographichash.h`, `qmessageauthenticationcode.h`, `qpassworddigestor.h`. `md5_into_buffer` needs Qt 6.8+ |

Header copies used for checking live only in the session scratchpad; nothing was installed. The `CMakeLists.txt`
files were not exercised.

## Sources

- LIM configs: `src/Lim.Common/Resources/FrameworkUsagesExtractors/{Java,Kotlin,Scala,Go.Go,Node,Python,Rust,Dotnet}.Md5CryptographyAlgorithm.json`,
  `Dotnet.HmacMd5CryptographyAlgorithm.json`, `Node.RsaSignature.json`, `Node.Rc4CryptographyAlgorithm.json`
- OpenSSL: local `/opt/homebrew/opt/openssl@3/include/openssl/{evp,md5,obj_mac,core_names,hmac,kdf,ssl}.h`;
  https://docs.openssl.org/3.5/man3/EVP_DigestInit/ , https://docs.openssl.org/3.5/man7/EVP_MD-MD5/ ,
  https://docs.openssl.org/3.5/man3/EVP_Q_digest/ (EVP_Q_mac in EVP_MAC), https://docs.openssl.org/3.5/man7/EVP_KDF-HKDF/
- BoringSSL: https://github.com/google/boringssl/blob/main/include/openssl/digest.h , https://github.com/google/boringssl/blob/main/include/openssl/md5.h
- Qt: https://github.com/qt/qtbase/blob/dev/src/corelib/tools/qcryptographichash.h ,
  https://github.com/qt/qtbase/blob/5.15/src/corelib/tools/qcryptographichash.h ,
  https://github.com/qt/qtbase/blob/dev/src/corelib/tools/qmessageauthenticationcode.h ,
  https://github.com/qt/qtbase/blob/dev/src/network/ssl/qpassworddigestor.h , https://doc.qt.io/qt-6/qcryptographichash.html
- Standalone: RFC 1321 https://www.rfc-editor.org/rfc/rfc1321.txt ; FreeBSD https://github.com/freebsd/freebsd-src/blob/main/sys/sys/md5.h ;
  libmd https://gitlab.freedesktop.org/libbsd/libmd/-/blob/main/include/md5.h ; Plumb copy https://github.com/ossec/ossec-hids/blob/master/src/os_crypto/md5/md5.h ;
  Openwall copy https://github.com/openwall/john/blob/bleeding-jumbo/src/md5.h ; Conte https://github.com/B-Con/crypto-algorithms/blob/master/md5.h ;
  Thilo/zedwood http://www.zedwood.com/article/cpp-md5-function
- Boost: https://github.com/boostorg/uuid/blob/develop/include/boost/uuid/detail/md5.hpp (and tag boost-1.85.0), `boost/uuid/name_generator_md5.hpp`
- Windows: mingw-w64 `mingw-w64-headers/include/{wincrypt,bcrypt,ncrypt}.h`;
  https://learn.microsoft.com/windows/win32/seccrypto/alg-id , https://learn.microsoft.com/windows/win32/seccng/cng-algorithm-identifiers ,
  https://learn.microsoft.com/windows/win32/seccng/cng-algorithm-pseudo-handles , https://learn.microsoft.com/windows/win32/api/wincrypt/nf-wincrypt-cryptcreatehash
- Crypto++: https://github.com/weidai11/cryptopp/blob/master/md5.h , `hmac.h`, `hkdf.h`, `pwdbased.h`, `cryptlib.h` (8.9.0)
- Mbed TLS: https://github.com/Mbed-TLS/mbedtls/blob/v2.28.10/include/mbedtls/md5.h , https://github.com/Mbed-TLS/mbedtls/blob/v3.6.5/include/mbedtls/md5.h ,
  `include/mbedtls/md.h`, `include/psa/crypto_values.h` (v3.6.5)
- Poco: https://github.com/pocoproject/poco/blob/main/Foundation/include/Poco/MD5Engine.h , `HMACEngine.h`, `PBKDF2Engine.h`,
  `Crypto/include/Poco/Crypto/DigestEngine.h`, `Crypto/src/DigestEngine.cpp`
- CommonCrypto: local macOS SDK `usr/include/CommonCrypto/{CommonDigest,CommonHMAC,CommonKeyDerivation}.h`
- libgcrypt / Nettle: local `/opt/homebrew/include/gcrypt.h` (1.12.2), `/opt/homebrew/include/nettle/{md5,hmac}.h` (4.0)
- wolfSSL: https://github.com/wolfSSL/wolfssl/blob/master/wolfssl/wolfcrypt/md5.h , `hash.h`, `hmac.h`
- Botan: https://github.com/randombit/botan/blob/master/src/lib/hash/hash.cpp , `src/lib/mac/mac.cpp`, `src/lib/kdf/kdf.cpp`
