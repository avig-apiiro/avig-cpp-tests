# SHA-1 from C++ - detection research

## Summary

SHA-1 (FIPS 180-1, 1995) is a 160-bit Merkle-Damgard hash. Practical collisions exist since 2017 (SHAttered) and
chosen-prefix collisions since 2020, so it is broken for signatures and certificates, but C++ code still uses it
everywhere: the RFC 6455 WebSocket handshake (`Sec-WebSocket-Accept`), HOTP/TOTP (RFC 4226/6238, HMAC-SHA1),
certificate thumbprints, OCSP CertIDs, PBKDF2-HMAC-SHA1 (WPA2, PKCS#12, legacy password storage), OAEP defaults,
checksums and cache keys. LIM label: `"algorithm": "SHA-1"`. No key length, mode or padding properties; the only
property any existing config sets is .NET's `CryptoFunction` (`digest` for plain SHA-1, `mac` for HMAC-SHA1).

Parity with existing configs (`*Sha1CryptographyAlgorithm.json`, `Dotnet.HmacSha1CryptographyAlgorithm.json`):
**HMAC-SHA1, HKDF-SHA1 and PBKDF2-HMAC-SHA1 are all labeled SHA-1.** Go matches `hmac.New(sha1.New)` and
`hkdf.Key/Extract/Expand/New(sha1.New)`; Node matches `createHash`/`createHmac`/`hash`/`pbkdf2[Sync]`/`hkdf[Sync]`
with `^(sha)-?1$` / `^(SHA)-?1$`, WebCrypto `digest("SHA-1")` and HMAC `importKey/generateKey` with SHA-1, plus
crypto-js `SHA1`/`HmacSHA1`; Python matches `hashlib.sha1`, `hashlib.new`/`pbkdf2_hmac`/`file_digest`,
`hmac.new`/`digest`/`HMAC` with `(?i)^(?:hashlib\.)?sha[-_]?1$()`; Rust matches `Sha1::new/digest`, `Hmac<Sha1>`,
ring `SHA1_FOR_LEGACY_USE_ONLY` / `HMAC_SHA1_FOR_LEGACY_USE_ONLY`, `openssl::MessageDigest::sha1`; Java/Kotlin/Scala
match `MessageDigest.getInstance("SHA"|"SHA-1"|"SHA1"|OID 1.3.14.3.2.26|MessageDigestAlgorithms.SHA_1)` and
Commons-Codec/Guava `sha1*`; .NET has two configs (`SHA1` with `CryptoFunction=digest`, `HMACSHA1` with
`CryptoFunction=mac`), both label SHA-1. No config uses a `kdf` CryptoFunction value - leave it unset for KDF uses.
Signature-algorithm strings that combine SHA-1 with a signature scheme (`SHA1withRSA`, `RSA-SHA1`,
`sha1WithRSAEncryption`, `dsaWithSHA1`) go to the **RSA/DSA/ECDSA** labels, not SHA-1 (see `Scala.RsaSignature.json`,
`Scala.Dsa.json`, `Node.RsaSignature.json`). UUID v5 helpers are not counted in any language.

**Important cross-library difference for the bare name "SHA":** in Java and in Crypto++ <= 5.6.5 (`CryptoPP::SHA`),
Windows CryptoAPI (`CALG_SHA`) and Mbed TLS (`mbedtls_md_info_from_string("SHA")`) it means SHA-1; in OpenSSL it is
**SHA-0** (`SN_sha` "SHA", `NID_sha` 41, `EVP_sha()` removed in 1.1.0; `EVP_get_digestbyname("SHA")` returns NULL in
3.x). Do not port Java's `^(SHA)(?:-?1)?$` regex to OpenSSL rules.

Traps: **SHA-2/SHA-3 siblings** sharing headers and prefixes (`EVP_sha256`, `CALG_SHA_256`, `Sha256`, `SHA256`,
`SHACAL2`), **MD5-SHA1** (`EVP_md5_sha1`, `"MD5-SHA1"`, `CALG_SSL3_SHAMD5`), **SHA-0** (`"SHA"` in OpenSSL,
`szOID_OIWSEC_sha`), stitched TLS ciphers (`EVP_aes_128_cbc_hmac_sha1` - AES label), TLS cipher strings, UUID v5
generators, and the huge number of non-crypto `sha1` identifiers for **git object ids** (`git_oid`, `GIT_OID_SHA1`,
`commit.sha1`). See [False-positive traps](#false-positive-traps).

## Libraries chosen

GitHub code-search counts (`"<symbol>" language:C++`, 2026-12-26; case-insensitive, so `SHA1_CTX` = `sha1_ctx`):
`EVP_sha1` 14192, `QCryptographicHash::Sha1` 11024, `SHA1_Init` 10592, `SHA1_CTX` 7392, `SHA1Update` 4380,
`SHA1Init` 4348, `mbedtls/sha1.h` 2776, `cryptopp/sha.h` 2672 (shared with SHA-2), `boost::uuids::detail::sha1`
2632, `mbedtls_sha1` 2560, `CALG_SHA1` 2304, `boost/uuid/detail/sha1.hpp` 1948, `name_generator_sha1` 1916,
`SHA1Engine` 1872, `BCRYPT_SHA1_ALGORITHM` 1532, `CC_SHA1` 1470, `CryptoPP::SHA1` 1252 (undercounts: most Crypto++
code uses `using namespace CryptoPP`), `PKCS5_PBKDF2_HMAC_SHA1` 1012, `Poco/SHA1Engine.h` 893, `GCRY_MD_SHA1` 318,
`kCCHmacAlgSHA1` 194, `wc_InitSha` 113, `SHA1DCInit` 14.

| Library | Version checked | Header(s) (as LIM sees them) | Why chosen |
|---|---|---|---|
| OpenSSL 3.x (+ 1.1.1, BoringSSL, LibreSSL deltas) | 3.5.2 headers + runtime (Homebrew) | `openssl/evp`, `openssl/sha`, `openssl/hmac`, `openssl/kdf`, `openssl/core_names`, `openssl/obj_mac`, `openssl/rsa`, `openssl/x509`, `openssl/ocsp` | Top count for both the EVP getter and the low-level API; on every distro |
| Qt 5.15 / 6.x | Qt 5.15.2 headers (local), qtbase `dev` headers | `QCryptographicHash` / `QtCore/QCryptographicHash` / `qcryptographichash`, `QMessageAuthenticationCode`, `QtNetwork/QPasswordDigestor`, `QtNetwork/QSslCertificate` | Second-highest single symbol; the default hashing API of every Qt app |
| Standalone vendored SHA-1 (Steve Reid `sha1.h` / BSD `<sha1.h>`, vog/sha1 `sha1.hpp`) + Boost.Uuid `detail::sha1` + Boost.Beast `detail::sha1_context` | clibs/sha1, vog/sha1, OpenBSD `include/sha1.h`; Boost 1.82 (local) and `develop` | `sha1` (usually `#include "sha1.h"` / `"sha1.hpp"`, any directory), `boost/uuid/detail/sha1`, `boost/beast/core/detail/sha1` | Together the third-largest share (`SHA1Init`/`SHA1Update` 4.4k, `SHA1_CTX` 7.4k, Boost 2.6k): copying a sha1.c into the tree is very common |
| Windows CryptoAPI + CNG | mingw-w64 master headers (2026-12-25); learn.microsoft.com | `wincrypt`, `bcrypt`, `ncrypt` | `CALG_SHA1` + `BCRYPT_SHA1_ALGORITHM` ~3.8k; the OS API for Windows-native C++ |
| Crypto++ | 8.9.0 (`CRYPTOPP_VERSION 890`); `sha.h` of 5.6.5/6.0.0/7.0.0 tags | `cryptopp/sha` (Debian/Ubuntu: `crypto++/sha`), `cryptopp/hmac`, `cryptopp/hkdf`, `cryptopp/pwdbased`, `cryptopp/rsa`, `cryptopp/eccrypto` | Dominant pure-C++ crypto library; SHA-1 named by type with heavy template use (the C++-specific shapes); same five groups as the MD5 research |

Close runners-up (facts only, no samples) in [Other implementations](#other-implementations): Mbed TLS (2.8k, ties
with Crypto++ by include count but is a C API with the same shape as the vendored snippets), Poco (1.9k), Apple
CommonCrypto (1.5k), libgcrypt, Nettle, wolfSSL, Botan, sha1dc/git/libgit2. libsodium has no SHA-1.

## Per-library detection facts

### OpenSSL 3.x (and 1.1.1)

Samples: `openssl/sha1_evp.cpp`, `openssl/sha1_lowlevel.cpp`, `openssl/sha1_mac_kdf.cpp`, `openssl/not_sha1.cpp`.

SHA-1 is in the **default** and FIPS providers (not legacy). Everything is compiled out under `OPENSSL_NO_SHA1`
(practically never). All symbols are global C functions/macros (no namespace).

Named by symbol:

| Symbol | Header | Notes |
|---|---|---|
| `EVP_sha1()` | `openssl/evp` | The getter. Appears directly in `EVP_DigestInit_ex`, `EVP_Digest`, `HMAC`, `HMAC_Init_ex`, `EVP_DigestSignInit`/`VerifyInit`, `EVP_PKEY_CTX_set_signature_md`, `EVP_PKEY_CTX_set_rsa_oaep_md`, `EVP_PKEY_CTX_set_rsa_mgf1_md`, `EVP_PKEY_CTX_set_hkdf_md`, `PKCS5_PBKDF2_HMAC`, `EVP_BytesToKey`, `X509_digest`, `X509_pubkey_digest`, `X509_sign`, `OCSP_cert_to_id`, `BIO_set_md` - matching the getter call alone catches all of these. Also taken as a function pointer (`DigestGetter g = EVP_sha1;`) and hidden in macros (`#define APP_MD EVP_sha1()`) |
| `SHA1(d, n, md)` | `openssl/sha` | One-shot; **not** deprecated in 3.x |
| `SHA1_Init`, `SHA1_Update`, `SHA1_Final`, `SHA1_Transform` | `openssl/sha` | `OSSL_DEPRECATEDIN_3_0`, still shipped; not deprecated in BoringSSL/LibreSSL. Context type is `SHA_CTX` (no "1") |
| `PKCS5_PBKDF2_HMAC_SHA1(pass, passlen, salt, saltlen, iter, keylen, out)` | `openssl/evp` | Dedicated PBKDF2-HMAC-SHA1 function, not deprecated (KDF) |

Named by string or macro (case-insensitive in 3.x; verified at runtime against libcrypto 3.5.2):

| Accepted name | `EVP_MD_fetch` | `EVP_get_digestbyname` |
|---|---|---|
| `SHA1`, `sha1`, `Sha1`, `SHA-1`, `sha-1`, `SSL3-SHA1`, `1.3.14.3.2.26` | yes | yes |
| `RSA-SHA1`, `RSA-SHA1-2`, `sha1WithRSAEncryption` | no | yes (signature names resolve to the digest) |
| `SHA`, `sha`, `SHA-160`, `SHA160`, `SHA0`, `DSA-SHA1`, `HMAC-SHA1`, `ecdsa-with-SHA1` | no | no |
| `MD5-SHA1` | yes, but it is the MD5-SHA1 digest | same |

Macros: `OSSL_DIGEST_NAME_SHA1` = `"SHA1"` (`openssl/core_names`), `SN_sha1` = `"SHA1"`, `LN_sha1` = `"sha1"`,
`NID_sha1` = 64 (`openssl/obj_mac`). String-taking functions and their name argument (0-based):
`EVP_MD_fetch` (1), `EVP_get_digestbyname` (0), `EVP_get_digestbynid` (0, `NID_sha1`), `EVP_Q_digest` (1),
`EVP_Q_mac` (3, digest name; arg 1 is `"HMAC"`), `EVP_DigestSignInit_ex` / `EVP_DigestVerifyInit_ex` (2),
`EVP_PKEY_CTX_set_rsa_oaep_md_name` / `EVP_PKEY_CTX_set_rsa_mgf1_md_name` / `EVP_PKEY_CTX_set_signature_md_name`
(1), and `OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST | OSSL_KDF_PARAM_DIGEST | OSSL_SIGNATURE_PARAM_DIGEST
| OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST, "SHA1", 0)` (arg 1; all those keys are the string `"digest"` except OAEP's
`"digest"` too). The C++ shapes seen in the samples: name in a `constexpr const char*`, `char md_name[] = "SHA1"`
passed through `OSSL_PARAM`, `std::unique_ptr<EVP_MD, Deleter>` around `EVP_MD_fetch`.

HMAC / KDF (CryptoFunction): `HMAC(EVP_sha1(), ...)`, `HMAC_Init_ex(..., EVP_sha1(), ...)` (`HMAC_CTX` deprecated
in 3.0), `EVP_MAC_fetch("HMAC")` + `OSSL_MAC_PARAM_DIGEST "SHA1"`, `EVP_Q_mac(..., "HMAC", ..., "sha1", ...)`,
`EVP_DigestSignInit` with an `EVP_PKEY_HMAC` key -> `mac`. `PKCS5_PBKDF2_HMAC_SHA1`, `PKCS5_PBKDF2_HMAC(...,
EVP_sha1(), ...)`, `EVP_KDF_fetch("PBKDF2"|"HKDF")` + `OSSL_KDF_PARAM_DIGEST`, `EVP_PKEY_CTX_set_hkdf_md` -> KDF
(CryptoFunction unset). Everything else (`X509_digest`, `OCSP_cert_to_id`, `EVP_DigestSignInit` with RSA/EC keys,
OAEP md) -> `digest`. `EVP_Q_mac` and `PBKDF2`/`HKDF` with `"SHA-1"`/`"SHA1"` verified at runtime.

Implicit SHA-1 (not detectable from names; listed so nobody expects them): RSA OAEP without
`EVP_PKEY_CTX_set_rsa_oaep_md` (defaults to SHA-1 + MGF1-SHA-1), `RSA_public_encrypt(..., RSA_PKCS1_OAEP_PADDING)`,
`OCSP_cert_to_id(NULL, ...)` (NULL means SHA-1).

BoringSSL: same `EVP_sha1`, `SHA1`, `SHA1_Init/Update/Final/Transform` (undeprecated), `HMAC`, `PKCS5_PBKDF2_HMAC_SHA1`;
no providers, so no `EVP_MD_fetch`/`EVP_Q_*`/`OSSL_PARAM`; `EVP_get_digestbyname("SHA1")` works. LibreSSL tracks the
1.1.1 API. wolfSSL's OpenSSL-compat layer (`wolfssl/openssl/sha`, `wolfssl/openssl/evp`) reuses these names.

### Qt (QtCore / QtNetwork) 5.15 and 6.x

Sample: `qt/sha1_qt.cpp`, `qt/not_sha1.cpp`.

SHA-1 is only ever the enumerator `QCryptographicHash::Sha1` (= 2), passed as an argument. Same in Qt 5 and 6. C++
shapes: `QCryptographicHash::Sha1`, `Hash::Sha1` via `using Hash = QCryptographicHash`, bare `Sha1` after C++20
`using enum QCryptographicHash::Algorithm;`, a `constexpr QCryptographicHash::Algorithm k = QCryptographicHash::Sha1`
constant passed later, `std::make_unique<QCryptographicHash>(QCryptographicHash::Sha1)`, brace-initialized members.

| Call | Algorithm arg (0-based) | CryptoFunction |
|---|---|---|
| `QCryptographicHash(Algorithm)` ctor | 0 | digest |
| `QCryptographicHash::hash(data, Algorithm)` | 1 | digest |
| `QCryptographicHash::hashInto(buffer, data, Algorithm)` (Qt 6.8+) | 2 | digest |
| `QSslCertificate::digest(Algorithm = Md5)` | 0 (default is **MD5**, so only an explicit `Sha1` counts) | digest |
| `QMessageAuthenticationCode(Algorithm, key = {})` ctor | 0 | mac |
| `QMessageAuthenticationCode::hash(message, key, Algorithm)` | 2 | mac |
| `QMessageAuthenticationCode::hashInto(buffer, message, key, Algorithm)` (Qt 6.8+) | 3 | mac |
| `QPasswordDigestor::deriveKeyPbkdf1/deriveKeyPbkdf2(Algorithm, ...)` (QtNetwork) | 0 | KDF (unset) |

Not uses: `hashLength(Sha1)`, `supportsAlgorithm(Sha1)` (6.5+), `QUuid::createUuidV5` (UUID v5),
`QDtlsClientVerifier::GeneratorParameters` (defaults to Sha1 implicitly; an explicit `QCryptographicHash::Sha1` there
would match the enumerator rule, which is fine), `QWebSocket` (SHA-1 handshake inside Qt). Enumerators that must not
match: `Sha224`, `Sha256`, `Sha384`, `Sha512`, `Sha3_*`, `RealSha3_*`, `Keccak_*`, `Blake2b_160`/`Blake2s_160`
(160-bit, not SHA-1), `Md4`, `Md5`.

### Standalone vendored SHA-1 and Boost

Samples: `standalone/reid/{sha1.h,use_sha1.cpp}`, `standalone/vog/{sha1.hpp,use_sha1.cpp}`,
`standalone/boost-uuid/use_sha1.cpp`, `standalone/boost-beast/use_sha1.cpp`, `standalone/not_sha1.cpp`.

The include is a project-relative `"sha1.h"` / `"sha1.hpp"` (`sha1`, `util/sha1`, `third_party/sha1/sha1`; BSD:
`<sha1.h>`, libbsd: `<bsd/sha1.h>`... libmd: `<sha1.h>`), so an Import-anchored rule must match any include path whose
last segment is `sha1`.

| Variant | Context type | Functions | Seen in |
|---|---|---|---|
| Steve Reid public domain (clibs/sha1) | `SHA1_CTX` | `SHA1Init`, `SHA1Update`, `SHA1Final(digest, ctx)`, `SHA1Transform(state, block)`, one-shot `SHA1(hash_out, str, len)` (clibs only; same name as OpenSSL's `SHA1(d, n, md)` - still SHA-1) | Redis, Mosquitto, countless WebSocket servers and embedded projects |
| OpenBSD/FreeBSD/NetBSD `<sha1.h>`, libmd, libbsd | `SHA1_CTX` | Reid names + `SHA1End`, `SHA1File`, `SHA1Data`, `SHA1Pad` | BSD userland, ports |
| vog/sha1 (C++ translation of Reid) | `class SHA1` (global namespace) | `SHA1()`, `update(const std::string&)`, `update(std::istream&)`, `final()`, `static from_file(filename)` | very common header-only C++ SHA-1; base of Beast's |
| Boost.Uuid `boost/uuid/detail/sha1.hpp` | `boost::uuids::detail::sha1` (class), `sha1::digest_type` (`unsigned char[20]` since 1.86, `unsigned int[5]` before) | `reset`, `process_byte`, `process_block(begin, end)`, `process_bytes(buf, n)`, `get_digest(digest)` | "free" header-only SHA-1 despite `detail`; `boost/compute/detail/sha1.hpp` wraps it |
| Boost.Beast `boost/beast/core/detail/sha1.hpp` | `boost::beast::detail::sha1_context` | free functions `boost::beast::detail::init(ctx)`, `update(ctx, msg, size)`, `finish(ctx, digest)`; constants in namespace `boost::beast::detail::sha1` | Beast WebSocket; app code that already links Beast |

Name collisions inside this group are all SHA-1 (`SHA1_CTX` is Reid, BSD, sha1dc), so they need no disambiguation.
The vog class name `SHA1` is generic (also `CryptoPP::SHA1` and project types): require the `sha1` include or the
distinctive members `final()` / `from_file()`. Beast's `init`/`update`/`finish` are generic: match the
`sha1_context` type. Not a use: `boost::uuids::name_generator_sha1` and its aliases `name_generator` /
`name_generator_latest` (UUID v5, `boost/uuid/name_generator_sha1`, `boost/uuid/name_generator`).

### Windows CryptoAPI (wincrypt.h) and CNG (bcrypt.h / ncrypt.h)

Samples: `windows/sha1_capi.cpp`, `windows/sha1_cng.cpp`, `windows/not_sha1.cpp`.

| Identifier | Value | Header | Used in |
|---|---|---|---|
| `CALG_SHA1` | 0x8004 | `wincrypt` | `CryptCreateHash(prov, CALG_SHA1, ...)` (arg 1), `CryptHashCertificate(0, CALG_SHA1, ...)` (arg 1), `HMAC_INFO::HashAlgid` (mac) |
| `CALG_SHA` | 0x8004 (same; `ALG_SID_SHA == ALG_SID_SHA1 == 4`) | `wincrypt` | older spelling, **is** SHA-1 |
| `szOID_OIWSEC_sha1` | `"1.3.14.3.2.26"` | `wincrypt` | `CRYPT_ALGORITHM_IDENTIFIER::pszObjId` in `CRYPT_SIGN_MESSAGE_PARA.HashAlgorithm` (`CryptSignMessage`), `CryptSignAndEncodeCertificate`, `CRYPT_HASH_MESSAGE_PARA` |
| `BCRYPT_SHA1_ALGORITHM` | `L"SHA1"` | `bcrypt` | `BCryptOpenAlgorithmProvider(&h, ..., flags)` (arg 1; `BCRYPT_ALG_HANDLE_HMAC_FLAG` in arg 3 -> mac), `CryptHashCertificate2` (arg 0), `BCRYPT_PKCS1_PADDING_INFO::pszAlgId`, `BCRYPT_OAEP_PADDING_INFO::pszAlgId`, `BCRYPT_PSS_PADDING_INFO::pszAlgId`, `BCryptBuffer{KDF_HASH_ALGORITHM}` for `BCryptDeriveKey` |
| `NCRYPT_SHA1_ALGORITHM` | `= BCRYPT_SHA1_ALGORITHM` | `ncrypt` | NCrypt padding infos |
| `BCRYPT_SHA1_ALG_HANDLE` | `(BCRYPT_ALG_HANDLE)0x31` (Win10+) | `bcrypt` | `BCryptHash` / `BCryptCreateHash` (arg 0) |
| `BCRYPT_HMAC_SHA1_ALG_HANDLE` | `(BCRYPT_ALG_HANDLE)0xa1` (Win10+) | `bcrypt` | `BCryptHash` (mac), `BCryptDeriveKeyPBKDF2` (arg 0, KDF) |
| literal `L"SHA1"` | | | `BCryptOpenAlgorithmProvider(&h, L"SHA1", ...)` |

Optional / not counted (parity with the MD5 research): `CERT_SHA1_HASH_PROP_ID` / `CERT_HASH_PROP_ID` (3) with
`CertGetCertificateContextProperty` reads the thumbprint (Windows computes SHA-1 on demand if not cached);
`CERT_FIND_SHA1_HASH` / `CERT_FIND_HASH` looks a certificate up by a thumbprint the caller already has;
`DSA_HASH_ALGORITHM_SHA1` (enum in `BCRYPT_DSA_KEY_BLOB_V2`, DSA key parameter).

### Crypto++ 8.9.0

Samples: `cryptopp/sha1_cryptopp.cpp`, `cryptopp/sha1_cryptopp_legacy.cpp`, `cryptopp/not_sha1.cpp`.

`CryptoPP::SHA1` (class, `cryptopp/sha.h`, `StaticAlgorithmName()` = `"SHA-1"`). The header also declares `SHA224`,
`SHA256`, `SHA384`, `SHA512`, so **an import rule on `cryptopp/sha` is not SHA-1-specific** (unlike `cryptopp/md5`).
Crypto++ <= 5.6.5 had `typedef SHA1 SHA;` in sha.h (removed in 6.0; verified in the tags), so old code spells it
`CryptoPP::SHA` / `HMAC<SHA>` - here bare `SHA` is SHA-1.

Shapes (all type references; the type is the signal wherever it appears):
- object / member / `new SHA1` behind `std::unique_ptr<HashTransformation>` / `using Sha1 = CryptoPP::SHA1` /
  plain `SHA1` after `using namespace CryptoPP` / argument of `HashFilter` -> digest;
- template argument of `HMAC<SHA1>` -> mac; `HKDF<SHA1>`, `PKCS5_PBKDF1<SHA1>`, `PKCS5_PBKDF2_HMAC<SHA1>`,
  `PKCS12_PBKDF<SHA1>` -> KDF;
- template argument of signature/encryption schemes: `RSASS<PKCS1v15, SHA1>`, `RSASS<PSS, SHA1>`,
  `RSAES<OAEP<SHA1>>`, `ECDSA<ECP, SHA1>`, `DSA2<SHA1>`, `ECIES<ECP, SHA1>` -> digest (SHA-1 is explicitly chosen);
- typedefs in `rsa.h` that only say "SHA": `RSAES_OAEP_SHA_Encryptor`/`Decryptor` (= `RSAES<OAEP<SHA1>>`),
  `RSASSA_PKCS1v15_SHA_Signer`/`Verifier` (= `RSASS<PKCS1v15,SHA1>`) -> stretch rule.

Implicit SHA-1 (template defaults / typedefs, not named): `CryptoPP::DSA` (= `DSA2<SHA1>`), `ECIES<ECP>` / `DLIES<>` /
`ECDH`-MQV `ECHMQV160` (default `HASH = SHA1`), `LegacyEncryptorWithMAC` (`LegacyHashModule` = SHA1). The modern
`DefaultEncryptorWithMAC` uses SHA-256.

## False-positive traps

| Trap | Why it must not be SHA-1 |
|---|---|
| SHA-2/SHA-3 siblings: `EVP_sha224/256/384/512`, `EVP_sha512_256`, `"SHA256"`, `CALG_SHA_256`, `BCRYPT_SHA256_ALGORITHM`, `QCryptographicHash::Sha256`, `Sha3_256`, `RealSha3_*`, `Keccak_*`, `CryptoPP::SHA256`, `SHA3_256`, `SHAKE128` | Different algorithms, same prefix; never match `^SHA`, `Sha\d+`, `CALG_SHA.*` or `EVP_sha\d+` |
| `CryptoPP::SHACAL2` | Block cipher whose name starts with SHA |
| `Blake2b_160` / `Blake2s_160`, `RIPEMD160` | Other 160-bit hashes |
| OpenSSL `"SHA"`, `SN_sha`, `NID_sha`; `szOID_OIWSEC_sha` (`1.3.14.3.2.18`) | SHA-0. The OID is a prefix of `szOID_OIWSEC_sha1`, so anchor it |
| MD5-SHA1: `EVP_md5_sha1`, `"MD5-SHA1"`, `SN_md5_sha1`, `CALG_SSL3_SHAMD5` | Concatenated TLS 1.0/1.1 handshake digest; anchor name regexes (`^SHA-?1$`) |
| `EVP_aes_128_cbc_hmac_sha1` / `EVP_aes_256_cbc_hmac_sha1`, `"AES-128-CBC-HMAC-SHA1"` | Stitched TLS cipher, AES label (see `crypto/aes`) |
| TLS strings: `SSL_CTX_set_cipher_list(ctx, "HIGH:!SHA1")`, `SSL_CTX_set1_sigalgs_list(ctx, "RSA+SHA256")` | TLS configuration (TLS CBOM, not EncryptionAlgorithm) |
| `NID_sha1WithRSAEncryption` / `szOID_RSA_SHA1RSA` compared to a certificate's signature algorithm; `OBJ_nid2sn(NID_sha1)` | Inspection / lookup, no hashing |
| `SHA_DIGEST_LENGTH`, `SHA1_DIGEST_LENGTH`, `CC_SHA1_DIGEST_LENGTH`, `SHA1::DIGESTSIZE`, `QCryptographicHash::hashLength(Sha1)`, `supportsAlgorithm(Sha1)` | Constants / size queries; they sit next to real uses anyway |
| `SHA_CTX` alone | OpenSSL context type shared with removed SHA-0 functions; match the `SHA1_*` calls instead |
| UUID v5: `boost::uuids::name_generator_sha1`, `name_generator`, `name_generator_latest`, `QUuid::createUuidV5`, `Poco::UUIDGenerator::createFromName` | SHA-1 inside UUID generation; Java/Python UUID helpers are not counted either |
| git object ids: `git_oid`, `GIT_OID_SHA1` (libgit2 `git_oid_t`), `git_oid_fromstr`, `Commit::sha1`, `parse_sha1_hex()`, 40-hex-char strings | Identifiers of git objects, no hashing by the caller |
| `CERT_SHA1_HASH_PROP_ID`, `CERT_FIND_SHA1_HASH` | Thumbprint property read / lookup (optional rule) |
| User identifiers: `sha1` variables/fields/functions (`util::sha1()` that is not SHA-1), `git::Sha1`, `ObjectId::sha1`; strings `"sha1"` in settings, `"X-Hub-Signature"` | Never match bare identifiers without an include/namespace anchor |
| `EVP_PKEY_CTX_set_rsa_padding(..., RSA_PKCS1_OAEP_PADDING)` without an md, `OCSP_cert_to_id(NULL, ...)`, `CryptoPP::DSA`, Poco `RSADigestEngine(key)` | SHA-1 by default but not named in code; out of scope for name-based rules |

## Suggested detection rules (LIM terms; suggestion, not a config)

Existing C++ configs only use `Imports` with include paths without extension; `Methods` matching for C++ is new.
Function-style C APIs have no class: use `Import` + `Name` only. All rules: `AdditionalProperties.algorithm =
"SHA-1"`; set `CryptoFunction` like .NET (`digest` / `mac`, unset for KDFs) if the C++ config set splits them.

1. **OpenSSL** (`Vendor: OpenSSL`)
   - `Methods` (Import `openssl/evp`, Name): `EVP_sha1`, `PKCS5_PBKDF2_HMAC_SHA1`. (Import `openssl/sha`, Name):
     `SHA1`, `SHA1_Init`, `SHA1_Update`, `SHA1_Final`, `SHA1_Transform`. Also match the `EVP_sha1` identifier when it
     is not called (function pointer) and inside macro bodies if the extractor expands them.
   - `MethodsWithArguments`, Regexp `(?i)^(?:SHA-?1|SSL3-SHA1|(?:OID\.)?1\.3\.14\.3\.2\.26)$` (optionally
     `(?i)^(?:RSA-SHA1(?:-2)?|sha1WithRSAEncryption)$` for `EVP_get_digestbyname` only - but parity says those are RSA):
     `EVP_MD_fetch` (arg 1), `EVP_get_digestbyname` (arg 0), `EVP_Q_digest` (arg 1), `EVP_Q_mac` (arg 3, mac),
     `EVP_DigestSignInit_ex` / `EVP_DigestVerifyInit_ex` (arg 2), `EVP_PKEY_CTX_set_rsa_oaep_md_name` /
     `EVP_PKEY_CTX_set_rsa_mgf1_md_name` / `EVP_PKEY_CTX_set_signature_md_name` (arg 1),
     `OSSL_PARAM_construct_utf8_string` (arg 1, only when arg 0 is a `*_PARAM_DIGEST` macro or `"digest"`; if
     two-argument conditions are not supported, the arg-1 regex alone is still SHA-1-specific). Also argument regex
     `^(?:SN_sha1|LN_sha1|OSSL_DIGEST_NAME_SHA1)$` for the macro form and `^NID_sha1$` for `EVP_get_digestbynid`.
   - Never `^SHA$` (SHA-0 here). Do not match `EVP_md5_sha1`, `EVP_aes_*_cbc_hmac_sha1`, `"MD5-SHA1"`.
2. **Qt** (`Vendor: Qt`) - `MethodsWithArguments`, Regexp `^(?:\w+::)*Sha1$` on the `Algorithm` argument of the calls in
   the Qt table above (ctor of `QCryptographicHash` arg 0, `QCryptographicHash::hash` arg 1, `hashInto` arg 2,
   `QSslCertificate::digest` arg 0, `QMessageAuthenticationCode` ctor arg 0 (mac), `::hash` arg 2 (mac), `::hashInto`
   arg 3 (mac), `QPasswordDigestor::deriveKeyPbkdf1/2` arg 0). Simpler alternative with no known false positive:
   match the enumerator `QCryptographicHash::Sha1` (or `<alias>::Sha1`) wherever it is referenced, excluding the
   `hashLength` / `supportsAlgorithm` arguments. Imports: `QCryptographicHash`, `QtCore/QCryptographicHash`,
   `qcryptographichash` (+ the QMessageAuthenticationCode / QPasswordDigestor / QSslCertificate equivalents). The
   regex must not match `Sha1\w+` or `Sha\d{3}`.
3. **Standalone + Boost** (`Vendor: sha1` / `Boost`) - `Methods` by Name (Import = any include whose last segment is
   `sha1`, or no import constraint): `SHA1Init`, `SHA1Update`, `SHA1Final`, `SHA1Transform`, `SHA1End`, `SHA1File`,
   `SHA1Data`, `SHA1DCInit`, `SHA1DCUpdate`, `SHA1DCFinal`. vog: only with the `sha1` include - class `SHA1` ctor and
   `final` / `from_file`. Boost: Import `boost/uuid/detail/sha1`, Class `boost::uuids::detail::sha1` (any member or
   ctor); Import `boost/beast/core/detail/sha1`, type `boost::beast::detail::sha1_context`. Do not match
   `boost/uuid/name_generator_sha1` / `boost/uuid/name_generator`.
4. **Windows** (`Vendor: Microsoft`) - argument regex `^CALG_SHA1?$` on `CryptCreateHash` (arg 1) and
   `CryptHashCertificate` (arg 1); `^(?:BCRYPT_SHA1_ALGORITHM|NCRYPT_SHA1_ALGORITHM|L"SHA1")$` (case-insensitive on
   the literal) on `BCryptOpenAlgorithmProvider` (arg 1) and `CryptHashCertificate2` (arg 0);
   `^BCRYPT_(?:HMAC_)?SHA1_ALG_HANDLE$` on `BCryptHash` / `BCryptCreateHash` / `BCryptDeriveKeyPBKDF2` (arg 0).
   Struct-field forms (`HMAC_INFO.HashAlgid = CALG_SHA1`, `BCRYPT_PKCS1_PADDING_INFO{BCRYPT_SHA1_ALGORITHM}`,
   `BCRYPT_OAEP_PADDING_INFO.pszAlgId`, `KDF_HASH_ALGORITHM` buffers, `HashAlgorithm.pszObjId = szOID_OIWSEC_sha1`)
   need a "macro referenced anywhere" rule: matching the identifiers `CALG_SHA1`, `CALG_SHA`, `BCRYPT_SHA1_ALGORITHM`,
   `BCRYPT_SHA1_ALG_HANDLE`, `BCRYPT_HMAC_SHA1_ALG_HANDLE`, `NCRYPT_SHA1_ALGORITHM`, `szOID_OIWSEC_sha1` wherever they
   appear is simpler and has no known false positives (exact identifiers; `CALG_SHA_256` and `szOID_OIWSEC_sha` are
   different tokens).
5. **Crypto++** (`Vendor: Crypto++`) - type references `^(?:CryptoPP::)?SHA1$` anywhere (including template arguments
   of `HMAC<>` (mac), `HKDF<>`, `PKCS5_PBKDF1<>`, `PKCS5_PBKDF2_HMAC<>`, `PKCS12_PBKDF<>`, `RSASS<>`, `RSAES<OAEP<>>`,
   `ECDSA<>`, `DSA2<>`, `ECIES<>`), plus legacy `^CryptoPP::SHA$` / bare `SHA` inside a Crypto++ TU, plus stretch
   typedefs `RSAES_OAEP_SHA_(?:En|De)cryptor`, `RSASSA_PKCS1v15_SHA_(?:Signer|Verifier)`. Anchor a bare `SHA1` to the
   `cryptopp/*` / `crypto++/*` include, or vog's `class SHA1` and user types will match. An import rule on
   `cryptopp/sha` alone over-matches (SHA-2 lives there too).

## Other implementations

Facts verified against headers; no samples.

- **Mbed TLS** 3.6 (`mbedtls/sha1`, `mbedtls/md`, `psa/crypto`): `mbedtls_sha1_context`, `mbedtls_sha1_init`,
  `mbedtls_sha1_starts`, `mbedtls_sha1_update`, `mbedtls_sha1_finish`, one-shot `mbedtls_sha1(input, ilen, output)`,
  `mbedtls_internal_sha1_process`, `mbedtls_sha1_clone/free` (2.28: `_ret` variants, plain names deprecated);
  `MBEDTLS_MD_SHA1` with `mbedtls_md_info_from_type` / `mbedtls_md_setup(..., hmac=1)` (HMAC-SHA1) /
  `mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA1, ...)`; `mbedtls_md_info_from_string("SHA1")` and `"SHA"`
  ("compatibility fallback", so here `SHA` is SHA-1); PSA `PSA_ALG_SHA_1`, `PSA_ALG_HMAC(PSA_ALG_SHA_1)`. In
  TF-PSA-Crypto / Mbed TLS 4 `sha1.h` moved to `mbedtls/private/`.
- **Poco** (`Poco/SHA1Engine`, `Poco/HMACEngine`, `Poco/PBKDF2Engine`, `Poco/Crypto/DigestEngine`,
  `Poco/Crypto/RSADigestEngine`): `Poco::SHA1Engine`, `Poco::HMACEngine<Poco::SHA1Engine>`,
  `Poco::PBKDF2Engine<Poco::HMACEngine<Poco::SHA1Engine>>` (template-argument shapes); `Poco::Crypto::DigestEngine("SHA1")`
  forwards the name to OpenSSL (OpenSSL's names apply); `Poco::Crypto::RSADigestEngine(key, RSADigestEngine::DIGEST_SHA1)`
  - and `DIGEST_SHA1` is the **default** of that ctor (implicit). `UUIDGenerator::createFromName(ns, name, sha1Engine)`
  is UUID v5 (trap, although it names `SHA1Engine`).
- **Apple CommonCrypto** (`CommonCrypto/CommonDigest`, `CommonCrypto/CommonHMAC`, `CommonCrypto/CommonKeyDerivation`):
  `CC_SHA1(data, len, md)`, `CC_SHA1_Init/Update/Final`, `CC_SHA1_CTX` (not deprecated, unlike `CC_MD5`);
  `CCHmac(kCCHmacAlgSHA1, ...)` / `CCHmacInit(&ctx, kCCHmacAlgSHA1, ...)` (mac); `CCKeyDerivationPBKDF(kCCPBKDF2, ...,
  kCCPRFHmacAlgSHA1, ...)` (KDF). With `COMMON_DIGEST_FOR_OPENSSL`, `SHA1_Init`/`SHA_CTX` are macros for the `CC_`
  names (so the OpenSSL name rule covers them).
- **libgcrypt** 1.12 (`gcrypt`): `GCRY_MD_SHA1` (2) in `gcry_md_open`, `gcry_md_hash_buffer[s]`, `gcry_kdf_derive(...,
  GCRY_KDF_PBKDF2, GCRY_MD_SHA1, ...)`; `GCRY_MD_FLAG_HMAC` or `GCRY_MAC_HMAC_SHA1` (105) for HMAC;
  `gcry_md_map_name("SHA1")`.
- **Nettle** (`nettle/sha1`, `nettle/hmac`, `nettle/pbkdf2`): `struct sha1_ctx`, `sha1_init`/`sha1_update`/`sha1_digest`
  (macros for `nettle_sha1_*`), `nettle_sha1` (`struct nettle_hash`), `struct hmac_sha1_ctx`,
  `hmac_sha1_set_key/update/digest`, `pbkdf2_hmac_sha1`.
- **wolfSSL** (`wolfssl/wolfcrypt/sha`, `wolfssl/wolfcrypt/hash`, `wolfssl/wolfcrypt/hmac`): SHA-1 is spelled **`Sha`
  without the 1**: `wc_Sha`, `wc_InitSha[_ex]`, `wc_ShaUpdate`, `wc_ShaFinal`, `wc_ShaHash`, `WC_SHA`
  (= `WC_HASH_TYPE_SHA`) in `wc_HmacSetKey(&hmac, WC_SHA, ...)` / `wc_Hash(WC_HASH_TYPE_SHA, ...)`; OpenSSL compat
  layer reuses OpenSSL names. (`wc_Sha256` etc. are SHA-2 - anchor `wc_Sha(?:Update|Final|Hash|Free|...)` exactly.)
- **Botan**: Botan 3 `Botan::HashFunction::create[_or_throw]("SHA-1")` (exact, case-sensitive, the only accepted
  spelling), class `Botan::SHA_1` (`botan/hash`; the class header is internal). Botan 2 also accepted `"SHA-160"` and
  `"SHA1"` and named the class `Botan::SHA_160`. `MessageAuthenticationCode::create("HMAC(SHA-1)")`,
  `KDF::create("HKDF(SHA-1)")`, `PasswordHashFamily::create("PBKDF2(SHA-1)")`.
- **sha1dc / git / libgit2**: Marc Stevens' collision-detecting SHA-1 (`lib/sha1.h`, used by git and libgit2):
  `SHA1_CTX`, `SHA1DCInit`, `SHA1DCUpdate`, `SHA1DCFinal`, `SHA1DCSetSafeHash` - real SHA-1 uses, rare in C++ (14
  hits). libgit2's public API is object ids only (`git_oid`, `GIT_OID_SHA1` in `git2/oid`) - trap, not a use.
- **libsodium**: no SHA-1.

## Compile checks

| Sample | Checked how |
|---|---|
| `openssl/*.cpp` | `c++ -std=c++20 -fsyntax-only -Wall -Wno-deprecated-declarations` against Homebrew OpenSSL 3.5.2: clean. String names/aliases (table above), `EVP_Q_mac(... "sha1" ...)`, `EVP_Q_digest("SHA1")`, PBKDF2 with `"SHA-1"` and HKDF with `"SHA1"` verified by running a probe against libcrypto 3.5.2 |
| `qt/*.cpp` | `-std=c++20 -fsyntax-only -Wall` against Qt **5.15.2** headers (local Anaconda copy): clean. The Qt 6-only parts are `#if`-guarded (`hashInto` 6.8+, `supportsAlgorithm` 6.5+, `Blake2b_160` 6.0+) and were checked only against qtbase `dev` headers, not compiled |
| `cryptopp/*.cpp` | same, against Crypto++ 8.9.0 headers: clean. The 5.x branch of `sha1_cryptopp_legacy.cpp` (`CryptoPP::SHA`) is preprocessed out under 8.9 and was checked only against the 5.6.5 `sha.h` |
| `windows/*.cpp` | `clang++ -fsyntax-only --target=x86_64-w64-windows-gnu` against mingw-w64 master headers (2026-12-25) with tiny local stand-ins for `<vector>`/`<memory>`/`<cstring>`: clean apart from ignored `#pragma comment` and a warning inside mingw's `combaseapi.h`. **Not** compiled against the Microsoft Windows SDK; names also checked on learn.microsoft.com |
| `standalone/reid/use_sha1.cpp`, `standalone/vog/use_sha1.cpp` | against their own headers (declarations copied from clibs/sha1 and vog/sha1): clean |
| `standalone/boost-uuid/use_sha1.cpp`, `standalone/boost-beast/use_sha1.cpp`, `standalone/not_sha1.cpp` | against Boost 1.82 (local Anaconda copy, `digest_type` = `unsigned int[5]`): clean; `boost-uuid` and `not_sha1.cpp` also against the Boost `develop` uuid headers (`digest_type` = `unsigned char[20]`) fetched to the scratchpad: clean |

Header copies used for checking live only in the session scratchpad; nothing was installed. The `CMakeLists.txt`
files were not exercised.

## Sources

- LIM configs: `src/Lim.Common/Resources/FrameworkUsagesExtractors/{Java,Kotlin,Scala,Go.Go,Node,Python,Rust,Dotnet}.Sha1CryptographyAlgorithm.json`,
  `Dotnet.HmacSha1CryptographyAlgorithm.json`, `Scala.RsaSignature.json`, `Scala.Dsa.json`
- OpenSSL: local `/opt/homebrew/opt/openssl@3/include/openssl/{evp,sha,obj_mac,core_names,hmac,kdf,rsa,x509,ocsp}.h`;
  https://docs.openssl.org/3.5/man3/EVP_DigestInit/ , https://docs.openssl.org/3.5/man7/EVP_MD-SHA1/ ,
  https://docs.openssl.org/3.5/man3/EVP_Q_digest/ , https://docs.openssl.org/3.5/man7/EVP_KDF-PBKDF2/ ,
  https://docs.openssl.org/3.5/man7/EVP_KDF-HKDF/
- BoringSSL: https://github.com/google/boringssl/blob/main/include/openssl/digest.h , https://github.com/google/boringssl/blob/main/include/openssl/sha.h
- Qt: https://github.com/qt/qtbase/blob/dev/src/corelib/tools/qcryptographichash.h ,
  https://github.com/qt/qtbase/blob/dev/src/corelib/tools/qmessageauthenticationcode.h ,
  https://github.com/qt/qtbase/blob/dev/src/network/ssl/qpassworddigestor.h ,
  https://github.com/qt/qtbase/blob/dev/src/network/ssl/qsslcertificate.h ,
  https://github.com/qt/qtbase/blob/dev/src/corelib/plugin/quuid.h , https://doc.qt.io/qt-6/qcryptographichash.html
- Standalone: https://github.com/clibs/sha1/blob/master/sha1.h , https://github.com/vog/sha1/blob/master/sha1.hpp ,
  https://github.com/openbsd/src/blob/master/include/sha1.h ,
  https://github.com/cr-marcstevens/sha1collisiondetection/blob/master/lib/sha1.h
- Boost: https://github.com/boostorg/uuid/blob/develop/include/boost/uuid/detail/sha1.hpp ,
  https://github.com/boostorg/uuid/blob/boost-1.85.0/include/boost/uuid/detail/sha1.hpp ,
  https://github.com/boostorg/uuid/blob/develop/include/boost/uuid/name_generator_sha1.hpp ,
  https://github.com/boostorg/beast/blob/develop/include/boost/beast/core/detail/sha1.hpp
- Windows: mingw-w64 `mingw-w64-headers/include/{wincrypt,bcrypt,ncrypt}.h`;
  https://learn.microsoft.com/en-us/windows/win32/seccrypto/alg-id ,
  https://learn.microsoft.com/en-us/windows/win32/seccng/cng-algorithm-identifiers ,
  https://learn.microsoft.com/en-us/windows/win32/seccng/cng-algorithm-pseudo-handles
- Crypto++: https://github.com/weidai11/cryptopp/blob/CRYPTOPP_8_9_0/sha.h , `rsa.h`, `gfpcrypt.h`, `eccrypto.h`,
  `default.h` at the same tag; https://github.com/weidai11/cryptopp/blob/CRYPTOPP_5_6_5/sha.h (the `SHA` typedef)
- Other: https://github.com/Mbed-TLS/mbedtls/blob/mbedtls-3.6/include/mbedtls/sha1.h ,
  https://github.com/Mbed-TLS/mbedtls/blob/mbedtls-3.6/library/md.c ,
  https://github.com/pocoproject/poco/blob/main/Foundation/include/Poco/SHA1Engine.h ,
  https://github.com/pocoproject/poco/blob/main/Foundation/include/Poco/UUIDGenerator.h , local macOS SDK
  `CommonCrypto/{CommonDigest,CommonHMAC,CommonKeyDerivation}.h`, local Homebrew `gcrypt.h`, `nettle/{sha1,hmac,pbkdf2}.h`,
  `git2/oid.h`; https://github.com/wolfSSL/wolfssl/blob/master/wolfssl/wolfcrypt/sha.h ,
  https://github.com/randombit/botan/blob/master/src/lib/hash/hash.cpp ,
  https://github.com/randombit/botan/blob/release-2/src/lib/hash/hash.cpp
