# SHA-384 from C++ - detection research

## Summary

SHA-384 (FIPS 180-4) is SHA-512 with a different initial hash value, truncated to 384 bits. It is the hash of the
CNSA suite and of the TLS `*_SHA384` cipher suites (TLS 1.3 `TLS_AES_256_GCM_SHA384` uses HKDF-SHA384), and the
usual partner of P-384 ECDSA and of RSA-PSS at 3072+ bits. In C++ it shows up as plain digests, HMAC-SHA384 (JWT
HS384, API signing), HKDF/PBKDF2/TLS-PRF with SHA-384, and as the digest of X.509 / ECDSA / RSA signatures. LIM label:
`"algorithm": "SHA-384"`. There are no key length, mode or padding properties; the only property any existing config
sets is .NET's `CryptoFunction` (`digest` for SHA384, `mac` for HMACSHA384).

Because SHA-384 *is* SHA-512 internally, most C/C++ libraries give it no context type of its own: OpenSSL/BoringSSL
`SHA384_Init(SHA512_CTX *)`, CommonCrypto `CC_SHA384_Init(CC_SHA512_CTX *)`, Nettle `#define sha384_ctx sha512_ctx`,
wolfSSL `typedef struct wc_Sha512 wc_Sha384`, and Mbed TLS has **no SHA-384 function at all** - it is
`mbedtls_sha512_starts(ctx, /*is384=*/1)`. **Only the init/one-shot call (or the getter/enum/string) decides; the
context type and the update/final calls are shared with SHA-512.** Verified at runtime: `SHA384_Init` +
`SHA512_Update` + `SHA512_Final` produces a SHA-384 digest; `SHA512_Init` + `SHA384_Update` + `SHA384_Final` a SHA-512
one (libcrypto 3.5.2).

Parity with existing configs (`*Sha384CryptographyAlgorithm.json`, `Dotnet.HmacSha384CryptographyAlgorithm.json`):
**HMAC-SHA384, HKDF-SHA384 and PBKDF2-HMAC-SHA384 are all labeled SHA-384.** Go matches `sha512.New384`/`Sum384` and
`hmac.New` / `hkdf.Key|Extract|Expand|New` with `sha512.New384` or `crypto.SHA384.New`; Node matches
`createHash`/`createHmac`/`hash`/`hkdf[Sync]`/`pbkdf2[Sync]` with `^(SHA)(?:2-|-)?384$` and `^(sha)(?:2-|-)?384$`
(two case variants), WebCrypto `digest("SHA-384")` and HMAC `generateKey`/`importKey` with hash `SHA-384`, crypto-js
`SHA384`/`HmacSHA384`, noble `sha384`; Python matches `hashlib.sha384`, `hashlib.new`/`file_digest`/`pbkdf2_hmac`,
`hmac.new`/`digest`/`HMAC` with `(?i)^(?:hashlib\.)?sha2?[-_]?384$`, PyCryptodome `SHA384.new`, `cryptography`
`hashes.SHA384`; Rust matches `sha2::Sha384::new/digest/new_with_prefix/default`, `Hmac<Sha384>`, `SimpleHmac<Sha384>`,
ring `digest::SHA384` / `hmac::HMAC_SHA384`, `openssl::MessageDigest::sha384`; Java/Kotlin/Scala match
`MessageDigest.getInstance("SHA-384"|"SHA384"|"sha-384"|"sha384"|OID 2.16.840.1.101.3.4.2.2|MessageDigestAlgorithms.SHA_384)`,
`Mac`/`KeyGenerator`/`SecretKeySpec` `"HmacSHA384"`, `SecretKeyFactory` `"PBKDF2WithHmacSHA384"`, commons-codec /
Guava / BouncyCastle helpers; .NET has two configs (`SHA384*` + `IncrementalHash.CreateHash(SHA384)` with
`CryptoFunction=digest`, `HMACSHA384` + `IncrementalHash.CreateHMAC(SHA384)` with `CryptoFunction=mac`). No config uses
a `kdf` CryptoFunction - leave CryptoFunction unset for KDF uses. **Signature-algorithm names go to the signature
label, not SHA-384**: Java/Scala `SHA384withRSA` / `SHA384withECDSA` are in `Scala.RsaSignature.json` /
`Scala.Ecdsa.json`, Node/Scala `EC_SIGN_P384_SHA384` in the ECDSA configs, Rust P-384 signing in
`Rust.P384DigitalSignature.json` (`SignatureSpec: SHA384withECDSA`). By contrast, a SHA-384 *object or getter* passed
into a signature API (Rust `openssl::MessageDigest::sha384()`, Go `sha512.Sum384` before `ecdsa.Sign`) is matched as
SHA-384 because it is the same symbol as a plain digest; the C++ samples follow that split (`EVP_sha384()` in
`EVP_DigestSignInit` = SHA-384; `NID_sha384WithRSAEncryption` / `"SHA384withRSA"`-style names = not SHA-384).

Traps: **SHA-512** (same context, same functions in Mbed TLS with `is384 = 0`), **SHA-512/224 and SHA-512/256**
(`EVP_sha512_224`, `"SHA512-224"`, `PSA_ALG_SHA_512_256`), **SHA3-384 / Keccak-384** (every regex like `SHA.?384` or
`Sha\w*384` matches `SHA3-384`, `Sha3_384`, `SHA3_384`, `RealSha3_384`; OpenSSL even resolves `"RSA-SHA3-384"`),
**BLAKE2b-384**, the **P-384 curve** (`NID_secp384r1`, `"P-384"`, `MBEDTLS_ECP_DP_SECP384R1`, `BCRYPT_ECDSA_P384_ALGORITHM`
- EC label, `384` is the field size), **TLS cipher-suite strings/ids** (`TLS_AES_256_GCM_SHA384`,
`ECDHE-ECDSA-AES256-GCM-SHA384`, `MBEDTLS_TLS1_3_AES_256_GCM_SHA384`), signature NIDs/OIDs, `*_DIGEST_LENGTH`
constants, and Subresource-Integrity `"sha384-"` strings (see [False-positive traps](#false-positive-traps)).

## Libraries chosen

GitHub code-search counts (`"<symbol>" language:C++`, 2026-12-26; case-insensitive, so `SHA384_Init` = `sha384_init`):
`EVP_sha384` 6224, `SHA384_Init` 2044, `SHA384_Final` 1800, `SHA384_CTX` 1098, `HMAC<SHA384>` 906 (+
`HMAC<CryptoPP::SHA384>` 75), `MBEDTLS_MD_SHA384` 509, `QCryptographicHash::Sha384` 491, `CALG_SHA_384` 408,
`BCRYPT_SHA384_ALGORITHM` 391, `SHA384Init` 351, `"SHA384_Init" "sha2.h"` 349, `CC_SHA384` 331, `"SHA384_Init"
"openssl/sha.h"` 308, `CryptoPP::SHA384` 193, `GCRY_MD_SHA384` 172, `kCCHmacAlgSHA384` 127, `mbedtls_sha512_starts`
121 (SHA-384 and SHA-512 together), `"HashFunction::create" "SHA-384"` 117 (Botan), `SHA2Engine384` 64,
`SHA2Engine::SHA_384` 29, `wc_Sha384` 37.

| Library | Version checked | Header(s) (as LIM sees them) | Why chosen |
|---|---|---|---|
| OpenSSL 3.x (+ 1.1.1, BoringSSL, LibreSSL deltas) | 3.5.2 headers + runtime (Homebrew); BoringSSL main `include/openssl/{digest,sha2}.h` + `crypto/digest/digest_extra.cc` | `openssl/evp`, `openssl/sha` (BoringSSL also `openssl/sha2`), `openssl/hmac`, `openssl/kdf`, `openssl/core_names`, `openssl/obj_mac`, `openssl/x509` | By far the top count for both the EVP getter and the low-level API; on every distro |
| Crypto++ | 8.9.0 (`CRYPTOPP_VERSION 890`) | `cryptopp/sha` (Debian/Ubuntu: `crypto++/sha`), `cryptopp/hmac`, `cryptopp/hkdf`, `cryptopp/pwdbased`, `cryptopp/eccrypto`, `cryptopp/pssr`, `cryptopp/drbg` | ~1.2k (`HMAC<SHA384>` + `CryptoPP::SHA384`); dominant pure-C++ library, SHA-384 named by type, heavy template use |
| Windows CryptoAPI + CNG | mingw-w64 master headers (2026-12-25); learn.microsoft.com | `wincrypt`, `bcrypt`, `ncrypt` | `CALG_SHA_384` + `BCRYPT_SHA384_ALGORITHM` ~800; the OS API for Windows-native C++ |
| Mbed TLS 3.6 LTS / 2.28 LTS (+ PSA / TF-PSA-Crypto 1.x) | 3.6.8, 2.28.10 headers and `library/md.c`; TF-PSA-Crypto 1.3.0 headers | `mbedtls/sha512`, `mbedtls/md`, `mbedtls/hkdf`, `mbedtls/pkcs5`, `mbedtls/pk`, `psa/crypto` | ~630 (`MBEDTLS_MD_SHA384` + `mbedtls_sha512_*`); the embedded/IoT default, and the one library where SHA-384 is only a runtime `int` argument |
| Qt 5.15 / 6.x | qtbase `v6.10.1` and `5.15` headers | `QCryptographicHash` / `QtCore/QCryptographicHash` / `qcryptographichash`, `QMessageAuthenticationCode`, `QtNetwork/QPasswordDigestor`, `QtNetwork/QSslCertificate` | 491; the default hashing API of every Qt app; same structure as the MD5 research |

Close runners-up (facts only, no samples) in [Other implementations](#other-implementations): Apple CommonCrypto (458,
mostly Objective-C++ `.mm`), standalone `sha2.c` copies (Gifford / BSD libmd / OpenBSD - they reuse the OpenSSL
names), libgcrypt, Botan, Poco, Nettle, wolfSSL, Boost.Hash2. libsodium has no SHA-384 (only SHA-256 / SHA-512 /
HMAC-SHA-512-256).

## Per-library detection facts

### OpenSSL 3.x (and 1.1.1, BoringSSL, LibreSSL)

Includes: `openssl/evp`, `openssl/sha` (BoringSSL: `openssl/sha.h` now just includes `openssl/sha2.h`, where the
SHA-2 declarations live), `openssl/hmac`, `openssl/kdf`, `openssl/core_names`, `openssl/params`, `openssl/obj_mac` /
`openssl/objects`, `openssl/x509`. SHA-384 is in the **default** provider. All symbols are global C functions/macros.

Named by symbol:

| Symbol | Header | Notes |
|---|---|---|
| `EVP_sha384()` | `openssl/evp` (BoringSSL `openssl/digest`) | The getter. Appears directly in `EVP_DigestInit_ex`, `EVP_Digest`, `HMAC`, `HMAC_Init_ex`, `EVP_DigestSignInit`, `EVP_PKEY_CTX_set_signature_md`, `EVP_PKEY_CTX_set_rsa_mgf1_md`, `EVP_PKEY_CTX_set_hkdf_md`, `EVP_PKEY_CTX_set_tls1_prf_md`, `PKCS5_PBKDF2_HMAC`, `X509_digest`, `X509_sign`, `X509_REQ_sign`, `BIO_set_md` - matching the getter call alone catches all of these |
| `SHA384(d, n, md)` | `openssl/sha` | one-shot; **not** deprecated in 3.x (BoringSSL: `static inline`) |
| `SHA384_Init`, `SHA384_Update`, `SHA384_Final` | `openssl/sha` | `OSSL_DEPRECATEDIN_3_0` (not deprecated in BoringSSL). Context type is **`SHA512_CTX`** (no `SHA384_CTX` in OpenSSL/BoringSSL/LibreSSL). There is no `SHA384_Transform` - `SHA512_Transform` serves both |
| `NID_sha384` (673), `SN_sha384` "SHA384", `LN_sha384` "sha384", `OSSL_DIGEST_NAME_SHA2_384` "SHA2-384" | `openssl/obj_mac`, `openssl/core_names` | macros used as arguments to `EVP_get_digestbynid` / `EVP_get_digestbyname` / `EVP_MD_fetch` |
| `NID_hmacWithSHA384` (800, LN "hmacWithSHA384") | `openssl/obj_mac` | PBES2 PRF id, e.g. `PKCS5_pbe2_set_iv(cipher, iter, salt, saltlen, iv, NID_hmacWithSHA384)` (PBKDF2-HMAC-SHA384 for PKCS#8/PKCS#12); rare; not accepted by `EVP_MD_fetch` (verified) |

Named by string (verified at runtime against libcrypto 3.5.2):

- `EVP_MD_fetch(libctx, name, propq)` (name = arg 1) accepts `SHA2-384`, `SHA-384`, `SHA384`, OID
  `2.16.840.1.101.3.4.2.2`; **case-insensitive** (`sha-384`, `Sha2-384` work). Rejected: `SHA_384`, `SHA2_384`,
  `SHA-2-384`, `SHA512-384`, `HMAC-SHA384`, `hmacWithSHA384`, `ecdsa-with-SHA384`.
- `EVP_get_digestbyname(name)` (arg 0) accepts the same, plus the signature aliases `RSA-SHA384` and
  `sha384WithRSAEncryption` (both return the SHA-384 digest). In 1.1.1 / LibreSSL / BoringSSL it is case-sensitive and
  knows only `SHA384`, `sha384`, `RSA-SHA384`, `sha384WithRSAEncryption` (BoringSSL `digest_extra.cc` uses `strcmp`);
  `SHA-384` / `SHA2-384` are 3.0 provider names.
- `EVP_get_digestbynid(NID_sha384)`.
- `EVP_Q_digest(libctx, "SHA384", propq, data, len, md, &mdlen)` (name = arg 1, 3.0+).
- `EVP_Q_mac(libctx, "HMAC", propq, "SHA384", params, key, ...)` - digest name is **arg 3** (verified case-insensitive).
- `EVP_DigestSignInit_ex(ctx, pctx, "SHA2-384", libctx, propq, pkey, params)` / `EVP_DigestVerifyInit_ex` - mdname = arg 2.
- `OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST | OSSL_KDF_PARAM_DIGEST | "digest", "SHA-384", 0)` - the
  hash for `EVP_MAC_fetch(.., "HMAC", ..)` and `EVP_KDF_fetch(.., "HKDF"|"PBKDF2"|"TLS1-PRF"|"TLS13-KDF", ..)`. The
  value is often a non-const `char[]` local (the API takes `char *`). HKDF-SHA-384 verified to derive.
- `"SHA3-384"`, `"KECCAK-384"`, `"RSA-SHA3-384"` resolve to **SHA3-384 / Keccak-384**; `"SHA512-224"`,
  `"SHA2-512/224"`, `"SHA-512/224"` to **SHA-512/224** - must not match.

Properties: `CryptoFunction=digest`, or `mac` when the getter/string is an argument of `HMAC`, `HMAC_Init_ex`,
`EVP_Q_mac`, an `EVP_MAC` param, or `EVP_DigestSignInit` with an HMAC key (the last cannot be told apart from an
ECDSA/RSA signature statically - leave it `digest` or unset).

C++ shapes in the samples: `auto md = EVP_sha384();`, function pointer `DigestGetter getter = &EVP_sha384;`,
`std::unique_ptr<EVP_MD, Deleter>` around `EVP_MD_fetch(nullptr, kSha384Name, nullptr)` with
`constexpr const char *kSha384Name = "SHA2-384";`, `SHA512_CTX` as a class member initialised by `SHA384_Init` in
the constructor, `std::make_unique<SHA512_CTX>()` + `SHA384_Init`, `SHA384_Init` followed by `SHA512_Update/Final`,
`EVP_sha384()` nested inside `HMAC(...)`, `X509_sign(...)`, `PKCS5_PBKDF2_HMAC(...)`, `BIO_set_md` (a macro over
`BIO_ctrl`).

### Crypto++ 8.9.0

Includes: `cryptopp/sha` (also `crypto++/sha` on Debian/Ubuntu, and bare `sha` when the Crypto++ dir itself is on
the include path), plus `cryptopp/hmac`, `cryptopp/hkdf`, `cryptopp/pwdbased`, `cryptopp/drbg`, `cryptopp/eccrypto`,
`cryptopp/pssr`, `cryptopp/rsa`. **`sha.h` declares SHA1, SHA224, SHA256, SHA384 and SHA512**, so unlike `md5.h` an
import rule alone is not precise.

- Class `CryptoPP::SHA384` (`IteratedHashWithStaticTransform<word64, BigEndian, 128, 64, SHA384, 48, true>`); its own
  class, not derived from `SHA512` (it only calls `SHA512::Transform`). `StaticAlgorithmName()` returns `"SHA-384"`;
  `DIGESTSIZE` = 48 (constant, not a use). After `using namespace CryptoPP;` it is written bare `SHA384`.
- Named by the type, very often as a **template argument**: `HMAC<SHA384>` (mac), `HKDF<SHA384>`,
  `PKCS5_PBKDF2_HMAC<SHA384>`, `PKCS12_PBKDF<SHA384>`, `PKCS5_PBKDF1<SHA384>` (KDF), `HMAC_DRBG<SHA384, ...>` /
  `Hash_DRBG<SHA384, ...>` (DRBG), `ECDSA<ECP, SHA384>`, `ECDSA_RFC6979<ECP, SHA384>`, `RSASS<PSS, SHA384>`,
  `RSASS<PKCS1v15, SHA384>` (signatures; the EC/RSA label comes from the scheme), `ECHMQV384` / `ECFHMQV384`
  typedefs (`eccrypto.h`, MQV with SHA384 - rare).
- Also as an object passed to `HashFilter(hash, ...)` / `HashVerificationFilter`, a temporary
  `SHA384().CalculateDigest(...)`, behind `std::unique_ptr<HashTransformation>(new SHA384)`, as a data member, or via
  `using Sha384 = CryptoPP::SHA384;`.
- No string-based factory for hashes in Crypto++ core.

### Windows CryptoAPI (wincrypt.h) and CNG (bcrypt.h / ncrypt.h)

Includes: `windows`, `wincrypt`, `bcrypt`, `ncrypt`. All names are macros in the global namespace.

- CryptoAPI: `CALG_SHA_384` (`ALG_CLASS_HASH | ALG_TYPE_ANY | ALG_SID_SHA_384` = 0x800d) as arg 1 of
  `CryptCreateHash(hProv, CALG_SHA_384, 0, 0, &hHash)`, arg 1 of `CryptHashCertificate(hProv, CALG_SHA_384, ...)`, or
  assigned to `HMAC_INFO::HashAlgid` for `CryptCreateHash(hProv, CALG_HMAC, hKey, ...)` (HMAC-SHA384). Needs
  `PROV_RSA_AES` (`MS_ENH_RSA_AES_PROV`); a SHA-384 hash object fed to `CryptDeriveKey` / `CryptSignHash` is the
  usual follow-up. Numeric literals `0x800d`/`32781` are out of scope.
- CNG: `BCRYPT_SHA384_ALGORITHM` (`L"SHA384"`, no dash; `NCRYPT_SHA384_ALGORITHM` is defined as it) as arg 1 of
  `BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA384_ALGORITHM, impl, flags)` - with flags
  `BCRYPT_ALG_HANDLE_HMAC_FLAG` it is HMAC-SHA384; as `BCRYPT_PKCS1_PADDING_INFO::pszAlgId` /
  `BCRYPT_PSS_PADDING_INFO::pszAlgId` for RSA signing (`BCryptSignHash`, `NCryptSignHash`); as arg 0 of
  `CryptHashCertificate2(L"SHA384", ...)`; as the `KDF_HASH_ALGORITHM` `BCryptBuffer` value for `BCryptDeriveKey` /
  `NCryptDeriveKey` (ECDH P-384 secrets) and `BCryptKeyDerivation`. Code also writes the literal `L"SHA384"`
  (case sensitivity of CNG algorithm ids is not documented; match the literal case-insensitively to be safe).
- CNG pseudo-handles (Windows 10+): `BCRYPT_SHA384_ALG_HANDLE` (0x51) and `BCRYPT_HMAC_SHA384_ALG_HANDLE` (0xc1), used
  as arg 0 of `BCryptHash`, `BCryptCreateHash`, `BCryptDeriveKeyPBKDF2` (PBKDF2-HMAC-SHA384).
- `szOID_NIST_sha384` ("2.16.840.1.101.3.4.2.2") names the plain digest in CMS/PKCS#7 code (`CRYPT_ALGORITHM_IDENTIFIER`
  for `CryptSignMessage` / `CryptMsgOpenToEncode`); optional rule, no sample.

Properties: `CryptoFunction=mac` for `BCRYPT_HMAC_SHA384_ALG_HANDLE`, the HMAC flag, or `HMAC_INFO`; `digest` otherwise.

### Mbed TLS 3.6 / 2.28 and PSA Crypto

Includes: `mbedtls/sha512` (3.x and 2.28; in Mbed TLS 4 / TF-PSA-Crypto 1.x it is the private
`mbedtls/private/sha512`), `mbedtls/md`, `mbedtls/hkdf`, `mbedtls/pkcs5`, `mbedtls/pk`, `mbedtls/ecdsa`,
`psa/crypto`. All C functions/macros.

- Low-level: **SHA-384 has no function of its own.** It is the SHA-512 module with the `int is384` argument = 1:
  - 3.x: `mbedtls_sha512_starts(ctx, is384)` (arg 1), `mbedtls_sha512(input, ilen, output, is384)` (arg 3).
  - 2.28: `mbedtls_sha512_starts_ret(ctx, is384)` (arg 1), `mbedtls_sha512_ret(input, ilen, output, is384)` (arg 3);
    the un-suffixed `mbedtls_sha512_starts` / `mbedtls_sha512` exist as `MBEDTLS_DEPRECATED` void wrappers with the
    same argument positions.
  - `is384 = 0` means SHA-512. Context `mbedtls_sha512_context`, `mbedtls_sha512_init/update[_ret]/finish[_ret]/free/clone`
    are shared and must not decide either label. Code writes `1`, `true`, or a named constant/variable (a runtime
    variable cannot be resolved - skip it).
- MD layer: enum `MBEDTLS_MD_SHA384` (0x0a; `mbedtls_md_type_t`) as arg 0 of `mbedtls_md_info_from_type`, of
  `mbedtls_pkcs5_pbkdf2_hmac_ext` (3.x), and as the `md_alg` argument of `mbedtls_pk_sign` / `mbedtls_pk_verify` /
  `mbedtls_ecdsa_write_signature` / `mbedtls_rsa_pkcs1_sign` / `mbedtls_x509write_crt_set_md_alg`; string
  `mbedtls_md_info_from_string("SHA384")` - **exact, case-sensitive** `strcmp` in both 2.28 and 3.6 (`"SHA-384"`,
  `"sha384"` return NULL). HMAC = `mbedtls_md_setup(ctx, info, 1)` + `mbedtls_md_hmac_*`, or `mbedtls_md_hmac(info, ...)`;
  HKDF = `mbedtls_hkdf(info, ...)`; 2.28 PBKDF2 = `mbedtls_pkcs5_pbkdf2_hmac(md_ctx, ...)` with an HMAC md context.
- PSA: `PSA_ALG_SHA_384` (0x0200000a) as arg 0 of `psa_hash_compute` / `psa_hash_setup` / `psa_hash_compare`, and
  wrapped: `PSA_ALG_HMAC(PSA_ALG_SHA_384)` (mac), `PSA_ALG_HKDF(...)`, `PSA_ALG_HKDF_EXTRACT/EXPAND(...)`,
  `PSA_ALG_PBKDF2_HMAC(...)`, `PSA_ALG_TLS12_PRF(...)` (KDF), `PSA_ALG_ECDSA(...)`, `PSA_ALG_DETERMINISTIC_ECDSA(...)`,
  `PSA_ALG_RSA_PSS(...)`, `PSA_ALG_RSA_PKCS1V15_SIGN(...)` (signatures). Matching the identifier `PSA_ALG_SHA_384`
  anywhere catches all; the enclosing macro gives the CryptoFunction.

### Qt (QtCore / QtNetwork) 5.15 and 6.x

Includes: `QCryptographicHash`, `QtCore/QCryptographicHash`, `qcryptographichash` (lowercase real header),
`QMessageAuthenticationCode` / `QtCore/QMessageAuthenticationCode` / `qmessageauthenticationcode`,
`QPasswordDigestor` / `QtNetwork/QPasswordDigestor` / `qpassworddigestor`, `QSslCertificate` /
`QtNetwork/QSslCertificate` / `qsslcertificate`.

SHA-384 is **only ever named by the enumerator `QCryptographicHash::Sha384`** (`enum QCryptographicHash::Algorithm`,
value 5; `Sha512` = 6, `Keccak_384` = 9, `RealSha3_384` = 13, `Sha3_384` = `RealSha3_384` or `Keccak_384` under
`QT_SHA3_KECCAK_COMPAT`, `Blake2b_384` = 17 in Qt 6). Calls that take it - the MD5 research table applies unchanged,
plus `QSslCertificate::digest`:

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
| `QSslCertificate::digest(Algorithm = QCryptographicHash::Md5) const` | arg 0 | digest (certificate fingerprint) |

Not uses: `QCryptographicHash::hashLength(Sha384)`, `supportsAlgorithm(Sha384)`, `algorithm()`. C++ shapes: `using
Hash = QCryptographicHash; Hash hasher(Hash::Sha384);` (argument text `Hash::Sha384`), `constexpr
QCryptographicHash::Algorithm kAlg = QCryptographicHash::Sha384;` then `QCryptographicHash h(kAlg)` (needs constant
propagation), `std::make_unique<QCryptographicHash>(QCryptographicHash::Sha384)`, brace member init
`QCryptographicHash h_{QCryptographicHash::Sha384};`. PBKDF1 with SHA-384 is legal but unrealistic (dkLen <= 48), so the
sample covers only PBKDF2.

## False-positive traps

| Trap | Why it must not be SHA-384 |
|---|---|
| SHA-512: `EVP_sha512`, `SHA512`, `SHA512_Init`, `CALG_SHA_512`, `BCRYPT_SHA512_ALGORITHM`, `MBEDTLS_MD_SHA512`, `QCryptographicHash::Sha512`, `CryptoPP::SHA512`, `mbedtls_sha512(..., 0)`, `mbedtls_sha512_starts(ctx, 0)` | Different IV and length; in Mbed TLS the *same* functions with `is384 = 0` |
| Shared SHA-512 plumbing: `SHA512_CTX`, `SHA512_Update`, `SHA512_Final`, `SHA512_Transform`, `mbedtls_sha512_context`, `mbedtls_sha512_update/finish`, `CC_SHA512_CTX`, `struct sha512_ctx` (Nettle), `wc_Sha512` | Used for both SHA-384 and SHA-512; only the init call decides. Must not produce SHA-512 either when the ctx was `SHA384_Init`ed |
| SHA-512/224, SHA-512/256: `EVP_sha512_224/256`, `"SHA512-224"`, `"SHA2-512/256"`, `PSA_ALG_SHA_512_224/256`, `SHA512_256_Init` (BoringSSL) | Truncated SHA-512 variants (own labels) |
| SHA3-384 / Keccak-384: `EVP_sha3_384`, `"SHA3-384"`, `"KECCAK-384"`, `"RSA-SHA3-384"`, `QCryptographicHash::Sha3_384` / `RealSha3_384` / `Keccak_384`, `CryptoPP::SHA3_384` / `Keccak_384`, `MBEDTLS_MD_SHA3_384`, `PSA_ALG_SHA3_384`, `BCRYPT_SHA3_384_ALG_HANDLE`, `L"SHA3-384"`, `GCRY_MD_SHA3_384` | Different algorithm; any regex with `SHA.?384`, `Sha\w*384` or unanchored `384` matches it. Anchor: `^SHA(?:2-|-)?384$` |
| BLAKE2b-384: `QCryptographicHash::Blake2b_384`, `CryptoPP::BLAKE2b(false, 48)` | Different algorithm with a 384-bit output |
| P-384 curve: `NID_secp384r1`, `"P-384"`, `EVP_EC_gen("P-384")`, `ASN1::secp384r1()`, `MBEDTLS_ECP_DP_SECP384R1`, `BCRYPT_ECDSA_P384_ALGORITHM`, `BCRYPT_ECDH_P384_ALGORITHM` | EC label; `384` is the field size |
| TLS cipher suites: `"TLS_AES_256_GCM_SHA384"`, `"ECDHE-ECDSA-AES256-GCM-SHA384"`, `"ECDSA+SHA384"` sigalgs, `MBEDTLS_TLS1_3_AES_256_GCM_SHA384` | TLS configuration (TLS CBOM), not EncryptionAlgorithm |
| Signature names/NIDs/OIDs compared or looked up: `NID_sha384WithRSAEncryption`, `NID_ecdsa_with_SHA384`, `szOID_RSA_SHA384RSA`, `szOID_ECDSA_SHA384`, `OBJ_nid2sn(NID_sha384)` | Inspection, no hashing; signature names map to RSA/EC labels in other languages |
| `SHA384_DIGEST_LENGTH`, `CC_SHA384_DIGEST_LENGTH`, `SHA384_CBLOCK`, `CryptoPP::SHA384::DIGESTSIZE`, `MBEDTLS_MD_MAX_SIZE`, `QCryptographicHash::hashLength(Sha384)` | Constants / size queries; they sit next to real uses anyway |
| Build-config macros: `MBEDTLS_SHA384_C`, `MBEDTLS_MD_CAN_SHA384`, `PSA_WANT_ALG_SHA_384`, `WOLFSSL_SHA384`, `OPENSSL_NO_SHA512` | `#if` guards, not uses |
| User identifiers: `sha384` variables/fields/functions, `Record::sha384`, `legacy::SHA384`, a project `sha384()` that uses SHA-256 | Names that merely contain sha384; never match bare identifiers without an include/namespace anchor |
| Strings `"sha384"` / `"sha384-"` in non-crypto calls (SRI integrity attributes, `QSettings::value("sha384")`, registry value `L"sha384"`) | Only string arguments of the listed crypto calls count |

## Suggested detection rules (LIM terms; suggestion, not a config)

Existing C++ configs only use `Imports` with include paths without extension; `Methods` matching for C++ is new.
Function-style C APIs have no class: use `Import` + `Name` only. String regex for every string-named API:
`(?i)^(?:SHA(?:2-|-)?384|(?:OID\.)?2\.16\.840\.1\.101\.3\.4\.2\.2)$` - this is Node's `^(SHA)(?:2-|-)?384$` widened
with the OID, and it rejects `SHA3-384`, `SHA512-384`, `SHA-512/224`, `RSA-SHA384`.

1. **OpenSSL** (`Vendor: OpenSSL`)
   - `Methods` (Import `openssl/evp`, Name): `EVP_sha384`. (Import `openssl/sha` or `openssl/sha2`, Name): `SHA384`,
     `SHA384_Init`, `SHA384_Update`, `SHA384_Final`. Prefer matching the `SHA384_*` names also without the `openssl/`
     import (Gifford `sha2.h`, FreeBSD libmd `sha384.h`, CommonCrypto compat and wolfSSL compat use the same names).
     Do **not** add `SHA512_CTX`, `SHA512_Update`, `SHA512_Final`, `SHA512_Transform` to SHA-384 or SHA-512.
   - `MethodsWithArguments` with the string regex above (plus, optionally, `(?i)^(?:RSA-SHA384|sha384WithRSAEncryption)$`
     for `EVP_get_digestbyname` only): `EVP_MD_fetch` (arg 1), `EVP_get_digestbyname` (arg 0), `EVP_Q_digest` (arg 1),
     `EVP_Q_mac` (arg 3, mac), `EVP_DigestSignInit_ex` / `EVP_DigestVerifyInit_ex` (arg 2),
     `OSSL_PARAM_construct_utf8_string` (arg 1, only when arg 0 is `OSSL_MAC_PARAM_DIGEST`/`OSSL_KDF_PARAM_DIGEST`/
     `"digest"` - if two-argument conditions are not supported, the arg-1 regex alone is still SHA-384-specific).
     Also argument regex `^(?:SN_sha384|LN_sha384|OSSL_DIGEST_NAME_SHA2_384)$` for the macro form, `^NID_sha384$` for
     `EVP_get_digestbynid` (arg 0), and optionally `^NID_hmacWithSHA384$` for `PKCS5_pbe2_set_iv[_ex]` (arg 5).
   - CryptoFunction `mac` for `HMAC` / `HMAC_Init_ex` / `EVP_Q_mac` / `OSSL_MAC_PARAM_DIGEST` contexts if the engine
     can see the enclosing call; otherwise `digest`/unset.
2. **Crypto++** (`Vendor: Crypto++`) - type references `^(?:CryptoPP::)?SHA384$` anywhere, including template
   arguments of `HMAC<>` (mac), `HKDF<>`, `PKCS5_PBKDF1<>`, `PKCS5_PBKDF2_HMAC<>`, `PKCS12_PBKDF<>`, `HMAC_DRBG<>`,
   `Hash_DRBG<>`, `ECDSA<,>`, `ECDSA_RFC6979<,>`, `RSASS<,>`. A bare `SHA384` must be anchored to a Crypto++ include
   (`cryptopp/sha`, `crypto++/sha`) - `cryptopp/sha` alone is not enough as an Imports rule because it also declares
   SHA1/224/256/512. Must not match `SHA3_384`.
3. **Windows** (`Vendor: Microsoft`) - argument regex `^CALG_SHA_384$` on `CryptCreateHash` (arg 1) and
   `CryptHashCertificate` (arg 1); `(?i)^(?:BCRYPT_SHA384_ALGORITHM|NCRYPT_SHA384_ALGORITHM|L"SHA384")$` on
   `BCryptOpenAlgorithmProvider` (arg 1) and `CryptHashCertificate2` (arg 0); `^BCRYPT_(?:HMAC_)?SHA384_ALG_HANDLE$` on
   `BCryptHash` / `BCryptCreateHash` / `BCryptDeriveKeyPBKDF2` (arg 0). Struct-field / buffer forms
   (`HMAC_INFO.HashAlgid = CALG_SHA_384`, `BCRYPT_PSS_PADDING_INFO{BCRYPT_SHA384_ALGORITHM, 48}`,
   `BCryptBuffer{.., KDF_HASH_ALGORITHM, BCRYPT_SHA384_ALGORITHM}`) need a "macro referenced anywhere" rule: matching
   the identifiers `CALG_SHA_384`, `BCRYPT_SHA384_ALGORITHM`, `NCRYPT_SHA384_ALGORITHM`, `BCRYPT_SHA384_ALG_HANDLE`,
   `BCRYPT_HMAC_SHA384_ALG_HANDLE` wherever they appear is simpler and has no known false positives. Must not match
   `BCRYPT_SHA3_384_ALG_HANDLE`.
4. **Mbed TLS** (`Vendor: Mbed TLS`) - argument rules on the is384 flag: `mbedtls_sha512_starts` and
   `mbedtls_sha512_starts_ret` (arg 1), `mbedtls_sha512` and `mbedtls_sha512_ret` (arg 3), regex `^(?:1|true)$`
   (optionally a constant resolved to 1); value `0`/`false` is SHA-512 and anything else is unknown. Identifier rules
   (anywhere): `MBEDTLS_MD_SHA384`, `PSA_ALG_SHA_384` - both are unique and cover `mbedtls_md_info_from_type`,
   `mbedtls_pkcs5_pbkdf2_hmac_ext`, `mbedtls_pk_sign`, `psa_hash_compute`, `PSA_ALG_HMAC(...)` etc. String rule:
   `mbedtls_md_info_from_string` (arg 0) `^SHA384$` (exact; the library rejects other spellings). CryptoFunction `mac`
   inside `PSA_ALG_HMAC(...)` or with `mbedtls_md_setup(..., 1)` / `mbedtls_md_hmac`.
5. **Qt** (`Vendor: Qt`) - `MethodsWithArguments`, Regexp `^(?:\w+::)*Sha384$` on the `Algorithm` argument of:
   `QCryptographicHash` ctor (arg 0), `QCryptographicHash::hash` (arg 1), `QCryptographicHash::hashInto` (arg 2),
   `QMessageAuthenticationCode` ctor (arg 0, mac), `QMessageAuthenticationCode::hash` (arg 2, mac),
   `QMessageAuthenticationCode::hashInto` (arg 3, mac), `QPasswordDigestor::deriveKeyPbkdf1/2` (arg 0),
   `QSslCertificate::digest` (arg 0). The regex must be anchored so `Sha3_384`, `RealSha3_384`, `Keccak_384`,
   `Blake2b_384` and `Sha512` never match.

## Other implementations

Facts verified against headers; no samples.

- **Apple CommonCrypto** (`CommonCrypto/CommonDigest`, `CommonCrypto/CommonHMAC`, `CommonCrypto/CommonKeyDerivation`;
  local macOS SDK): `CC_SHA384(data, len, md)`, `CC_SHA384_Init/Update/Final` on **`CC_SHA512_CTX`** (comment: "same
  context struct is used for SHA384 and SHA512"); `CCHmac(kCCHmacAlgSHA384, ...)` / `CCHmacInit(&ctx, kCCHmacAlgSHA384,
  ...)`; `CCKeyDerivationPBKDF(kCCPBKDF2, ..., kCCPRFHmacAlgSHA384, ...)`. With `COMMON_DIGEST_FOR_OPENSSL` defined,
  `SHA384_Init/Update/Final` and `SHA512_CTX` are macros for the `CC_` names.
- **Standalone `sha2.c` copies**: Aaron Gifford's `sha2.h` (`SHA384_Init(SHA384_CTX*)`, `SHA384_Update`,
  `SHA384_Final(digest, ctx)`, `SHA384_End`, `SHA384_Data`; `typedef SHA512_CTX SHA384_CTX`), FreeBSD libmd
  `<sha384.h>` (`SHA384_Init/Update/Final/End/File/FileChunk/Data`, `SHA384_CTX`), OpenBSD / libbsd `<sha2.h>`
  (`SHA384Init`, `SHA384Update`, `SHA384Final`, `SHA384End`, `SHA384Data`, `SHA384File` on `SHA2_CTX`), Olivier Gay's
  `sha2.h` (`sha384_init/update/final`, `sha384(...)`, `sha384_ctx` = `sha512_ctx`). All names are SHA-384-only, so a
  name rule without import is safe; `sha384_init` collides with Nettle's macro (also SHA-384).
- **libgcrypt** 1.12.2 (`gcrypt`): `GCRY_MD_SHA384` (9) in `gcry_md_open`, `gcry_md_hash_buffer[s]`,
  `gcry_kdf_derive(..., GCRY_KDF_PBKDF2, GCRY_MD_SHA384, ...)`; `GCRY_MD_FLAG_HMAC` or `GCRY_MAC_HMAC_SHA384` (104) for
  HMAC; `gcry_md_map_name("SHA384")`. Traps: `GCRY_MD_SHA3_384` (314), `GCRY_MAC_HMAC_SHA3_384`, `GCRY_MD_SHA512_224`.
- **Botan** 3.x (`botan/hash`, `botan/mac`, `botan/kdf`, `botan/pwdhash`, `botan/pubkey`):
  `Botan::HashFunction::create[_or_throw]("SHA-384")` (exact, case-sensitive; no `SHA384` alias in `hash.cpp`),
  `MessageAuthenticationCode::create("HMAC(SHA-384)")`, `KDF::create("HKDF(SHA-384)")`,
  `PasswordHashFamily::create("PBKDF2(SHA-384)")`, padding strings `"EMSA4(SHA-384)"` / `"PSS(SHA-384)"` /
  `"EMSA1(SHA-384)"` / `"SHA-384"` for `PK_Signer`; class `Botan::SHA_384` (`botan/sha2_64.h`, internal in 3.x).
- **Poco** (`Poco/SHA2Engine`, `Poco/HMACEngine`, `Poco/PBKDF2Engine`, `Poco/Crypto/DigestEngine`):
  `Poco::SHA2Engine384` (class; present in 1.12.5 and 1.14.2), `Poco::SHA2Engine(Poco::SHA2Engine::SHA_384)` or
  `SHA2Engine::ALGORITHM::SHA_384` (plain `enum ALGORITHM` in 1.12.5 / 1.14.2, so both spellings compile; `main` made it
  `enum class`, so only the qualified one), `Poco::HMACEngine<Poco::SHA2Engine384>`,
  `Poco::PBKDF2Engine<Poco::HMACEngine<Poco::SHA2Engine384>>`; `Poco::Crypto::DigestEngine("SHA384")` forwards the name
  to OpenSSL `EVP_get_digestbyname` (OpenSSL's names apply). Trap: `SHA_512_224` / `SHA_512_256` enumerators.
- **Nettle** 4.0 (`nettle/sha2`, `nettle/hmac`): `sha384_init`, `sha384_digest` (macros for `nettle_sha384_*`),
  `struct sha384_ctx` (= `sha512_ctx`), **`sha384_update` is `#define`d to `nettle_sha512_update`**; `nettle_sha384`
  (`struct nettle_hash`); `hmac_sha384_set_key`, `hmac_sha384_digest`, `hmac_sha384_update` (= `nettle_hmac_sha512_update`),
  `struct hmac_sha384_ctx` (= `hmac_sha512_ctx`).
- **wolfSSL** (`wolfssl/wolfcrypt/sha512`, `wolfssl/wolfcrypt/hash`, `wolfssl/wolfcrypt/hmac`): `wc_Sha384`
  (`typedef struct wc_Sha512`), `wc_InitSha384[_ex]`, `wc_Sha384Update`, `wc_Sha384Final`, `wc_Sha384Hash[_ex]`,
  `wc_Sha384Free`; `WC_SHA384` in `wc_HmacSetKey(&hmac, WC_SHA384, ...)`, `WC_HASH_TYPE_SHA384` in `wc_Hash(...)`; OpenSSL
  compat layer reuses the OpenSSL names.
- **Boost.Hash2** (Boost 1.88+, `boost/hash2/sha2`): `boost::hash2::sha2_384` (class), `boost::hash2::hmac_sha2_384`
  (`using hmac_sha2_384 = hmac<sha2_384>`). Trap: `sha2_512_224` / `sha2_512_256` in the same header.
- **libsodium**: no SHA-384.

## Compile checks

| Sample | Checked how |
|---|---|
| `openssl/*.cpp` | `c++ -std=c++20 -fsyntax-only -Wall -Wno-deprecated-declarations` against Homebrew OpenSSL 3.5.2: clean. All string names/aliases (and rejected spellings), `EVP_Q_mac(... "sha-384" ...)`, HKDF with `"SHA-384"`, and the `SHA384_Init` + `SHA512_Final` / `SHA512_Init` + `SHA384_Final` behaviour verified by running probes against libcrypto 3.5.2 |
| `cryptopp/*.cpp` | same flags, against Crypto++ 8.9.0 headers: clean |
| `windows/*.cpp` | `clang++ -fsyntax-only --target=x86_64-w64-windows-gnu` against mingw-w64 master headers (2026-12-25) with tiny local stand-ins for `<vector>`/`<memory>`/`<cstring>`: clean apart from one warning inside `combaseapi.h`. **Not** compiled against the Microsoft Windows SDK; names also checked on learn.microsoft.com. `L"SHA3-384"` is written as a literal because mingw lacks `BCRYPT_SHA3_384_ALGORITHM` (the Windows SDK has it) |
| `mbedtls/sha384_mbedtls3.cpp`, `sha384_psa.cpp`, `not_sha384.cpp` | against Mbed TLS 3.6.8 headers: clean; `sha384_psa.cpp` also clean against TF-PSA-Crypto 1.3.0 headers. `"SHA384"`-only name lookup checked in 3.6.8 and 2.28.10 `library/md.c` |
| `mbedtls/sha384_mbedtls2.cpp` | against Mbed TLS 2.28.10 headers (`-Wno-deprecated-declarations` for the deprecated `mbedtls_sha512`): clean |
| `qt/*.cpp` | **not compile-checked** (no Qt locally); every call checked against qtbase `v6.10.1` and `5.15` `qcryptographichash.h`, `qmessageauthenticationcode.h`, `qpassworddigestor.h`, `qsslcertificate.h`. `sha384_into_buffer` needs Qt 6.8+ |

Header copies used for checking live only in the session scratchpad; nothing was installed. The `CMakeLists.txt`
files were not exercised.

## Sources

- LIM configs: `src/Lim.Common/Resources/FrameworkUsagesExtractors/{Java,Kotlin,Scala,Node,Python,Rust,Dotnet}.Sha384CryptographyAlgorithm.json`,
  `Go.GoSha384CryptographyAlgorithm.json`, `Dotnet.HmacSha384CryptographyAlgorithm.json`, `Scala.RsaSignature.json`,
  `Scala.Ecdsa.json`, `Node.ECDSA.json`, `Rust.P384DigitalSignature.json`
- MD5 research (library naming conventions reused): `/Users/avig/work/avig-cpp-tests/crypto/md5/RESEARCH.md`
- OpenSSL: local `/opt/homebrew/opt/openssl@3/include/openssl/{evp,sha,obj_mac,core_names,hmac,kdf,x509,ssl}.h`;
  https://docs.openssl.org/3.5/man3/EVP_DigestInit/ , https://docs.openssl.org/3.5/man7/EVP_MD-SHA2/ ,
  https://docs.openssl.org/3.5/man3/EVP_Q_digest/ , https://docs.openssl.org/3.5/man7/EVP_KDF-HKDF/ , https://docs.openssl.org/3.5/man3/SHA256_Init/
- BoringSSL: https://github.com/google/boringssl/blob/main/include/openssl/sha2.h , https://github.com/google/boringssl/blob/main/include/openssl/digest.h ,
  https://github.com/google/boringssl/blob/main/crypto/digest/digest_extra.cc
- Crypto++: https://github.com/weidai11/cryptopp/blob/master/sha.h , `sha3.h`, `keccak.h`, `hmac.h`, `hkdf.h`, `pwdbased.h`, `drbg.h`, `eccrypto.h` (8.9.0)
- Windows: mingw-w64 `mingw-w64-headers/include/{wincrypt,bcrypt,ncrypt}.h`;
  https://learn.microsoft.com/windows/win32/seccrypto/alg-id , https://learn.microsoft.com/windows/win32/seccng/cng-algorithm-identifiers ,
  https://learn.microsoft.com/windows/win32/seccng/cng-algorithm-pseudo-handles , https://learn.microsoft.com/windows/win32/api/bcrypt/ns-bcrypt-bcrypt_pss_padding_info
- Mbed TLS: https://github.com/Mbed-TLS/mbedtls/blob/v3.6.5/include/mbedtls/sha512.h (local 3.6.8 copy),
  https://github.com/Mbed-TLS/mbedtls/blob/v2.28.10/include/mbedtls/sha512.h , https://github.com/Mbed-TLS/mbedtls/blob/v2.28.10/library/md.c ,
  `include/mbedtls/{md,hkdf,pkcs5,pk}.h`, `include/psa/{crypto,crypto_values}.h` (3.6.8); TF-PSA-Crypto 1.3.0 `include/` and `drivers/builtin/include/mbedtls/private/sha512.h`
- Qt: https://github.com/qt/qtbase/blob/v6.10.1/src/corelib/tools/qcryptographichash.h ,
  https://github.com/qt/qtbase/blob/5.15/src/corelib/tools/qcryptographichash.h ,
  https://github.com/qt/qtbase/blob/v6.10.1/src/corelib/tools/qmessageauthenticationcode.h ,
  https://github.com/qt/qtbase/blob/v6.10.1/src/network/ssl/qpassworddigestor.h , https://github.com/qt/qtbase/blob/v6.10.1/src/network/ssl/qsslcertificate.h
- CommonCrypto: local macOS SDK `usr/include/CommonCrypto/{CommonDigest,CommonHMAC,CommonKeyDerivation}.h`
- libgcrypt / Nettle: local `/opt/homebrew/include/gcrypt.h` (1.12.2), `/opt/homebrew/include/nettle/{sha2,hmac}.h` (4.0)
- Botan: https://github.com/randombit/botan/blob/master/src/lib/hash/hash.cpp , `src/lib/hash/sha2_64/sha2_64.h`
- Poco: https://github.com/pocoproject/poco/blob/main/Foundation/include/Poco/SHA2Engine.h , `HMACEngine.h`, `PBKDF2Engine.h`, `Crypto/include/Poco/Crypto/DigestEngine.h`
- wolfSSL: https://github.com/wolfSSL/wolfssl/blob/master/wolfssl/wolfcrypt/sha512.h , `hash.h`, `hmac.h`, `types.h`
- Boost.Hash2: https://github.com/boostorg/hash2/blob/develop/include/boost/hash2/sha2.hpp
- Standalone: Gifford sha2 (e.g. https://github.com/libarchive/libarchive history / many copies of `sha2.h`), FreeBSD
  https://github.com/freebsd/freebsd-src/blob/main/lib/libmd/sha384.h , OpenBSD https://github.com/openbsd/src/blob/master/include/sha2.h ,
  Olivier Gay https://github.com/ogay/sha2/blob/master/sha2.h
