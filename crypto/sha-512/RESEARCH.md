# SHA-512 from C++ - detection research

## Summary

SHA-512 (FIPS 180-4) is the 64-bit-word member of SHA-2: 1024-bit blocks, 80 rounds, 512-bit digest. SHA-384,
SHA-512/224 and SHA-512/256 are the same compression function with other initial values, truncated. In C++ it shows
up as plain digests (file checksums, salted password hashes, Linux `$6$` crypt), HMAC-SHA512 (JWT HS512, exchange
API signing, BIP32 HD wallets), PBKDF2-HMAC-SHA512 (password storage, BIP39 seeds), HKDF-SHA512, and as the digest of
RSA/ECDSA (P-521) signatures and RSA-OAEP. It is also the hash *inside* Ed25519 (libsodium, orlp/ed25519, OpenSSL,
Crypto++), where the caller never names it. LIM label: `"algorithm": "SHA-512"`. There are no key length, mode or
padding properties; the only property any existing config sets is .NET's `CryptoFunction` (`digest` for SHA512,
`mac` for HMACSHA512).

Parity with existing configs (`*Sha512CryptographyAlgorithm.json`, `Dotnet.HmacSha512CryptographyAlgorithm.json`):
**HMAC-SHA512, HKDF-SHA512 and PBKDF2-HMAC-SHA512 are all labeled SHA-512.** Go matches `sha512.New`/`Sum512` and
`hmac.New` / `hkdf.Key|Extract|Expand|New` with `sha512.New` or `crypto.SHA512.New`; Node matches
`createHash`/`createHmac`/`hash`/`pbkdf2[Sync]`/`hkdf[Sync]` with `^(SHA)(?:2-|-)?512$` and `^(sha)(?:2-|-)?512$`,
WebCrypto `digest("SHA-512")` and HMAC `importKey`/`generateKey` with hash `SHA-512`, crypto-js `SHA512`/`HmacSHA512`,
noble `sha512`; Python matches `hashlib.sha512`, `hashlib.new`/`pbkdf2_hmac`/`file_digest`, `hmac.new`/`digest`/`HMAC`
with `(?i)^(?:hashlib\.)?sha2?[-_]?512$`, `cryptography` `hashes.SHA512`; Rust matches `sha2::Sha512::new/digest/
new_with_prefix/default`, `Hmac<Sha512>`, `SimpleHmac<Sha512>`, ring `digest::SHA512` / `hmac::HMAC_SHA512`,
`openssl::MessageDigest::sha512`; Java/Kotlin/Scala match `MessageDigest.getInstance("SHA-512"|"SHA512"|"sha-512"|
"sha512"|OID 2.16.840.1.101.3.4.2.3|MessageDigestAlgorithms.SHA_512)`, `Mac`/`KeyGenerator`/`SecretKeySpec`
`"HmacSHA512"`, `SecretKeyFactory` `"PBKDF2WithHmacSHA512"`, commons-codec / Guava / BouncyCastle helpers; .NET has two
configs (`SHA512*` + `IncrementalHash.CreateHash(SHA512)` + BC `Sha512Digest` with `CryptoFunction=digest`,
`HMACSHA512` + `IncrementalHash.CreateHMAC(SHA512)` + BC `HMac(Sha512Digest)` with `CryptoFunction=mac`). No config
uses a `kdf` CryptoFunction - leave it unset for KDF uses. **Signature-algorithm names go to the signature label, not
SHA-512** (`SHA512withRSA`/`SHA512withECDSA` in `Scala.RsaSignature.json` / `Scala.Ecdsa.json`, `Rust.P521DigitalSignature.json`);
a SHA-512 getter/object passed into a signature API (`EVP_sha512()` in `EVP_DigestSignInit`, Crypto++ `RSASS<PKCS1v15,
SHA512>`) is SHA-512, as in the SHA-384 research. No EdDSA config adds a SHA-512 label (`Node.NobleEd25519.json` is
`Edwards-curve` only), so Ed25519 must not produce SHA-512.

**SHA-512/256 has its own label `"SHA-512/256"`** in Go, Java, Kotlin, Scala, Node, Python and Rust
(`*Sha512256CryptographyAlgorithm.json`; covered by the separate `crypto/sha-512-256` research). **SHA-512/224 has no
label in any language** - it must match neither. Every SHA-512 name regex must therefore be anchored at `512$`:
OpenSSL's `"SHA512-256"`, `"SHA512-224"`, `SN_sha512_256`, Botan's `"SHA-512-256"`, `PSA_ALG_SHA_512_256`,
`GCRY_MD_SHA512_256`, `wc_InitSha512_256`, Nettle `sha512_256_init` all start with the SHA-512 spelling.
Note also that libsodium's `crypto_auth_hmacsha512256` / `crypto_auth` is **HMAC-SHA-512 truncated to 256 bits**,
not HMAC over the SHA-512/256 hash - it is SHA-512 (mac).

Because SHA-384 runs on the SHA-512 context in most C libraries (OpenSSL/BoringSSL `SHA384_Init(SHA512_CTX *)`,
CommonCrypto `CC_SHA384_Init(CC_SHA512_CTX *)`, Olivier Gay `typedef sha512_ctx sha384_ctx`, Nettle
`#define sha384_update nettle_sha512_update`, wolfSSL `wc_Sha384` = `struct wc_Sha512`, Mbed TLS `mbedtls_sha512_*`
with `is384`), **only the init / one-shot call (or the getter/enum/string/type) decides; the context type and the
generic update/final calls must not.** Verified at runtime against libcrypto 3.5.2: `SHA512_Init` + `SHA384_Update` +
`SHA384_Final` yields a SHA-512 digest, and `SHA384_Init` + `SHA512_Update` + `SHA512_Final` a SHA-384 one.

Traps: **SHA-384** (shared context, adjacent enumerators/ALG_IDs), **SHA-512/224 and SHA-512/256** (above),
**SHA3-512 / Keccak-512** (any regex like `SHA.?512` or `Sha\w*512` matches `SHA3-512`, `Sha3_512`, `RealSha3_512`;
OpenSSL resolves `"RSA-SHA3-512"`), **BLAKE2b-512** (`EVP_blake2b512`, `"BLAKE2B-512"`, `QCryptographicHash::Blake2b_512`,
libsodium `crypto_generichash`), **Ed25519 internals** (`crypto_sign*`, `EVP_PKEY_ED25519`, `ed25519_sign`,
`CryptoPP::ed25519`, `PSA_ALG_ED25519PH`), the **P-521 curve** (521, not 512), TLS sigalg strings, signature
NIDs/OIDs, `*_DIGEST_LENGTH` constants, Subresource-Integrity `"sha512-"` strings and user identifiers (see
[False-positive traps](#false-positive-traps)).

## Libraries chosen

GitHub code-search counts (`"<symbol>" language:C++`, 2026-12-26; case-insensitive, so `SHA512_Init` = `sha512_init`
and the two share a count): `EVP_sha512` 12720, `CSHA512` 11344 (4816 together with `"crypto/sha512.h"`),
`SHA512_Init` 6528, `SHA512_CTX` 6544, `CHMAC_SHA512` 4648, `SHA512_DIGEST_LENGTH` 4836, `"SHA512(" "openssl/sha.h"`
2684, `"PKCS5_PBKDF2_HMAC" "EVP_sha512"` 1146, `QCryptographicHash::Sha512` 1141, `HMAC<SHA512>` 1080 (+
`HMAC<CryptoPP::SHA512>` 109), `mbedtls_sha512` 996 (SHA-384 and SHA-512 together), `EVP_sha512_256` 896 (trap),
`CryptoPP::SHA512` 801, `crypto_sign_ed25519` 796 (trap), `sha512_context` 746 (orlp), `BCRYPT_SHA512_ALGORITHM` 671,
`MBEDTLS_MD_SHA512` 638, `CALG_SHA_512` 562, `SHA512Init` 528 (BSD), `CC_SHA512` 473, `crypto_hash_sha512` 466,
`"HashFunction::create" "SHA-512"` 210 (Botan), `GCRY_MD_SHA512` 222, `crypto_auth_hmacsha512` 179,
`kCCHmacAlgSHA512` 153, `crypto_hash_sha512_init` 136, `PSA_ALG_SHA_512` 95, `wc_Sha512` 72, `SHA2Engine512` 64.

| Library | Version checked | Header(s) (as LIM sees them) | Why chosen |
|---|---|---|---|
| OpenSSL 3.x (+ 1.1.1, BoringSSL, LibreSSL deltas) | 3.5.2 headers + runtime (Homebrew); BoringSSL `main` `include/openssl/{sha2,digest}.h`, `crypto/digest/digest_extra.cc` | `openssl/evp`, `openssl/sha` (BoringSSL also `openssl/sha2`), `openssl/hmac`, `openssl/kdf`, `openssl/core_names`, `openssl/obj_mac`, `openssl/rsa`, `openssl/x509` | Top count for both the EVP getter (12.7k) and the low-level API (6.5k); on every distro |
| Standalone vendored SHA-512: Bitcoin Core `CSHA512` / `CHMAC_SHA512`, orlp/ed25519 `sha512.h`, Olivier Gay `sha2.h` | bitcoin `master`, orlp/ed25519 `master`, ogay/sha2 `master` (headers fetched 2026-12-26) | `crypto/sha512`, `crypto/hmac_sha512`; `sha512` / `sha2` (project-relative, any directory) | Second-largest share: `CSHA512` 11.3k + `CHMAC_SHA512` 4.6k (Bitcoin Core is forked into hundreds of altcoins/wallets), `sha512_context` 0.7k |
| Crypto++ | 8.9.0 (`CRYPTOPP_VERSION 890`) | `cryptopp/sha` (Debian/Ubuntu: `crypto++/sha`), `cryptopp/hmac`, `cryptopp/hkdf`, `cryptopp/pwdbased`, `cryptopp/drbg`, `cryptopp/eccrypto`, `cryptopp/rsa`, `cryptopp/oaep` | ~2k (`HMAC<SHA512>` 1.1k + `CryptoPP::SHA512` 0.8k, undercounted because of `using namespace CryptoPP`); dominant pure-C++ library, heavy template use |
| Windows CryptoAPI + CNG | mingw-w64 master headers (2026-12-25); learn.microsoft.com | `wincrypt`, `bcrypt`, `ncrypt` | `CALG_SHA_512` + `BCRYPT_SHA512_ALGORITHM` ~1.2k; the OS API for Windows-native C++ |
| Qt 5.15 / 6.x | Qt 5.15.2 headers (local), qtbase `v6.10.1` headers | `QCryptographicHash` / `QtCore/QCryptographicHash` / `qcryptographichash`, `QMessageAuthenticationCode`, `QtNetwork/QPasswordDigestor`, `QtNetwork/QSslCertificate` | 1.1k; the default hashing API of every Qt app |

Close runners-up (facts only, no samples) in [Other implementations](#other-implementations): **Mbed TLS** (~1.0-1.6k,
ties with Qt/Windows; its SHA-512 shapes are exactly the SHA-512 negatives already in `crypto/sha-384/mbedtls/`),
**libsodium** (~0.65k; `crypto_hash` *is* SHA-512), Apple CommonCrypto (~0.6k, mostly `.mm`), libgcrypt, Botan, Poco,
Nettle, wolfSSL, BSD `<sha2.h>`, Boost.Hash2.

## Per-library detection facts

### OpenSSL 3.x (and 1.1.1, BoringSSL, LibreSSL)

Samples: `openssl/sha512_evp.cpp`, `openssl/sha512_lowlevel.cpp`, `openssl/sha512_mac_kdf.cpp`, `openssl/not_sha512.cpp`.

SHA-512 is in the **default** and FIPS providers. All symbols are global C functions/macros (no namespace).

Named by symbol:

| Symbol | Header | Notes |
|---|---|---|
| `EVP_sha512()` | `openssl/evp` (BoringSSL `openssl/digest`) | The getter. Appears directly in `EVP_DigestInit_ex`, `EVP_Digest`, `HMAC`, `HMAC_Init_ex`, `EVP_DigestSignInit`/`VerifyInit`, `EVP_PKEY_CTX_set_signature_md`, `EVP_PKEY_CTX_set_rsa_oaep_md`, `EVP_PKEY_CTX_set_rsa_mgf1_md`, `EVP_PKEY_CTX_set_hkdf_md`, `PKCS5_PBKDF2_HMAC`, `X509_digest`, `X509_sign`, `BIO_set_md` - matching the getter call alone catches all of these. Also taken as a function pointer (`DigestGetter g = &EVP_sha512;`) and hidden in macros (`#define APP_DIGEST EVP_sha512()`) |
| `SHA512(d, n, md)` | `openssl/sha` | One-shot; **not** deprecated in 3.x (BoringSSL: `static inline`) |
| `SHA512_Init` | `openssl/sha` | `OSSL_DEPRECATEDIN_3_0` (not in BoringSSL/LibreSSL). **The only low-level call that decides SHA-512.** |
| `SHA512_Update`, `SHA512_Final`, `SHA512_Transform`, `SHA512_CTX` | `openssl/sha` | Shared with SHA-384 (`SHA384_Init` takes a `SHA512_CTX`; `SHA512_Transform` serves both) and, in BoringSSL, the context of `SHA512_256_Init`. Do not match |
| `NID_sha512` (674), `SN_sha512` "SHA512", `LN_sha512` "sha512", `OSSL_DIGEST_NAME_SHA2_512` "SHA2-512" | `openssl/obj_mac`, `openssl/core_names` | macros used as arguments to `EVP_get_digestbynid` / `EVP_get_digestbyname` / `EVP_MD_fetch`. `SN_sha512_224`/`SN_sha512_256`/`NID_sha512_224` (1094)/`NID_sha512_256` (1095)/`OSSL_DIGEST_NAME_SHA2_512_224/256` share the prefix - anchor |
| `NID_hmacWithSHA512` (801) | `openssl/obj_mac` | PBES2 PRF id for `PKCS5_pbe2_set_iv(cipher, iter, salt, saltlen, iv, NID_hmacWithSHA512)`; rare. `NID_hmacWithSHA512_224/256` (1193/1194) are the truncated variants |

There is **no** `PKCS5_PBKDF2_HMAC_SHA512` (only `PKCS5_PBKDF2_HMAC_SHA1`): PBKDF2-HMAC-SHA512 is
`PKCS5_PBKDF2_HMAC(..., EVP_sha512(), ...)` (1.1k hits) or `EVP_KDF_fetch("PBKDF2")` + `OSSL_KDF_PARAM_DIGEST`.

Named by string (verified at runtime against libcrypto 3.5.2, `scratchpad/sha512/probe/p.c`):

| Name | `EVP_MD_fetch` | `EVP_get_digestbyname` |
|---|---|---|
| `SHA2-512`, `SHA-512`, `SHA512`, `sha512`, `Sha2-512`, `sha-512`, `2.16.840.1.101.3.4.2.3` | SHA-512 | SHA-512 |
| `RSA-SHA512`, `sha512WithRSAEncryption` | NULL | SHA-512 (signature names resolve to the digest) |
| `SHA_512`, `SHA2_512`, `SHA-2-512`, `ecdsa-with-SHA512`, `hmacWithSHA512`, `HMAC-SHA512`, `ED25519` | NULL | NULL |
| `SHA-512/256`, `SHA2-512/256`, `SHA512-256`, `sha512-256`, `2.16.840.1.101.3.4.2.6`, `RSA-SHA512/256`, `sha512-256WithRSAEncryption` | SHA-512/256 (fetch NULL for the RSA names) | SHA-512/256 |
| `SHA-512/224`, `SHA2-512/224`, `SHA512-224`, `2.16.840.1.101.3.4.2.5` | SHA-512/224 | SHA-512/224 |
| `SHA512/256`, `SHA-512-256`, `SHA512_256` | NULL | NULL |
| `SHA3-512`, `KECCAK-512` (fetch only), `RSA-SHA3-512` (byname only), `BLAKE2B-512`, `BLAKE2b512` | other algorithms | other algorithms |

In 3.x both lookups are case-insensitive. In 1.1.1 / LibreSSL / BoringSSL `EVP_get_digestbyname` is case-sensitive
and knows only `SHA512`, `sha512`, `RSA-SHA512`, `sha512WithRSAEncryption` (BoringSSL `digest_extra.cc` table; also
`SHA512-256`); `SHA-512` / `SHA2-512` are 3.0 provider names.

String-taking functions and their name argument (0-based): `EVP_MD_fetch` (1), `EVP_get_digestbyname` (0),
`EVP_get_digestbynid` (0, `NID_sha512`), `EVP_Q_digest` (1), `EVP_Q_mac` (3, digest name; arg 1 is `"HMAC"`),
`EVP_DigestSignInit_ex` / `EVP_DigestVerifyInit_ex` (2), `EVP_PKEY_CTX_set_rsa_oaep_md_name` /
`EVP_PKEY_CTX_set_rsa_mgf1_md_name` (1), `OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST |
OSSL_KDF_PARAM_DIGEST | OSSL_SIGNATURE_PARAM_DIGEST | "digest", "SHA-512", 0)` (arg 1; the value is often a
non-const `char[]` local). `EVP_Q_mac(... "sha512" ...)`, `EVP_Q_digest("SHA2-512")`, HKDF with `"SHA-512"` and
PBKDF2 with `"sha512"` verified to work.

CryptoFunction: `mac` when the getter/string is an argument of `HMAC`, `HMAC_Init_ex`, `EVP_Q_mac`, an `EVP_MAC`
`OSSL_MAC_PARAM_DIGEST` param, or `EVP_DigestSignInit` with an `EVP_PKEY_HMAC` key (the last cannot be told apart from
an RSA/ECDSA signature statically - `digest` or unset is acceptable); unset for `PKCS5_PBKDF2_HMAC`,
`EVP_PKEY_CTX_set_hkdf_md`, `OSSL_KDF_PARAM_DIGEST`, `NID_hmacWithSHA512`; `digest` otherwise.

C++ shapes in the samples: `auto md = EVP_sha512();`, function pointer `&EVP_sha512`, the getter inside a `#define`,
`std::unique_ptr<EVP_MD, Deleter>` around `EVP_MD_fetch(nullptr, kSha512Name, nullptr)` with `constexpr const char
*kSha512Name = "SHA2-512";`, `SHA512_CTX` as a class member initialised by `SHA512_Init` in the constructor,
`std::make_unique<SHA512_CTX>()` + `SHA512_Init`, `SHA512_Init` followed by `SHA384_Update/Final`,
`std::unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)>` with a `char md_name[] = "sha512"` param.

BoringSSL (`include/openssl/sha2.h`, `digest.h`, `main`): same `EVP_sha512`, `SHA512` (static inline),
`SHA512_Init/Update/Final/Transform` (not deprecated), `HMAC`, `PKCS5_PBKDF2_HMAC`; adds `SHA512_256_Init`,
`SHA512_256_Update`, `SHA512_256_Final`, one-shot `SHA512_256()` on `SHA512_CTX` and `EVP_sha512_256()` (all SHA-512/256 -
trap; a regex `^SHA512_` must not match `SHA512_256_*`); no SHA-512/224 at all; compat `EVP_MD_fetch` = `EVP_get_digestbyname`;
`ED25519_sign` / `ED25519_keypair` (`openssl/curve25519`) are Ed25519 (trap). LibreSSL tracks the 1.1.1 API. wolfSSL's
OpenSSL-compat layer (`wolfssl/openssl/sha`, `wolfssl/openssl/evp`) and CommonCrypto with `COMMON_DIGEST_FOR_OPENSSL`
reuse the `SHA512_Init` / `SHA512_CTX` names.

Implicit SHA-512 (not detectable from names; listed so nobody expects them): Ed25519 signing (`EVP_PKEY_ED25519`,
`EVP_PKEY_Q_keygen(..., "ED25519")`, `EVP_DigestSignInit(..., NULL md, ..., ed25519_key)`), Ed25519ph
(`OSSL_SIGNATURE_PARAM_INSTANCE` = `"Ed25519ph"`, 3.2+).

### Standalone vendored SHA-512 (Bitcoin Core, orlp/ed25519, Olivier Gay)

Samples: `standalone/bitcoin/{crypto/sha512.h,crypto/hmac_sha512.h,use_sha512.cpp}`,
`standalone/orlp-ed25519/{sha512.h,ed25519.h,use_sha512.cpp}`, `standalone/ogay/{sha2.h,use_sha512.cpp}`,
`standalone/not_sha512.cpp`. The headers are the upstream declarations (bodies omitted).

| Variant | Include (as LIM sees it) | Names | Notes |
|---|---|---|---|
| Bitcoin Core (and forks: Litecoin, Dash, Zcash, Monero-adjacent wallets, ...) | `crypto/sha512`, `crypto/hmac_sha512` (quoted or angle, relative to `src/`) | class `CSHA512` (ctor, `Write`, `Finalize`, `Reset`, `Size`, `OUTPUT_SIZE` = 64), class `CHMAC_SHA512(key, keylen)` (`Write`, `Finalize`) | Global namespace. Dominant shape is the fluent temporary `CSHA512().Write(..).Finalize(..)` / `CHMAC_SHA512(k, n).Write(..).Finalize(..)`; also locals and members (`CSHA512 m_hasher;`, `CSHA512 &hasher` parameters in `random.cpp`). `CHMAC_SHA512` = mac (BIP32 `"Bitcoin seed"`, `BIP32Hash`); wallets build BIP39 PBKDF2-HMAC-SHA512 by hand on top of it |
| orlp/ed25519 `sha512.h` (LibTomCrypt-derived) | `sha512` (e.g. `ed25519/src/sha512`) | `sha512_context`, `sha512_init`, `sha512_update`, `sha512_final(ctx, out)`, one-shot `sha512(message, len, out)` | C API, no `extern "C"` in the header. The same library's `ed25519_sign/verify/create_keypair` hash with `sha512()` internally - trap |
| Olivier Gay `sha2.h` | `sha2` | `sha512_ctx`, `sha512_init`, `sha512_update`, `sha512_final(ctx, digest)`, one-shot `sha512(message, len, digest)`; same file has `sha224/256/384_*` | `typedef sha512_ctx sha384_ctx;` - `sha384_init(&a_sha512_ctx)` is SHA-384 |

Name collisions inside this group are all SHA-512: `sha512_init`/`sha512_update`/`sha512()` are orlp, Gay, and Nettle's
macros (`#define sha512_init nettle_sha512_init`) - so `sha512_init` and `sha512(` need no import anchor beyond "not a
member of an unrelated class". Bitcoin's `CSHA512`/`CHMAC_SHA512` names are unique. The Gifford/FreeBSD `SHA512_Init`
names are the OpenSSL rule; OpenBSD/libbsd `<sha2.h>` uses `SHA512Init`/`SHA512Update`/`SHA512Final`/`SHA512End`/
`SHA512Data`/`SHA512File` on `SHA2_CTX` (shared with SHA-256/384 - `SHA512Init` decides).

### Crypto++ 8.9.0

Samples: `cryptopp/sha512_cryptopp.cpp`, `cryptopp/not_sha512.cpp`.

`CryptoPP::SHA512` (`IteratedHashWithStaticTransform<word64, BigEndian, 128, 64, SHA512, 64, true>`,
`cryptopp/sha.h`, `StaticAlgorithmName()` = `"SHA-512"`, `DIGESTSIZE` = 64). The header also declares `SHA1`,
`SHA224`, `SHA256`, `SHA384`, so **an import rule on `cryptopp/sha` is not SHA-512-specific**. Crypto++ has no
SHA-512/224 or SHA-512/256 class and no string factory for hashes. After `using namespace CryptoPP;` it is written bare
`SHA512`.

Shapes (all type references; the type is the signal wherever it appears):
- object / member / temporary `SHA512().VerifyDigest(...)` / `std::make_unique<SHA512>()` behind
  `std::unique_ptr<HashTransformation>` / `using Sha512 = CryptoPP::SHA512` / argument of `HashFilter` / template
  argument of a user template `hash_with<CryptoPP::SHA512>` -> digest;
- template argument of `HMAC<SHA512>` (also through `HashVerificationFilter`) -> mac; `HKDF<SHA512>`,
  `PKCS5_PBKDF2_HMAC<SHA512>`, `PKCS12_PBKDF<SHA512>`, `PKCS5_PBKDF1<SHA512>` -> KDF; `Hash_DRBG<SHA512, ...>` /
  `HMAC_DRBG<SHA512, ...>` -> DRBG (stretch);
- template argument of signature/encryption schemes: `ECDSA<ECP, SHA512>`, `ECDSA_RFC6979<ECP, SHA512>`,
  `RSASS<PKCS1v15, SHA512>`, `RSASS<PSS, SHA512>`, `RSAES<OAEP<SHA512>>`, `ECIES<ECP, SHA512>` -> digest;
- typedefs `ECHMQV512` / `ECFHMQV512` (`eccrypto.h`, MQV with SHA512) - rare, stretch.

Implicit SHA-512: `CryptoPP::ed25519::Signer` / `ed25519PrivateKey` (`xed25519.h`, donna) hashes with SHA-512 - trap.

### Windows CryptoAPI (wincrypt.h) and CNG (bcrypt.h / ncrypt.h)

Samples: `windows/sha512_capi.cpp`, `windows/sha512_cng.cpp`, `windows/not_sha512.cpp`.

| Identifier | Value | Header | Used in |
|---|---|---|---|
| `CALG_SHA_512` | 0x800e (`ALG_SID_SHA_512` = 14) | `wincrypt` | `CryptCreateHash(prov, CALG_SHA_512, ...)` (arg 1; needs `PROV_RSA_AES`), `CryptHashCertificate(0, CALG_SHA_512, ...)` (arg 1), `HMAC_INFO::HashAlgid` (mac), hash fed to `CryptDeriveKey` (KDF) / `CryptSignHash` |
| `szOID_NIST_sha512` | `"2.16.840.1.101.3.4.2.3"` | `wincrypt` | `CRYPT_ALGORITHM_IDENTIFIER::pszObjId` in `CRYPT_SIGN_MESSAGE_PARA.HashAlgorithm` (`CryptSignMessage`), `CRYPT_HASH_MESSAGE_PARA`; optional rule |
| `BCRYPT_SHA512_ALGORITHM` | `L"SHA512"` (no dash) | `bcrypt` | `BCryptOpenAlgorithmProvider(&h, ..., flags)` (arg 1; `BCRYPT_ALG_HANDLE_HMAC_FLAG` in arg 3 -> mac), `CryptHashCertificate2` (arg 0), `BCRYPT_PKCS1_PADDING_INFO::pszAlgId`, `BCRYPT_PSS_PADDING_INFO::pszAlgId`, `BCRYPT_OAEP_PADDING_INFO::pszAlgId`, `BCryptBuffer{KDF_HASH_ALGORITHM}` for `BCryptDeriveKey` / `NCryptDeriveKey` |
| `NCRYPT_SHA512_ALGORITHM` | `= BCRYPT_SHA512_ALGORITHM` | `ncrypt` | NCrypt padding infos |
| `BCRYPT_SHA512_ALG_HANDLE` | `(BCRYPT_ALG_HANDLE)0x61` (Win10+) | `bcrypt` | `BCryptHash` / `BCryptCreateHash` (arg 0) |
| `BCRYPT_HMAC_SHA512_ALG_HANDLE` | `(BCRYPT_ALG_HANDLE)0xd1` (Win10+) | `bcrypt` | `BCryptHash` (mac), `BCryptDeriveKeyPBKDF2` (arg 0, KDF) |
| literal `L"SHA512"` | | | `BCryptOpenAlgorithmProvider(&h, L"SHA512", ...)` (case sensitivity of CNG ids is undocumented; match case-insensitively) |

Windows has no SHA-512/224 or SHA-512/256 identifiers. Optional / not counted: `DSA_HASH_ALGORITHM_SHA512` (enum in
`BCRYPT_DSA_KEY_BLOB_V2`), `PKCS12_PBKDF2_ID_HMAC_SHA512` (`"1.2.840.113549.2.11"`, PKCS#12 export PRF OID). CryptoFunction:
`mac` for `BCRYPT_HMAC_SHA512_ALG_HANDLE`, the HMAC flag, or `HMAC_INFO`; `digest` otherwise.

### Qt (QtCore / QtNetwork) 5.15 and 6.x

Samples: `qt/sha512_qt.cpp`, `qt/not_sha512.cpp`.

SHA-512 is **only ever the enumerator `QCryptographicHash::Sha512`** (`enum QCryptographicHash::Algorithm`, value 6;
`Sha384` = 5, `Keccak_512` = 10, `RealSha3_512` = 14, `Sha3_512` = `RealSha3_512` (or `Keccak_512` under
`QT_SHA3_KECCAK_COMPAT`), `Blake2b_512` = 18 in Qt 6). No SHA-512/224 or SHA-512/256 enumerator exists. C++ shapes:
`QCryptographicHash::Sha512`, `Hash::Sha512` via `using Hash = QCryptographicHash`, bare `Sha512` after C++20
`using enum QCryptographicHash::Algorithm;`, a `constexpr QCryptographicHash::Algorithm k = QCryptographicHash::Sha512`
passed later (needs constant propagation), `std::make_unique<QCryptographicHash>(QCryptographicHash::Sha512)`,
brace-initialised members.

| Call | Algorithm arg (0-based) | CryptoFunction |
|---|---|---|
| `QCryptographicHash(Algorithm)` ctor | 0 | digest |
| `QCryptographicHash::hash(data, Algorithm)` | 1 | digest |
| `QCryptographicHash::hashInto(buffer, data, Algorithm)` (Qt 6.8+) | 2 | digest |
| `QSslCertificate::digest(Algorithm = Md5)` | 0 (default is **MD5**, so only an explicit `Sha512` counts) | digest |
| `QMessageAuthenticationCode(Algorithm, key = {})` ctor | 0 | mac |
| `QMessageAuthenticationCode::hash(message, key, Algorithm)` | 2 | mac |
| `QMessageAuthenticationCode::hashInto(buffer, message, key, Algorithm)` (Qt 6.8+) | 3 | mac |
| `QPasswordDigestor::deriveKeyPbkdf1/deriveKeyPbkdf2(Algorithm, ...)` (QtNetwork) | 0 | KDF (unset) |

Not uses: `hashLength(Sha512)`, `supportsAlgorithm(Sha512)` (6.5+), `algorithm()`.

## False-positive traps

| Trap | Why it must not be SHA-512 |
|---|---|
| SHA-384: `EVP_sha384`, `SHA384`, `SHA384_Init`, `CALG_SHA_384`, `BCRYPT_SHA384_ALGORITHM`, `QCryptographicHash::Sha384`, `CryptoPP::SHA384`, `MBEDTLS_MD_SHA384`, `mbedtls_sha512_starts(ctx, 1)`, ogay `sha384_init(&sha512_ctx)` | Different IV and length; in Mbed TLS the *same* functions with `is384 = 1` |
| Shared SHA-512 plumbing: `SHA512_CTX`, `SHA512_Update`, `SHA512_Final`, `SHA512_Transform`, `CC_SHA512_CTX`, `mbedtls_sha512_context`, `mbedtls_sha512_update/finish`, Gay `sha512_ctx`, `struct sha512_ctx` (Nettle), `wc_Sha512` | Also carry SHA-384 (and SHA-512/256 in BoringSSL/wolfSSL/Nettle); only the init decides. `SHA384_Init` + `SHA512_Final` is SHA-384 |
| SHA-512/224, SHA-512/256: `EVP_sha512_224/256`, `"SHA512-224"`, `"SHA512-256"`, `"SHA-512/256"`, `"SHA2-512/256"`, `SN_sha512_256`, `NID_sha512_256`, `OSSL_DIGEST_NAME_SHA2_512_256`, BoringSSL `SHA512_256_Init` / `SHA512_256()`, `PSA_ALG_SHA_512_224/256`, `GCRY_MD_SHA512_224/256`, `wc_InitSha512_224/256`, Nettle `sha512_224_init` / `sha512_256_init`, Botan `"SHA-512-256"`, Poco `SHA2Engine::SHA_512_224/256`, Boost.Hash2 `sha2_512_224/256` | Truncated variants; /256 has its own LIM label `SHA-512/256`, /224 none. Anchor every regex at `512$` / exact identifiers |
| SHA3-512 / Keccak-512: `EVP_sha3_512`, `"SHA3-512"`, `"KECCAK-512"`, `"RSA-SHA3-512"`, `QCryptographicHash::Sha3_512` / `RealSha3_512` / `Keccak_512`, `CryptoPP::SHA3_512` / `Keccak_512`, `BCRYPT_SHA3_512_ALG_HANDLE`, `L"SHA3-512"`, `MBEDTLS_MD_SHA3_512`, `PSA_ALG_SHA3_512`, `GCRY_MD_SHA3_512` | Different algorithm; any regex with `SHA.?512`, `Sha\w*512` or unanchored `512` matches it |
| BLAKE2b-512 / other 512-bit hashes: `EVP_blake2b512`, `"BLAKE2B-512"`, `QCryptographicHash::Blake2b_512`, `CryptoPP::BLAKE2b`, libsodium `crypto_generichash`, `CryptoPP::Whirlpool`, Streebog-512 | Different algorithms with a 512-bit output |
| Ed25519 internals: libsodium `crypto_sign*`, `crypto_sign_ed25519*`, `crypto_sign_ed25519ph_*`, `crypto_sign_ed25519_sk_to_curve25519`; OpenSSL `EVP_PKEY_ED25519`, `"ED25519"`, `"Ed25519ph"`; BoringSSL `ED25519_sign`; orlp `ed25519_sign/verify/create_keypair`; `CryptoPP::ed25519`; `PSA_ALG_ED25519PH` (its macro body contains `PSA_ALG_SHA_512`!) | EdDSA label; SHA-512 is internal and not named by the caller. If the extractor expands macros, `PSA_ALG_ED25519PH` must not leak a `PSA_ALG_SHA_512` match |
| libsodium `crypto_auth_hmacsha512256*` / `crypto_auth` | **Is** SHA-512 (HMAC-SHA-512 truncated to 256 bits) - do not route it to SHA-512/256 |
| P-521 curve: `NID_secp521r1`, `"P-521"`, `ASN1::secp521r1()`, `BCRYPT_ECDSA_P521_ALGORITHM`, `MBEDTLS_ECP_DP_SECP521R1` | EC label; 521 is the field size |
| TLS: `SSL_CTX_set1_sigalgs_list(ctx, "ECDSA+SHA512:RSA-PSS+SHA512")`, `"ecdsa_secp521r1_sha512"`, `"rsa_pss_rsae_sha512"` | TLS configuration (TLS CBOM), not EncryptionAlgorithm |
| Signature names/NIDs/OIDs compared or looked up: `NID_sha512WithRSAEncryption`, `NID_ecdsa_with_SHA512`, `szOID_RSA_SHA512RSA`, `szOID_ECDSA_SHA512`, `OBJ_nid2sn(NID_sha512)` | Inspection, no hashing |
| `SHA512_DIGEST_LENGTH`, `SHA512_CBLOCK`, `CC_SHA512_DIGEST_LENGTH`, `crypto_hash_sha512_BYTES`, `CSHA512::OUTPUT_SIZE`, `CryptoPP::SHA512::DIGESTSIZE`, `QCryptographicHash::hashLength(Sha512)`, `EVP_MAX_MD_SIZE` | Constants / size queries |
| Build-config macros: `MBEDTLS_SHA512_C`, `PSA_WANT_ALG_SHA_512`, `WOLFSSL_SHA512`, `OPENSSL_NO_SHA512` | `#if` guards |
| glibc / libxcrypt `crypt(pw, "$6$...")`, `crypt_r` | SHA-512-crypt; no LIM language detects crypt(3) schemes. Optional future rule: `crypt`/`crypt_r` arg 1 matching `^\$6\$` |
| `EVP_PKEY_CTX_set_rsa_padding(..., RSA_PKCS1_OAEP_PADDING)` without an md | OAEP defaults to SHA-1 |
| `CryptGenKey(prov, AT_SIGNATURE, 512u << 16, ...)`, `RSA_generate_key_ex(rsa, 512, ...)` | 512-bit key sizes, not SHA-512 |
| User identifiers: `sha512` variables/fields/functions, `Record::sha512`, `ChecksumKind::Sha512`, `verify_sha512_hex`, a project `sha512()` member of an unrelated class; strings `"sha512-"` (SRI), `"SHA512SUMS"`, `".sha512"`, `QSettings::value("sha512")`, registry `L"sha512"` | Never match bare identifiers/strings outside the listed calls and includes |

## Suggested detection rules (LIM terms; suggestion, not a config)

Existing C++ configs only use `Imports` with include paths without extension; `Methods` matching for C++ is new.
Function-style C APIs have no class: use `Import` + `Name` only. All rules: `AdditionalProperties.algorithm =
"SHA-512"`; set `CryptoFunction` like .NET (`digest` / `mac`, unset for KDFs) if the C++ config set splits them.
String regex for every string-named API: `(?i)^(?:SHA(?:2-|-)?512|(?:OID\.)?2\.16\.840\.1\.101\.3\.4\.2\.3)$` - Node's
`^(SHA)(?:2-|-)?512$` widened with the OID; it rejects `SHA3-512`, `SHA512-256`, `SHA-512/224`, `RSA-SHA512`.

1. **OpenSSL** (`Vendor: OpenSSL`)
   - `Methods` (Import `openssl/evp`, Name): `EVP_sha512`. (Import `openssl/sha` or `openssl/sha2`, Name): `SHA512`,
     `SHA512_Init`. Prefer matching `SHA512_Init` also without the `openssl/` import (Gifford `sha2.h`, FreeBSD libmd
     `sha512.h`, CommonCrypto compat and wolfSSL compat use the same name). Do **not** add `SHA512_CTX`,
     `SHA512_Update`, `SHA512_Final`, `SHA512_Transform`. `SHA512` must be the exact name (not `SHA512_256` etc.).
     Also match the `EVP_sha512` identifier when it is not called (function pointer) and inside macro bodies if the
     extractor expands them.
   - `MethodsWithArguments` with the string regex above (plus, optionally, `(?i)^(?:RSA-SHA512|sha512WithRSAEncryption)$`
     for `EVP_get_digestbyname` only): `EVP_MD_fetch` (arg 1), `EVP_get_digestbyname` (arg 0), `EVP_Q_digest` (arg 1),
     `EVP_Q_mac` (arg 3, mac), `EVP_DigestSignInit_ex` / `EVP_DigestVerifyInit_ex` (arg 2),
     `EVP_PKEY_CTX_set_rsa_oaep_md_name` / `EVP_PKEY_CTX_set_rsa_mgf1_md_name` (arg 1),
     `OSSL_PARAM_construct_utf8_string` (arg 1, only when arg 0 is a `*_PARAM_DIGEST` macro or `"digest"`; if
     two-argument conditions are not supported, the arg-1 regex alone is still SHA-512-specific). Also argument regex
     `^(?:SN_sha512|LN_sha512|OSSL_DIGEST_NAME_SHA2_512)$` for the macro form, `^NID_sha512$` for
     `EVP_get_digestbynid` (arg 0), optionally `^NID_hmacWithSHA512$` for `PKCS5_pbe2_set_iv[_ex]` (arg 5).
2. **Standalone** (`Vendor: Bitcoin Core` / `sha512`) - `Methods` by Name, no import constraint needed:
   `sha512_init` and the one-shot `sha512` (free functions; orlp, Olivier Gay, Nettle macro). Bitcoin: Import
   `crypto/sha512`, Class/ctor `CSHA512` (digest); Import `crypto/hmac_sha512`, Class/ctor `CHMAC_SHA512` (mac) - the
   ctor is the signal, including temporaries `CSHA512().Write(...)`, locals, members and `CSHA512 &` parameters
   (matching the type reference anywhere is simplest; both names are unique). BSD: `SHA512Init` (Name). Optionally
   `sha512_update`/`sha512_final` (SHA-512-only in these libraries, but redundant).
3. **Crypto++** (`Vendor: Crypto++`) - type references `^(?:CryptoPP::)?SHA512$` anywhere, including template
   arguments of `HMAC<>` (mac), `HKDF<>`, `PKCS5_PBKDF1<>`, `PKCS5_PBKDF2_HMAC<>`, `PKCS12_PBKDF<>`, `HMAC_DRBG<>`,
   `Hash_DRBG<>`, `ECDSA<,>`, `ECDSA_RFC6979<,>`, `RSASS<,>`, `RSAES<OAEP<>>`, `ECIES<,>`, and user templates
   (`hash_with<CryptoPP::SHA512>`). A bare `SHA512` must be anchored to a Crypto++ include (`cryptopp/*`,
   `crypto++/*`) - `cryptopp/sha` alone is not enough as an Imports rule (SHA1/224/256/384 live there too), and a bare
   `SHA512` without that include collides with user types. Must not match `SHA3_512`.
4. **Windows** (`Vendor: Microsoft`) - argument regex `^CALG_SHA_512$` on `CryptCreateHash` (arg 1) and
   `CryptHashCertificate` (arg 1); `(?i)^(?:BCRYPT_SHA512_ALGORITHM|NCRYPT_SHA512_ALGORITHM|L"SHA512")$` on
   `BCryptOpenAlgorithmProvider` (arg 1) and `CryptHashCertificate2` (arg 0); `^BCRYPT_(?:HMAC_)?SHA512_ALG_HANDLE$`
   on `BCryptHash` / `BCryptCreateHash` / `BCryptDeriveKeyPBKDF2` (arg 0). Struct-field / buffer forms
   (`HMAC_INFO.HashAlgid = CALG_SHA_512`, `BCRYPT_PSS_PADDING_INFO{BCRYPT_SHA512_ALGORITHM, 64}`,
   `BCryptBuffer{.., KDF_HASH_ALGORITHM, BCRYPT_SHA512_ALGORITHM}`, `HashAlgorithm.pszObjId = szOID_NIST_sha512`) need
   a "macro referenced anywhere" rule: matching the identifiers `CALG_SHA_512`, `BCRYPT_SHA512_ALGORITHM`,
   `NCRYPT_SHA512_ALGORITHM`, `BCRYPT_SHA512_ALG_HANDLE`, `BCRYPT_HMAC_SHA512_ALG_HANDLE`, `szOID_NIST_sha512` wherever
   they appear is simpler and has no known false positives. Must not match `BCRYPT_SHA3_512_ALG_HANDLE`.
5. **Qt** (`Vendor: Qt`) - `MethodsWithArguments`, Regexp `^(?:\w+::)*Sha512$` on the `Algorithm` argument of the
   calls in the Qt table. Simpler alternative with no known false positive: match the enumerator
   `QCryptographicHash::Sha512` (or `<alias>::Sha512`, or bare `Sha512` in a TU that includes `QCryptographicHash`)
   wherever it is referenced, excluding `hashLength` / `supportsAlgorithm` arguments. Imports: `QCryptographicHash`,
   `QtCore/QCryptographicHash`, `qcryptographichash` (+ the QMessageAuthenticationCode / QPasswordDigestor /
   QSslCertificate equivalents). Must not match `Sha3_512`, `RealSha3_512`, `Keccak_512`, `Blake2b_512`, `Sha384`.
6. **Mbed TLS** (not sampled here) - argument rules on the is384 flag with value `^(?:0|false)$`:
   `mbedtls_sha512_starts` / `mbedtls_sha512_starts_ret` (arg 1), `mbedtls_sha512` / `mbedtls_sha512_ret` (arg 3);
   identifiers `MBEDTLS_MD_SHA512`, `PSA_ALG_SHA_512` anywhere (exact - not `PSA_ALG_SHA_512_256`; and not when produced
   by expanding `PSA_ALG_ED25519PH`); `mbedtls_md_info_from_string` arg 0 `^SHA512$` (exact, case-sensitive in the
   library). Test inputs: the SHA-512 negatives of `crypto/sha-384/mbedtls/not_sha384.cpp` are SHA-512 positives.
7. **libsodium** (not sampled here) - `Methods` by Name (Import `sodium` or `sodium/crypto_hash_sha512` etc.):
   `crypto_hash_sha512`, `crypto_hash_sha512_init`, **`crypto_hash`** (generic = SHA-512) -> digest;
   `crypto_auth_hmacsha512`, `crypto_auth_hmacsha512_init`, `crypto_auth_hmacsha512_verify`,
   `crypto_auth_hmacsha512256`, `crypto_auth_hmacsha512256_init`, `crypto_auth_hmacsha512256_verify`, **`crypto_auth`**,
   **`crypto_auth_verify`** (generic = HMAC-SHA-512-256) -> mac; `crypto_kdf_hkdf_sha512_extract`,
   `crypto_kdf_hkdf_sha512_extract_init`, `crypto_kdf_hkdf_sha512_expand` -> KDF. Do not match `crypto_sign*`,
   `crypto_generichash*`, `crypto_hash_sha256*`, `crypto_auth_hmacsha256*`.

## Other implementations

Facts verified against headers; no samples.

- **Mbed TLS** 3.6.8 / 2.28 (`mbedtls/sha512`, `mbedtls/md`, `mbedtls/hkdf`, `mbedtls/pkcs5`, `psa/crypto`; in Mbed TLS 4
  / TF-PSA-Crypto 1.x `sha512.h` is private): SHA-512 has no function of its own name either - it is the SHA-512 module
  with `int is384 = 0`: `mbedtls_sha512_starts(ctx, 0)`, `mbedtls_sha512(input, ilen, output, 0)` (2.28:
  `mbedtls_sha512_starts_ret` / `mbedtls_sha512_ret`, the un-suffixed names are deprecated wrappers). Context and
  update/finish shared with SHA-384. `MBEDTLS_MD_SHA512` (0x0b) in `mbedtls_md_info_from_type`,
  `mbedtls_pkcs5_pbkdf2_hmac_ext`, `mbedtls_pk_sign`, ...; `mbedtls_md_info_from_string("SHA512")` (exact `strcmp`).
  PSA: `PSA_ALG_SHA_512` (0x0200000b) in `psa_hash_compute`/`psa_hash_setup`, `PSA_ALG_HMAC(PSA_ALG_SHA_512)` (mac),
  `PSA_ALG_HKDF(...)`, `PSA_ALG_PBKDF2_HMAC(...)`, `PSA_ALG_ECDSA(...)`, `PSA_ALG_RSA_PSS(...)`. Traps:
  `PSA_ALG_SHA_512_224/256` (0x0200000c/0d), `PSA_ALG_ED25519PH` (defined from `PSA_ALG_SHA_512`).
- **libsodium** (`sodium`, `sodium/crypto_hash_sha512`, `sodium/crypto_hash`, `sodium/crypto_auth`,
  `sodium/crypto_auth_hmacsha512`, `sodium/crypto_auth_hmacsha512256`, `sodium/crypto_kdf_hkdf_sha512`; `master`,
  HKDF since 1.0.19): `crypto_hash_sha512(out, in, inlen)`, `crypto_hash_sha512_init/update/final` on
  `crypto_hash_sha512_state`; **`crypto_hash(out, in, inlen)` is SHA-512** (`crypto_hash_PRIMITIVE` = `"sha512"`);
  `crypto_auth_hmacsha512[_init/_update/_final/_verify]` (HMAC-SHA-512); `crypto_auth_hmacsha512256[...]` and the
  generic **`crypto_auth` / `crypto_auth_verify` = HMAC-SHA-512-256** (`crypto_auth_PRIMITIVE` = `"hmacsha512256"`, state
  typedef'd to `crypto_auth_hmacsha512_state`); `crypto_kdf_hkdf_sha512_extract[_init/_update/_final]`, `_expand`,
  `_keygen`. Everything is a free C function in the global namespace (C++ code calls it directly, often after
  `sodium_init()`). Traps: `crypto_sign*` (Ed25519, SHA-512 inside), `crypto_generichash*` (BLAKE2b), `crypto_kx*`,
  `crypto_pwhash*` (Argon2id), `crypto_hash_sha256*`, `crypto_auth_hmacsha256*`, `crypto_shorthash` (SipHash).
- **Apple CommonCrypto** (`CommonCrypto/CommonDigest`, `CommonCrypto/CommonHMAC`, `CommonCrypto/CommonKeyDerivation`;
  local macOS SDK): `CC_SHA512(data, len, md)`, `CC_SHA512_Init/Update/Final` on `CC_SHA512_CTX` ("same context struct
  is used for SHA384 and SHA512" - only `CC_SHA512_Init` / `CC_SHA512` decide); `CCHmac(kCCHmacAlgSHA512, ...)` /
  `CCHmacInit(&ctx, kCCHmacAlgSHA512, ...)` (mac); `CCKeyDerivationPBKDF(kCCPBKDF2, ..., kCCPRFHmacAlgSHA512, ...)` (KDF).
  With `COMMON_DIGEST_FOR_OPENSSL`, `SHA512_Init/Update/Final` and `SHA512_CTX` are macros for the `CC_` names.
- **libgcrypt** 1.12 (`gcrypt`): `GCRY_MD_SHA512` (10) in `gcry_md_open`, `gcry_md_hash_buffer[s]`,
  `gcry_kdf_derive(..., GCRY_KDF_PBKDF2, GCRY_MD_SHA512, ...)`; `GCRY_MD_FLAG_HMAC` or `GCRY_MAC_HMAC_SHA512` (103) for
  HMAC; `gcry_md_map_name("SHA512")`. Traps: `GCRY_MD_SHA512_256` (327), `GCRY_MD_SHA512_224` (328),
  `GCRY_MAC_HMAC_SHA512_256/224` (129/130), `GCRY_MD_SHA3_512`.
- **Botan** 3.x (`botan/hash`, `botan/mac`, `botan/kdf`, `botan/pwdhash`, `botan/pubkey`):
  `Botan::HashFunction::create[_or_throw]("SHA-512")` (exact, case-sensitive; `hash.cpp` has no `SHA512` alias),
  `MessageAuthenticationCode::create("HMAC(SHA-512)")`, `KDF::create("HKDF(SHA-512)")`,
  `PasswordHashFamily::create("PBKDF2(SHA-512)")`, padding strings `"EMSA4(SHA-512)"` / `"PSS(SHA-512)"` /
  `"PKCS1v15(SHA-512)"`; class `Botan::SHA_512` (internal in 3.x). Trap: `"SHA-512-256"` (`SHA_512_256`), `"SHA-3(512)"`.
- **Poco** (`Poco/SHA2Engine`, `Poco/HMACEngine`, `Poco/PBKDF2Engine`, `Poco/Crypto/DigestEngine`):
  `Poco::SHA2Engine512` (class), `Poco::SHA2Engine(Poco::SHA2Engine::ALGORITHM::SHA_512)` (`main`: `enum class` plus
  `using enum ALGORITHM`, so `SHA2Engine::SHA_512` also works), `Poco::HMACEngine<Poco::SHA2Engine512>`,
  `Poco::PBKDF2Engine<Poco::HMACEngine<Poco::SHA2Engine512>>`; `Poco::Crypto::DigestEngine("SHA512")` forwards the name
  to OpenSSL (OpenSSL's names apply). Traps: `SHA_512_224` / `SHA_512_256` enumerators.
- **Nettle** 4.0 (`nettle/sha2`, `nettle/hmac`, `nettle/pbkdf2`): `sha512_init`, `sha512_update`, `sha512_digest`
  (macros for `nettle_sha512_*`), `struct sha512_ctx`, `nettle_sha512` (`struct nettle_hash`), `hmac_sha512_set_key/
  update/digest`, `struct hmac_sha512_ctx`, `pbkdf2_hmac_sha512`. Traps: `sha512_224_init/digest`,
  `sha512_256_init/digest` (their `_update` is `#define`d to `nettle_sha512_update`), `sha384_*`.
- **wolfSSL** (`wolfssl/wolfcrypt/sha512`, `wolfssl/wolfcrypt/hash`, `wolfssl/wolfcrypt/hmac`): `wc_Sha512`,
  `wc_InitSha512[_ex]` (decides), `wc_Sha512Update`, `wc_Sha512Final`, `wc_Sha512Hash` (one-shot, `hash.h`),
  `WC_SHA512` (= `WC_HASH_TYPE_SHA512`) in `wc_HmacSetKey(&hmac, WC_SHA512, ...)` / `wc_Hash(...)` /
  `wc_PBKDF2(..., WC_SHA512)`. Traps: `wc_InitSha512_224/256`, `wc_Sha512_224Update` ... (same `wc_Sha512` struct),
  `wc_Sha384`. OpenSSL compat layer reuses OpenSSL names.
- **BSD `<sha2.h>`** (OpenBSD, libbsd, libmd): `SHA512Init`, `SHA512Update`, `SHA512Final`, `SHA512End`, `SHA512Data`,
  `SHA512File` on `SHA2_CTX` (shared with SHA-256/384). FreeBSD libmd `<sha512.h>`: `SHA512_Init/Update/Final/End/File/Data`
  on `SHA512_CTX` (OpenSSL names). Gifford `sha2.h`: `SHA512_Init/Update/Final/End/Data`.
- **Boost.Hash2** (Boost 1.88+, `boost/hash2/sha2`): `boost::hash2::sha2_512`, `boost::hash2::hmac_sha2_512`
  (`using hmac_sha2_512 = hmac<sha2_512>`). Traps: `sha2_512_224`, `sha2_512_256`, `hmac_sha2_512_224/256`.

## Compile checks

| Sample | Checked how |
|---|---|
| `openssl/*.cpp` | `c++ -std=c++20 -fsyntax-only -Wall -Wno-deprecated-declarations` against Homebrew OpenSSL 3.5.2: clean. All string names/aliases (and rejected spellings), `EVP_Q_mac(... "sha-512" ...)`, `EVP_Q_digest("SHA2-512")`, HKDF with `"SHA-512"`, PBKDF2 with `"sha512"`, and the `SHA512_Init` + `SHA384_Final` behaviour verified by running probes against libcrypto 3.5.2. BoringSSL facts checked only against its `main` headers |
| `cryptopp/*.cpp` | same flags, against Crypto++ 8.9.0 headers: clean |
| `windows/*.cpp` | `clang++ -fsyntax-only --target=x86_64-w64-windows-gnu` against mingw-w64 master headers (2026-12-25) with tiny local stand-ins for `<vector>`/`<memory>`/`<cstring>`: clean apart from ignored `#pragma comment`. **Not** compiled against the Microsoft Windows SDK. `L"SHA3-512"` is a literal because mingw lacks `BCRYPT_SHA3_512_ALGORITHM` |
| `qt/*.cpp` | `-std=c++20 -fsyntax-only -Wall` against Qt **5.15.2** headers (local Anaconda copy): clean. The Qt 6-only parts are `#if`-guarded (`hashInto` 6.8+, `supportsAlgorithm` 6.5+, `Blake2b_512` 6.0+) and were checked only against qtbase `v6.10.1` headers, not compiled |
| `standalone/*` | against the vendored declaration headers in the sample dirs (copied from bitcoin `master`, orlp/ed25519 `master`, ogay/sha2 `master`): clean. `not_sha512.cpp` also uses the macOS `<unistd.h>` `crypt` |

Header copies used for checking live only in the session scratchpad; nothing was installed. The `CMakeLists.txt`
files were not exercised.

## Sources

- LIM configs: `src/Lim.Common/Resources/FrameworkUsagesExtractors/{Java,Kotlin,Scala,Node,Python,Rust,Dotnet}.Sha512CryptographyAlgorithm.json`,
  `Go.GoSha512CryptographyAlgorithm.json`, `Dotnet.HmacSha512CryptographyAlgorithm.json`, `*Sha512256CryptographyAlgorithm.json`,
  `Scala.RsaSignature.json`, `Scala.Ecdsa.json`, `Rust.P521DigitalSignature.json`, `Node.NobleEd25519.json`
- Earlier research reused for library naming: `crypto/md5/RESEARCH.md`, `crypto/sha-1/RESEARCH.md`, `crypto/sha-384/RESEARCH.md`
- OpenSSL: local `/opt/homebrew/opt/openssl@3/include/openssl/{evp,sha,obj_mac,core_names,hmac,kdf,rsa,x509,ssl}.h`
  and runtime probes against libcrypto 3.5.2; https://docs.openssl.org/3.5/man7/EVP_MD-SHA2/ ,
  https://docs.openssl.org/3.5/man3/EVP_Q_digest/ , https://docs.openssl.org/3.5/man3/SHA256_Init/
- BoringSSL: https://github.com/google/boringssl/blob/main/include/openssl/sha2.h , https://github.com/google/boringssl/blob/main/include/openssl/digest.h ,
  https://github.com/google/boringssl/blob/main/crypto/digest/digest_extra.cc
- Bitcoin Core: https://github.com/bitcoin/bitcoin/blob/master/src/crypto/sha512.h , https://github.com/bitcoin/bitcoin/blob/master/src/crypto/hmac_sha512.h ,
  https://github.com/bitcoin/bitcoin/blob/master/src/hash.h
- orlp/ed25519: https://github.com/orlp/ed25519/blob/master/src/sha512.h , https://github.com/orlp/ed25519/blob/master/src/ed25519.h
- Olivier Gay sha2: https://github.com/ogay/sha2/blob/master/sha2.h
- Crypto++: https://github.com/weidai11/cryptopp/blob/CRYPTOPP_8_9_0/sha.h , `eccrypto.h`, `xed25519.h`, `hmac.h`, `hkdf.h`, `pwdbased.h`, `drbg.h`, `oaep.h` (8.9.0)
- Windows: mingw-w64 `mingw-w64-headers/include/{wincrypt,bcrypt,ncrypt}.h`;
  https://learn.microsoft.com/windows/win32/seccrypto/alg-id , https://learn.microsoft.com/windows/win32/seccng/cng-algorithm-identifiers ,
  https://learn.microsoft.com/windows/win32/seccng/cng-algorithm-pseudo-handles
- Qt: https://github.com/qt/qtbase/blob/v6.10.1/src/corelib/tools/qcryptographichash.h ,
  https://github.com/qt/qtbase/blob/v6.10.1/src/corelib/tools/qmessageauthenticationcode.h ,
  https://github.com/qt/qtbase/blob/v6.10.1/src/network/ssl/qpassworddigestor.h ,
  https://github.com/qt/qtbase/blob/v6.10.1/src/network/ssl/qsslcertificate.h ; local Qt 5.15.2 `QtCore`/`QtNetwork` headers
- Mbed TLS: https://github.com/Mbed-TLS/mbedtls/blob/mbedtls-3.6/include/mbedtls/sha512.h , local 3.6.8 `library/md.c`,
  `include/psa/crypto_values.h`, `include/mbedtls/md.h`
- libsodium: https://github.com/jedisct1/libsodium/tree/master/src/libsodium/include/sodium
  (`crypto_hash_sha512.h`, `crypto_hash.h`, `crypto_auth.h`, `crypto_auth_hmacsha512.h`, `crypto_auth_hmacsha512256.h`,
  `crypto_kdf_hkdf_sha512.h`, `crypto_sign_ed25519.h`)
- CommonCrypto: local macOS SDK `usr/include/CommonCrypto/{CommonDigest,CommonHMAC,CommonKeyDerivation}.h`
- libgcrypt / Nettle: local `/opt/homebrew/include/gcrypt.h`, `/opt/homebrew/include/nettle/{sha2,hmac,pbkdf2}.h`
- Botan: https://github.com/randombit/botan/blob/master/src/lib/hash/hash.cpp
- Poco: https://github.com/pocoproject/poco/blob/main/Foundation/include/Poco/SHA2Engine.h
- wolfSSL: https://github.com/wolfSSL/wolfssl/blob/master/wolfssl/wolfcrypt/sha512.h
- Boost.Hash2: https://github.com/boostorg/hash2/blob/develop/include/boost/hash2/sha2.hpp
