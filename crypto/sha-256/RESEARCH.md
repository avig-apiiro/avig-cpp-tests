# SHA-256 from C++ - detection research

## Summary

SHA-256 (FIPS 180-4) is the 256-bit member of the SHA-2 family: 64-byte blocks, 32-byte digest, the same compression
function as SHA-224 (which differs only in its initial values and truncation). In C++ code it is everywhere: file and
artifact checksums, content addressing, certificate fingerprints and pinning, HMAC-SHA256 request signing (AWS SigV4,
JWT HS256, webhooks), HKDF and PBKDF2 key derivation, RSA/ECDSA signature digests, Bitcoin-style double hashing. LIM
label: `"algorithm": "SHA-256"`. No key length / mode / padding; the only property any existing config sets is .NET's
`CryptoFunction` (`digest` in `Dotnet.Sha256CryptographyAlgorithm.json`, `mac` in `Dotnet.HmacSha256CryptographyAlgorithm.json`).

Parity with existing configs (`{Go.Go,Java.,Kotlin.,Scala.,Node.,Python.,Rust.,Dotnet.}Sha256CryptographyAlgorithm.json`,
`Dotnet.HmacSha256CryptographyAlgorithm.json`):
- **HMAC-SHA256, HKDF-SHA256 and PBKDF2-HMAC-SHA256 are all labeled SHA-256.** Go matches `hmac.New(sha256.New)` and
  `hkdf.Key/Extract/Expand/New(sha256.New)`; Node matches `createHash`/`createHmac`/`hash`/`pbkdf2[Sync]`/`hkdf[Sync]`
  with `^(sha)(?:2-|-)?256$` and `^(SHA)(?:2-|-)?256$`, WebCrypto `digest("SHA-256")`, `importKey`/`generateKey` HMAC
  with `SHA-256`, crypto-js `SHA256`/`HmacSHA256`; Python matches `hashlib.sha256`, `hashlib.new`/`pbkdf2_hmac`/
  `file_digest`, `hmac.new`/`digest`/`HMAC` with `(?i)^(?:hashlib\.)?sha2?[-_]?256$()`, `cryptography` `hashes.SHA256`;
  Java/Kotlin/Scala match `MessageDigest.getInstance("SHA-256"|"SHA256"|OID 2.16.840.1.101.3.4.2.1)`, `Mac` /
  `SecretKeySpec` `HmacSHA256`, `SecretKeyFactory` `PBKDF2WithHmacSHA256`; Rust matches `Sha256::new/digest`,
  `Hmac<Sha256>`, `ring` `digest::SHA256`/`hmac::HMAC_SHA256`, `openssl::MessageDigest::sha256`.
- KDF uses get no `CryptoFunction` (no config uses a `kdf` value) - leave it unset.
- **A hash-only symbol used inside a signature/OAEP call counts** (Python's `hashes.SHA256()` matches wherever it is
  passed, e.g. `padding.PSS(mgf=MGF1(hashes.SHA256()))`; Rust's `MessageDigest::sha256()` likewise). So C++
  `EVP_sha256()` as an argument of `EVP_DigestSignInit`, `PSA_ALG_SHA_256` inside `PSA_ALG_RSA_PSS(...)`,
  `BCRYPT_SHA256_ALGORITHM` in `BCRYPT_PKCS1_PADDING_INFO`, `CryptoPP::SHA256` in `RSASS<PSS, SHA256>` are SHA-256.
- **Combined signature names go to the signature label, not SHA-256**: Node's `RSA-SHA256` and
  `sha256WithRSAEncryption` are in `Node.RsaSignature.json`, Scala's `SHA256withRSA` is in `Scala.RsaSignature.json`,
  and every SHA-256 regex is anchored, so `RSA-SHA256` never matches. C++ equivalents: `"RSA-SHA256"`,
  `NID_sha256WithRSAEncryption`, `NID_ecdsa_with_SHA256`, `szOID_RSA_SHA256RSA`, `szOID_ECDSA_SHA256`,
  `CryptoPP::RSASSA_PKCS1v15_SHA256_Signer`.

Traps: **SHA-224** (shares the SHA-256 context type/functions in OpenSSL `SHA224_Init(SHA256_CTX*)`, CommonCrypto
`CC_SHA224_*(CC_SHA256_CTX*)`, Nettle `#define sha224_update nettle_sha256_update`, and Mbed TLS where
`mbedtls_sha256(..., is224=1)` / `mbedtls_sha256_starts(ctx, 1)` IS SHA-224), **SHA-512/256** (`EVP_sha512_256`,
`"SHA2-512/256"`, `PSA_ALG_SHA_512_256`), **SHA-256/192** (OpenSSL 3.4+ `"SHA2-256/192"`), **SHA3-256** and
**Keccak-256** (`EVP_sha3_256`, `QCryptographicHash::Sha3_256` which is Keccak-256 under `QT_SHA3_KECCAK_COMPAT`,
`CryptoPP::SHA3_256`, `CryptoPP::Keccak_256`), **BLAKE2s-256** (`QCryptographicHash::Blake2s_256`), TLS cipher-suite
names (`TLS_AES_128_GCM_SHA256`, `ECDHE-RSA-AES128-SHA256`, `MBEDTLS_TLS1_3_AES_128_GCM_SHA256`), stitched ciphers
(`EVP_aes_128_cbc_hmac_sha256` - AES label), and a flood of user identifiers (`sha256` checksum fields, `SHA256SUMS`,
`"sha256:"` OCI digests, `x-amz-content-sha256`). See [False-positive traps](#false-positive-traps).

## Libraries chosen

GitHub code-search counts (`"<query>" language:C++`, legacy code search, 2026-12-26; counts include vendored copies):
`CSHA256` 36352, `SHA256_Init` 33216, `EVP_sha256` 32064, `QCryptographicHash::Sha256` 23424,
`sha256_init sha256_final SHA256_CTX` 16800, `BCRYPT_SHA256_ALGORITHM` 8960 (with `BCryptOpenAlgorithmProvider` 8336),
`mbedtls_sha256` 8592 (`mbedtls_sha256_starts` 4440), `CALG_SHA_256` 3888, `Botan "SHA-256"` 3600,
`picosha2` 2900 (`picosha2::hash256` 2228), `CryptoPP SHA256 HashFilter` 2892, `CryptoPP::SHA256` 2620,
`CC_SHA256` 2552, `crypto_hash_sha256` 1778, `zedwood sha256` 305, `SHA2Engine` 227.

| Library | Version checked | Header(s) (as LIM sees them) | Why chosen |
|---|---|---|---|
| OpenSSL 3.x (+ 1.1.1, BoringSSL/AWS-LC, LibreSSL deltas) | 3.5.2 headers + runtime (Homebrew); BoringSSL main (f24cd3c, 2026-12-25) | `openssl/evp`, `openssl/sha`, `openssl/hmac`, `openssl/kdf`, `openssl/core_names`, `openssl/obj_mac`, `openssl/rsa`, `openssl/x509`; BoringSSL `openssl/digest`, `openssl/sha2`, `openssl/hkdf` | Top count for both EVP and the low-level API; on every distro |
| Qt 5.15 / 6.x | qtbase v6.10.1 (+ `dev`, `5.15` via the MD5 research) | `QCryptographicHash` / `QtCore/QCryptographicHash` / `qcryptographichash`, `QMessageAuthenticationCode`, `QtNetwork/QPasswordDigestor`, `QtNetwork/QSslCertificate` | Third-highest single symbol; the default hashing API of every Qt app |
| Windows CNG + CryptoAPI | mingw-w64 master (8960fd4, 2026-12-25); learn.microsoft.com | `bcrypt`, `ncrypt`, `wincrypt` (often only `windows`) | `BCRYPT_SHA256_ALGORITHM` + `CALG_SHA_256` ~12.8k; the OS API for Windows-native C++ |
| Mbed TLS 2.28 / 3.6 LTS + PSA (TF-PSA-Crypto 1.3 for Mbed TLS 4) | 3.6.8, 2.28.10, TF-PSA-Crypto 1.3.0 | `mbedtls/sha256`, `mbedtls/md`, `mbedtls/hkdf`, `mbedtls/pkcs5`, `mbedtls/pk`, `mbedtls/rsa`, `mbedtls/ecdsa`, `psa/crypto`; 4.x: `mbedtls/private/sha256` | ~8.6k; dominant in embedded/IoT C++ (ESP-IDF, Zephyr, Arduino cores) |
| Crypto++ | 8.9.0 (`CRYPTOPP_VERSION 890`) | `cryptopp/sha` (Debian/Ubuntu: `crypto++/sha`), `cryptopp/hmac`, `cryptopp/hkdf`, `cryptopp/pwdbased`, `cryptopp/rsa`, `cryptopp/pssr`, `cryptopp/eccrypto`, `cryptopp/drbg` | Dominant pure-C++ crypto library; SHA-256 named by type, heavy template use |

Plus a `standalone/` bundle (not a library): vendored single-file SHA-256 implementations - Bitcoin Core `CSHA256`,
Brad Conte `sha256_init/update/final`, PicoSHA2, zedwood `SHA256` class. Together they are the largest share of raw
hits (copying a sha256.c/.h or a Bitcoin fork is the most common way C++ code gets SHA-256 without a crypto library).

Close runners-up (facts only, no samples) in [Other implementations](#other-implementations): Botan (3.6k), Apple
CommonCrypto (2.5k), libsodium (1.8k), Poco, libgcrypt, Nettle, wolfSSL, stbrumme hash-library.

## Per-library detection facts

### OpenSSL 3.x (and 1.1.1)

Samples: `openssl/sha256_evp.cpp`, `openssl/sha256_lowlevel.cpp`, `openssl/sha256_mac_kdf.cpp`,
`openssl/sha256_boringssl.cpp`, `openssl/not_sha256.cpp`.

Includes: `openssl/evp`, `openssl/sha`, `openssl/hmac`, `openssl/kdf`, `openssl/core_names`, `openssl/params`,
`openssl/obj_mac` / `openssl/objects`, `openssl/rsa`, `openssl/x509`, `openssl/bio`. SHA-256 is in the default provider.
All symbols are global C functions/macros (no namespace). Headers are often reached transitively (`openssl/ssl.h`
pulls in `evp.h`), so gate on any `openssl/*` include, not the exact header.

Named by symbol:

| Symbol | Header | Notes |
|---|---|---|
| `EVP_sha256()` | `openssl/evp` (BoringSSL: `openssl/digest`) | The getter. Appears directly in `EVP_DigestInit[_ex]`, `EVP_Digest`, `HMAC`, `HMAC_Init_ex`, `EVP_DigestSignInit`/`VerifyInit`, `EVP_PKEY_CTX_set_signature_md`, `EVP_PKEY_CTX_set_rsa_mgf1_md`, `EVP_PKEY_CTX_set_rsa_oaep_md`, `EVP_PKEY_CTX_set_hkdf_md`, `EVP_PKEY_CTX_set_tls1_prf_md`, `PKCS5_PBKDF2_HMAC`, `X509_digest`, `X509_sign`, `X509_REQ_sign`, `BIO_set_md`, BoringSSL `HKDF`/`HKDF_extract`/`HKDF_expand` - matching the getter call alone catches all of these. Also taken as a function pointer (`DigestGetter g = &EVP_sha256;`) |
| `SHA256(d, n, md)` | `openssl/sha` | one-shot; **not** deprecated in 3.x (BoringSSL: `static inline` in C++) |
| `SHA256_Init`, `SHA256_Update`, `SHA256_Final`, `SHA256_Transform` | `openssl/sha` (BoringSSL `openssl/sha2`) | `OSSL_DEPRECATEDIN_3_0`; undeprecated in BoringSSL/LibreSSL. BoringSSL adds `SHA256_TransformBlocks`. The same uppercase names are macros for `CC_SHA256_*` in Apple CommonCrypto under `COMMON_DIGEST_FOR_OPENSSL`, and wolfSSL's OpenSSL compat layer defines them too - all SHA-256 |
| type `SHA256_CTX` | `openssl/sha` | **Do not use as a signal**: `SHA224_Init/Update/Final` also take `SHA256_CTX *` |
| `NID_sha256` (672), `SN_sha256` "SHA256", `LN_sha256` "sha256", `OSSL_DIGEST_NAME_SHA2_256` "SHA2-256" | `openssl/obj_mac`, `openssl/core_names` | macros used as arguments to `EVP_get_digestbynid` / `EVP_get_digestbyname` / `EVP_MD_fetch`, and `NID_sha256` as arg 0 of the deprecated `RSA_sign` / `RSA_verify` |
| `NID_hmacWithSHA256` (799, LN "hmacWithSHA256") | `openssl/obj_mac` | PKCS#5 PRF OID; seen in comparisons, rarely as a use; not accepted by `EVP_MD_fetch` |

Named by string (verified at runtime against libcrypto 3.5.2, see `probe.c` result below):

- `EVP_MD_fetch(libctx, name, propq)` (name = arg 1) accepts `SHA2-256`, `SHA-256`, `SHA256`, OID
  `2.16.840.1.101.3.4.2.1`; **case-insensitive** (`sha-256`, `Sha-256`, `sha2-256` work). Rejects `SHA_256`,
  `SHA2_256`, `sha2256`. `SHA2-256/192`, `SHA-256/192`, `SHA256-192` resolve to the separate **SHA2-256/192**
  truncated digest (OpenSSL 3.4+); `SHA2-512/256`, `SHA-512/256`, `SHA512-256` to **SHA-512/256**.
- `EVP_get_digestbyname(name)` (arg 0) accepts the same plus the RSA-signature aliases `RSA-SHA256` and
  `sha256WithRSAEncryption` (both return the SHA-256 digest; labeled RSA elsewhere, so do not count them as SHA-256).
  `ecdsa-with-SHA256` returns NULL. In 1.1.1/LibreSSL lookups are case-sensitive and only the object names are
  registered: `SHA256`, `sha256` (+ the RSA aliases).
- `EVP_get_digestbynid(NID_sha256)`.
- `EVP_Q_digest(libctx, "SHA256", propq, data, len, md, &mdlen)` (name = arg 1, 3.0+).
- `EVP_Q_mac(libctx, "HMAC", propq, "SHA2-256", params, key, ...)` - digest name is **arg 3**.
- `EVP_DigestSignInit_ex(ctx, pctx, "SHA256", libctx, propq, pkey, params)` / `EVP_DigestVerifyInit_ex` - mdname = arg 2.
- `EVP_PKEY_CTX_set_rsa_oaep_md_name`, `EVP_PKEY_CTX_set_rsa_mgf1_md_name`, `EVP_PKEY_CTX_set_rsa_pss_keygen_md_name`,
  `EVP_PKEY_CTX_set_rsa_pss_keygen_mgf1_md_name` - mdname = arg 1 (not sampled).
- `OSSL_PARAM_construct_utf8_string(key, "SHA256", 0)` with key `OSSL_MAC_PARAM_DIGEST` / `OSSL_KDF_PARAM_DIGEST` /
  `OSSL_SIGNATURE_PARAM_DIGEST` / `OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST` (all `"digest"`) - the hash for
  `EVP_MAC_fetch(.., "HMAC", ..)`, `EVP_KDF_fetch(.., "HKDF"|"PBKDF2"|"TLS1-PRF"|"SSKDF"|"KBKDF", ..)`. The value is
  usually a non-const `char[]` local (the API takes `char *`). HMAC, HKDF and PBKDF2 with `"SHA256"`, `"SHA-256"`,
  `"sha256"`, `"SHA2-256"` were all run and give identical output to the `EVP_sha256()` forms.

Properties: `CryptoFunction=digest`, or `mac` when the getter/string is an argument of `HMAC`, `HMAC_Init_ex`,
`EVP_Q_mac` or an `EVP_MAC` param. `EVP_DigestSignInit` with an HMAC `EVP_PKEY` cannot be told apart from an RSA/EC
signature statically - leave it `digest`.

C++ shapes in the samples: `auto md = EVP_sha256();`, function pointer `DigestGetter sha256_getter = &EVP_sha256;`,
`std::unique_ptr<EVP_MD, Deleter>` around `EVP_MD_fetch(nullptr, kSha256Name, nullptr)` with
`constexpr const char *kSha256Name = "SHA-256";` (needs constant propagation), `SHA256_CTX` as a class member,
`std::make_unique<SHA256_CTX>()`, `EVP_sha256()` nested inside `HMAC(...)`, `PKCS5_PBKDF2_HMAC(...)`, `X509_digest`,
`BIO_set_md` (a macro over `BIO_ctrl`), `bssl::ScopedEVP_MD_CTX`.

BoringSSL / AWS-LC: no `EVP_MD_fetch`, `EVP_Q_*`, `EVP_MAC`, `EVP_KDF`. `openssl/hkdf.h` (OpenSSL has no such header)
declares `HKDF`, `HKDF_extract`, `HKDF_expand` taking `const EVP_MD *` (arg 2 / arg 2 / arg 2). HPKE getters
`EVP_hpke_hkdf_sha256()`, `EVP_hpke_x25519_hkdf_sha256()`, `EVP_hpke_p256_hkdf_sha256()` name HKDF-SHA256 in the
function name; treat as optional (HPKE suites). BoringSSL also has `EVP_aead_aes_128_ctr_hmac_sha256` (AES label) and
`SSL_SESSION_get0_peer_sha256` (session API, not a use). LibreSSL: 1.1.1-style API, no fetch.

### Qt (QtCore / QtNetwork) 5.15 and 6.x

Samples: `qt/sha256_qt.cpp`, `qt/not_sha256.cpp`.

Includes: `QCryptographicHash`, `QtCore/QCryptographicHash`, `qcryptographichash` (lowercase real header),
`QMessageAuthenticationCode` / `QtCore/QMessageAuthenticationCode` / `qmessageauthenticationcode`,
`QPasswordDigestor` / `QtNetwork/QPasswordDigestor` / `qpassworddigestor`, `QSslCertificate` /
`QtNetwork/QSslCertificate`. Qt's forwarding headers have no extension, so the include string is the class name.

SHA-256 is **only ever named by the enumerator `QCryptographicHash::Sha256`** (`enum QCryptographicHash::Algorithm`,
value 4; neighbors `Sha224` = 3, `Sha384` = 5, `Keccak_256` = 8, `RealSha3_256` = 12, `Blake2b_256` = 16,
`Blake2s_256` = 22; unchanged since Qt 5.0). Calls that take it:

| Call | Algorithm position | Function |
|---|---|---|
| `QCryptographicHash(QCryptographicHash::Algorithm)` (ctor, `explicit`) | arg 0 | digest |
| `QCryptographicHash::hash(QByteArrayView data, Algorithm)` (static) | arg 1 | digest |
| `QCryptographicHash::hashInto(buffer, data, Algorithm)` (static, Qt 6.8+) | arg 2 | digest |
| `QSslCertificate::digest(Algorithm = Md5)` | arg 0 | digest (certificate fingerprint/pinning; default is MD5) |
| `QMessageAuthenticationCode(Algorithm, QByteArrayView key = {})` (ctor) | arg 0 | mac |
| `QMessageAuthenticationCode::hash(message, key, Algorithm)` (static) | arg 2 | mac |
| `QMessageAuthenticationCode::hashInto(buffer, message, key, Algorithm)` (6.8+) | arg 3 | mac |
| `QPasswordDigestor::deriveKeyPbkdf1(Algorithm, password, salt, iterations, dkLen)` (namespace function, 5.12+) | arg 0 | KDF |
| `QPasswordDigestor::deriveKeyPbkdf2(Algorithm, password, salt, iterations, dkLen)` | arg 0 | KDF |

Not uses: `QCryptographicHash::hashLength(Sha256)`, `supportsAlgorithm(Sha256)` (6.5+), `algorithm() == Sha256`
(6.5+). C++ shapes: `using Hash = QCryptographicHash; Hash hasher(Hash::Sha256);` (argument text `Hash::Sha256`),
`constexpr QCryptographicHash::Algorithm kDigestAlgorithm = QCryptographicHash::Sha256;` then
`QCryptographicHash::hash(data, kDigestAlgorithm)` (needs constant propagation),
`std::make_unique<QCryptographicHash>(QCryptographicHash::Sha256)`, brace member init
`QCryptographicHash hash_{QCryptographicHash::Sha256};`.

### Windows CryptoAPI (wincrypt.h) and CNG (bcrypt.h / ncrypt.h)

Samples: `windows/sha256_cng.cpp`, `windows/sha256_capi.cpp`, `windows/not_sha256.cpp`.

Includes: `windows` (often the only include; `wincrypt.h` comes with it unless `WIN32_LEAN_AND_MEAN`), `bcrypt`,
`ncrypt`, `wincrypt`. All global C macros/functions.

CNG (Vista+, pseudo-handles Windows 10+):

| Symbol | Value | Where it appears |
|---|---|---|
| `BCRYPT_SHA256_ALGORITHM` | `L"SHA256"` | arg 1 of `BCryptOpenAlgorithmProvider` (HMAC when arg 3 has `BCRYPT_ALG_HANDLE_HMAC_FLAG`); `pszAlgId` of `BCRYPT_PKCS1_PADDING_INFO` / `BCRYPT_PSS_PADDING_INFO` / `BCRYPT_OAEP_PADDING_INFO`; `pvBuffer` of a `KDF_HASH_ALGORITHM` `BCryptBuffer` for `BCryptDeriveKey(.., BCRYPT_KDF_HASH / BCRYPT_KDF_HMAC, ..)`; value of `BCryptSetProperty(key, BCRYPT_HKDF_HASH_ALGORITHM, ..)`; arg 0 of `CryptHashCertificate2` |
| `NCRYPT_SHA256_ALGORITHM` | `= BCRYPT_SHA256_ALGORITHM` | NCrypt padding structs / `NCryptSignHash` |
| `BCRYPT_SHA256_ALG_HANDLE` | `(BCRYPT_ALG_HANDLE)0x41` | arg 0 of `BCryptHash` / `BCryptCreateHash` (no provider open) |
| `BCRYPT_HMAC_SHA256_ALG_HANDLE` | `(BCRYPT_ALG_HANDLE)0xb1` | arg 0 of `BCryptHash` / `BCryptCreateHash` (mac); arg 0 (`hPrf`) of `BCryptDeriveKeyPBKDF2` (KDF) |
| literal `L"SHA256"` | | same positions as the macro. Microsoft documents the identifier strings but not whether matching is case-sensitive; samples use the canonical spelling |

CryptoAPI (legacy, still common):

| Symbol | Value | Where it appears |
|---|---|---|
| `CALG_SHA_256` | `0x800c` (`ALG_SID_SHA_256` = 12) | arg 1 of `CryptCreateHash` (needs a `PROV_RSA_AES` provider); `HMAC_INFO.HashAlgid` for `CALG_HMAC` (mac); arg 1 of `CryptHashCertificate`; `CryptSignHash` after `CryptCreateHash` |
| `szOID_NIST_sha256` | `"2.16.840.1.101.3.4.2.1"` | `CRYPT_ALGORITHM_IDENTIFIER.pszObjId` in `CRYPT_SIGN_MESSAGE_PARA.HashAlgorithm` (PKCS#7 / Authenticode signing) |
| `CERT_SHA256_HASH_PROP_ID` | 107 | arg 1 of `CertGetCertificateContextProperty` (cached SHA-256 thumbprint) |

Properties: `CryptoFunction=mac` for `BCRYPT_HMAC_SHA256_ALG_HANDLE`, the HMAC flag, and `HMAC_INFO`; unset for
`BCryptDeriveKeyPBKDF2`, `KDF_HASH_ALGORITHM` and HKDF. Generic plumbing (`BCryptCreateHash`, `BCryptHashData`,
`BCryptFinishHash`, `CryptHashData`, `CryptGetHashParam`) carries no algorithm.

C++ shapes: `std::unique_ptr<void, AlgCloser>` around the provider handle (`AlgCloser::pointer = BCRYPT_ALG_HANDLE`),
brace-initialized padding structs `BCRYPT_PKCS1_PADDING_INFO padding{BCRYPT_SHA256_ALGORITHM};`,
`constexpr ALG_ID kSha256AlgId = CALG_SHA_256;` later passed to `CryptCreateHash`, `HMAC_INFO info{}; info.HashAlgid =
CALG_SHA_256;` (member assignment, not a call argument).

### Mbed TLS 2.28 / 3.6 and PSA Crypto (Mbed TLS 4 / TF-PSA-Crypto 1.x)

Samples: `mbedtls/sha256_mbedtls.cpp` (3.6), `mbedtls/sha256_mbedtls2.cpp` (2.28), `mbedtls/sha256_psa.cpp`
(3.6 and TF-PSA-Crypto 1.3), `mbedtls/not_sha256.cpp`.

Includes: `mbedtls/sha256`, `mbedtls/md`, `mbedtls/hkdf`, `mbedtls/pkcs5`, `mbedtls/pk`, `mbedtls/rsa`,
`mbedtls/ecdsa`, `mbedtls/hmac_drbg`, `psa/crypto`. In Mbed TLS 4 / TF-PSA-Crypto 1.x `sha256.h` moved to
`mbedtls/private/sha256` (not public API; vendored code may still include it); `md.h` and PSA stay public.

Direct API (`mbedtls/sha256`), **the trailing `is224` argument decides SHA-256 vs SHA-224**:

| 3.x name | 2.x name (int) | 2.x deprecated void name | Carries `is224`? |
|---|---|---|---|
| `mbedtls_sha256(input, ilen, output, is224)` | `mbedtls_sha256_ret(...)` | `mbedtls_sha256(...)` (`MBEDTLS_DEPRECATED`) | arg 3 |
| `mbedtls_sha256_starts(ctx, is224)` | `mbedtls_sha256_starts_ret` | `mbedtls_sha256_starts` | arg 1 |
| `mbedtls_sha256_update(ctx, in, len)` | `mbedtls_sha256_update_ret` | `mbedtls_sha256_update` | - (shared) |
| `mbedtls_sha256_finish(ctx, out)` | `mbedtls_sha256_finish_ret` | `mbedtls_sha256_finish` | - (shared) |
| `mbedtls_sha256_init/free/clone`, `mbedtls_internal_sha256_process` | same | `mbedtls_sha256_process` | - (shared) |

SHA-256 only when `is224` is `0` / `false` (sometimes written `/* is224 */ 0`). There is no separate `mbedtls_sha224`
function or header in 2.x/3.x. When the argument is a variable, it cannot be decided statically - default to SHA-256
(the overwhelmingly common case).

Generic MD layer (`mbedtls/md`): enum `MBEDTLS_MD_SHA256` (= 0x09; neighbors `MBEDTLS_MD_SHA224` 0x08,
`MBEDTLS_MD_SHA3_256` 0x11) as arg 0 of `mbedtls_md_info_from_type`, arg 0 of `mbedtls_pkcs5_pbkdf2_hmac_ext` (KDF),
arg 1 of `mbedtls_pk_sign` / `mbedtls_pk_verify` / `mbedtls_ecdsa_write_signature` / `mbedtls_ecdsa_sign_det_ext`,
arg 2 of `mbedtls_rsa_set_padding`, `mbedtls_rsa_rsassa_pss_sign` (arg 3), etc. String `"SHA256"` as arg 0 of
`mbedtls_md_info_from_string` - exact `strcmp`, **case-sensitive, no dash**: `"SHA-256"` and `"sha256"` return NULL.
The `md_info` pointer then flows into `mbedtls_md`, `mbedtls_md_hmac` (mac), `mbedtls_md_setup(ctx, info, 1)` (mac),
`mbedtls_hkdf` (KDF), `mbedtls_hmac_drbg_seed`. Matching the enum/string at its first use is enough; the HMAC/KDF
`CryptoFunction` needs one level of dataflow (or matching `mbedtls_md_info_from_type(MBEDTLS_MD_SHA256)` as a nested
argument of `mbedtls_md_hmac` / `mbedtls_hkdf`, which is the common shape).

PSA (`psa/crypto`): macro `PSA_ALG_SHA_256` (`0x02000009`; neighbors `PSA_ALG_SHA_224`, `PSA_ALG_SHA_512_256`,
`PSA_ALG_SHA3_256`) as arg 0 of `psa_hash_compute` / `psa_hash_setup` / `psa_hash_compare`, or as the argument of the
builder macros `PSA_ALG_HMAC(...)` (mac), `PSA_ALG_HKDF(...)`, `PSA_ALG_HKDF_EXTRACT(...)`, `PSA_ALG_HKDF_EXPAND(...)`,
`PSA_ALG_PBKDF2_HMAC(...)`, `PSA_ALG_TLS12_PRF(...)` (KDF), `PSA_ALG_RSA_PSS(...)`, `PSA_ALG_RSA_PKCS1V15_SIGN(...)`,
`PSA_ALG_RSA_OAEP(...)`, `PSA_ALG_ECDSA(...)`, `PSA_ALG_DETERMINISTIC_ECDSA(...)` (digest), which in turn feed
`psa_set_key_algorithm`, `psa_mac_compute`, `psa_key_derivation_setup`, `psa_sign_hash`, ... Since the builders are
macros, a parser sees `PSA_ALG_HMAC(PSA_ALG_SHA_256)` as a call with an identifier argument. `PSA_HASH_LENGTH(PSA_ALG_SHA_256)`
is a size macro, not a use.

C++ shapes: `mbedtls_sha256_context` as a class member with `starts(&ctx_, /* is224 = */ false)` in the constructor,
`mbedtls_md_info_from_type(...)` nested as an argument, `constexpr mbedtls_md_type_t kDigestType = MBEDTLS_MD_SHA256;`,
`constexpr psa_algorithm_t kHmacAlg = PSA_ALG_HMAC(PSA_ALG_SHA_256);`.

### Crypto++ 8.9.0

Samples: `cryptopp/sha256_cryptopp.cpp`, `cryptopp/not_sha256.cpp`.

Includes: `cryptopp/sha` (Debian/Ubuntu package path `crypto++/sha`; both spellings in the wild), plus `cryptopp/hmac`,
`cryptopp/hkdf`, `cryptopp/pwdbased`, `cryptopp/rsa`, `cryptopp/pssr`, `cryptopp/eccrypto`, `cryptopp/drbg`,
`cryptopp/filters`. `cryptopp/sha` also defines `SHA1`, `SHA224`, `SHA384`, `SHA512`, so the include alone is not
enough.

SHA-256 is the class `CryptoPP::SHA256` (`StaticAlgorithmName()` = `"SHA-256"`, `DIGESTSIZE` = 32). No function names
the algorithm; the signal is the type, in these positions:
- a local/member/temporary: `CryptoPP::SHA256 hash;` then `CalculateDigest` / `Update` / `Final` / `Verify`;
  `HashFilter(hash, ...)` in a `StringSource` pipeline; `std::make_unique<CryptoPP::SHA256>()` stored as
  `HashTransformation`.
- a template argument: `HMAC<SHA256>` (mac), `HKDF<SHA256>`, `PKCS5_PBKDF2_HMAC<SHA256>`, `PKCS12_PBKDF<SHA256>`
  (KDF), `RSASS<PSS, SHA256>`, `RSASS<PKCS1v15, SHA256>`, `ECDSA<ECP, SHA256>`, `ECDSA_RFC6979<ECP, SHA256>`,
  `DSA2<SHA256>`, `RSAES<OAEP<SHA256>>` (digest), `HMAC_DRBG<SHA256, ...>`, `Hash_DRBG<SHA256, ...>` (optional; the
  Crypto++ defaults of `HMAC_DRBG`/`Hash_DRBG` are already SHA256, so `Hash_DRBG<>` hashes with SHA-256 without naming it).
- an alias: `using Hasher = CryptoPP::SHA256;`, and `using namespace CryptoPP;` turns all of the above into bare
  `SHA256`, which collides with OpenSSL's `SHA256()` function and the zedwood `SHA256` class - gate on a Crypto++
  include.

Implicit SHA-256 with no `SHA256` text (optional, like AES's `DefaultEncryptor`): `DefaultHashModule` typedef,
`DefaultEncryptorWithMAC` / `DefaultDecryptorWithMAC` (PBKDF over SHA256 + HMAC-SHA256). Combined typedefs
`RSASSA_PKCS1v15_SHA256_Signer` / `_Verifier`, `RSAES_OAEP_SHA256_Encryptor` / `_Decryptor` exist in `rsa.h`; they
are RSA by the combined-name rule (optional SHA-256).

### Standalone vendored implementations

Samples: `standalone/{bitcoin,bcon,picosha2,zedwood}/`, `standalone/not_sha256.cpp`. Headers in the sample
directories are declaration-only copies of the upstream public API.

| Implementation | Include (as LIM sees it) | Symbols | Function |
|---|---|---|---|
| Bitcoin Core (copied by thousands of forks) | `crypto/sha256`, `crypto/hmac_sha256`, `crypto/hkdf_sha256_32` | classes `CSHA256` (`Write`/`Finalize`/`Reset`, fluent), `CHMAC_SHA256`, `CHKDF_HMAC_SHA256_L32`; free `SHA256D64` (double SHA-256 of 64-byte blobs) | digest / mac / KDF / digest |
| Brad Conte crypto-algorithms (public domain) | `sha256` (`"sha256.h"`, any directory) | C functions `sha256_init`, `sha256_update`, `sha256_final`, type `SHA256_CTX`, `SHA256_BLOCK_SIZE` (= 32, the digest size) | digest |
| PicoSHA2 (MIT, header-only) | `picosha2` | namespace `picosha2`: `hash256(...)` (4 overloads + `std::ifstream`), `hash256_hex_string(...)`, class `hash256_one_by_one` (`process`/`finish`) | digest |
| zedwood.com "C++ sha256 function" | `sha256` | global class `SHA256` (`init`/`update`/`final`), free `std::string sha256(std::string)` | digest |

Names: `CSHA256` and `CHMAC_SHA256` are distinctive enough to match on name alone. `sha256_init/update/final` are used
by many unrelated vendored C files with different signatures, but all of them are SHA-256 implementations, so a
name-only match is still correct. `picosha2::*` is distinctive. zedwood's `SHA256` / `sha256()` are generic (user
helpers, Crypto++ with `using namespace`) - require the `sha256` include and no Crypto++/OpenSSL include. Bitcoin's
`CHash256`, `HashWriter`, `Hash(...)` (double SHA-256) and `CHash160` (SHA-256 + RIPEMD-160) are too generic to match
by name; leave them out. `SHA256AutoDetect()` selects an implementation and hashes nothing.

## False-positive traps

- **SHA-224 sharing SHA-256 machinery**: OpenSSL `SHA224_Init/Update/Final(SHA256_CTX *)`; CommonCrypto
  `CC_SHA224_*(CC_SHA256_CTX *)`; Nettle `#define sha224_update nettle_sha256_update` (so source text `sha224_update`
  compiles to the SHA-256 update - correct to label by source text as SHA-224); Mbed TLS `mbedtls_sha256(.., 1)` and
  `mbedtls_sha256_starts(ctx, 1)`; Crypto++ `SHA224` (same base class). Never key on `SHA256_CTX`,
  `mbedtls_sha256_context` or the update/finish functions alone.
- **Same family, different algorithm**: `EVP_sha224`, `EVP_sha512_256`, `EVP_sha3_256`, `"SHA2-512/256"` /
  `"SHA512-256"` / `"SHA-512/256"` (label SHA-512/256), `"SHA2-256/192"` / `"SHA-256/192"` / `"SHA256-192"` (truncated
  SHA-256, OpenSSL 3.4+, no LIM label - must not match), `"SHA3-256"`, `MBEDTLS_MD_SHA224`, `MBEDTLS_MD_SHA3_256`,
  `PSA_ALG_SHA_512_256`, `PSA_ALG_SHA3_256`, `QCryptographicHash::Sha224/Sha3_256/RealSha3_256/Keccak_256/Blake2s_256/
  Blake2b_256`, `CryptoPP::SHA224/SHA3_256/Keccak_256/BLAKE2s`, `CALG_SHA_384/512`, `BCRYPT_SHA384/512_ALGORITHM`,
  `GCRY_MD_SHA224`, `GCRY_MD_SHA512_256`. Anchored regexes (`^...$`) handle the string cases.
- **Combined names owned by other labels**: `"RSA-SHA256"`, `"sha256WithRSAEncryption"` (resolvable by
  `EVP_get_digestbyname`), `NID_sha256WithRSAEncryption`, `NID_ecdsa_with_SHA256`, `NID_dsa_with_SHA256`,
  `szOID_RSA_SHA256RSA`, `szOID_ECDSA_SHA256`, `CryptoPP::RSASSA_PKCS1v15_SHA256_Signer`, `EVP_aes_128_cbc_hmac_sha256`
  / `EVP_aes_256_cbc_hmac_sha256` (stitched AES cipher, AES label), BoringSSL `EVP_aead_aes_*_ctr_hmac_sha256`,
  `EVP_hpke_*_hkdf_sha256` (HPKE; optional), SLH-DSA `"SLH-DSA-SHA2-128s"` and `"...-WITH-SHA256"` (SLH-DSA parameter sets, not SHA-256).
- **TLS cipher-suite names**: `"TLS_AES_128_GCM_SHA256"`, `"ECDHE-RSA-AES128-SHA256"` in
  `SSL_CTX_set_ciphersuites` / `SSL_CTX_set_cipher_list`, `MBEDTLS_TLS1_3_AES_128_GCM_SHA256`, Botan TLS policy
  strings. TLS configuration, not a hash call.
- **Not a use**: comparisons (`EVP_MD_is_a(md, "SHA2-256")`, `EVP_MD_get_type(md) == NID_sha256`,
  `mbedtls_md_get_type(info) == MBEDTLS_MD_SHA256`, `hasher.algorithm() == QCryptographicHash::Sha256`,
  `wcscmp(alg, BCRYPT_SHA256_ALGORITHM)`), size queries (`SHA256_DIGEST_LENGTH`, `CC_SHA256_DIGEST_LENGTH`,
  `CryptoPP::SHA256::DIGESTSIZE`, `CSHA256::OUTPUT_SIZE`, `picosha2::k_digest_size`, `PSA_HASH_LENGTH(PSA_ALG_SHA_256)`,
  `QCryptographicHash::hashLength(Sha256)`), capability checks (`supportsAlgorithm`), self tests
  (`mbedtls_sha256_self_test`), build macros (`MBEDTLS_SHA256_C`, `OPENSSL_NO_SHA256`), Windows policy/blob constants
  (`CERT_CHAIN_WEAK_SHA256_ALLOW_NAME`, `DSA_HASH_ALGORITHM_SHA256`).
- **Rejected strings that look right**: Mbed TLS `mbedtls_md_info_from_string("SHA-256")` / `("sha256")` (NULL);
  OpenSSL `"SHA_256"`, `"SHA2_256"`; 1.1.1/LibreSSL `"SHA-256"`, `"SHA2-256"` (3.x only). Botan `"SHA256"`
  (only `"SHA-256"`).
- **User identifiers and strings**: `std::string sha256;` checksum members, `"sha256"` JSON keys, `"sha256:"` OCI
  digest prefixes, `SHA256SUMS` / `*.sha256` files, `"x-amz-content-sha256"` headers, user enums
  `ChecksumKind::Sha256`, user functions `verify_sha256_hex`, `QStringLiteral("sha256")`. Only API symbols/arguments
  should match.
- **Generic names**: bare `SHA256` (OpenSSL one-shot function, Crypto++ class with `using namespace`, zedwood class,
  user structs), bare `sha256(...)` (zedwood, user helpers), `sha256_init` etc. Use the include gate to decide which
  library is meant; all of them are SHA-256 when they hash, but user structs named `SHA256` that hold data are not.

## Suggested detection rules (LIM terms; suggestion, not a config)

No existing `Cpp.*.json` uses `Methods`/`MethodsWithArguments` yet (they are import-only), so C++ needs method and
argument matching, identifier-reference matching (function pointers, enum constants passed as arguments, type names
as template arguments) and, ideally, light constant propagation. For C APIs the declaring header is often reached
transitively, so gate on any include under the library directory (`openssl/*`, `mbedtls/*` or `psa/*`, `cryptopp/*`
or `crypto++/*`) rather than the exact header. All rules: `"algorithm": "SHA-256"`; `CryptoFunction` as noted.

- **OpenSSL**
  - `Methods` (Import `openssl/evp`, no Class): `EVP_sha256` (also as a bare identifier reference);
    Import `openssl/sha`: `SHA256`, `SHA256_Init`, `SHA256_Update`, `SHA256_Final`, `SHA256_Transform`,
    `SHA256_TransformBlocks`. Not `SHA256_CTX`.
  - `MethodsWithArguments`, `ArgumentParsing: Regexp`, pattern `(?i)^(SHA)(?:-|2-)?256$` (same shape as Node's
    `^(sha)(?:2-|-)?256$`, made case-insensitive because OpenSSL 3 is) plus OID `^(2\.16\.840\.1\.101\.3\.4\.2\.1)$`:
    arg 1 of `EVP_MD_fetch`, `EVP_Q_digest`; arg 0 of `EVP_get_digestbyname`; arg 3 of `EVP_Q_mac` (mac); arg 2 of
    `EVP_DigestSignInit_ex` / `EVP_DigestVerifyInit_ex`; arg 1 of `EVP_PKEY_CTX_set_rsa_oaep_md_name`,
    `EVP_PKEY_CTX_set_rsa_mgf1_md_name`; arg 1 of `OSSL_PARAM_construct_utf8_string` (mac when arg 0 is
    `OSSL_MAC_PARAM_DIGEST`, unset for `OSSL_KDF_PARAM_DIGEST`; optionally require arg 0 to match
    `^(?:OSSL_(?:MAC|KDF|SIGNATURE|ALG|PKEY)_PARAM_DIGEST|"digest")$`).
  - Identifier arguments: `^(?:SN|LN)_(sha256)$` and `^OSSL_DIGEST_NAME_(SHA2_256)$` in the same positions;
    `^NID_(sha256)$` as arg 0 of `EVP_get_digestbynid`, `RSA_sign`, `RSA_verify`.
  - `CryptoFunction=mac` when `EVP_sha256()` is a direct argument of `HMAC` / `HMAC_Init_ex`; otherwise `digest`;
    unset for `PKCS5_PBKDF2_HMAC`, `EVP_PKEY_CTX_set_hkdf_md`, `HKDF*`.
- **Qt**: `MethodsWithArguments` with identifier pattern `^(?:\w+::)*(Sha256)$` (matches `QCryptographicHash::Sha256`
  and alias `Hash::Sha256`; does not match `Sha3_256`, `RealSha3_256`, `Keccak_256`, `Blake2s_256`) at the positions in
  the Qt table: `QCryptographicHash` ctor arg 0, `QCryptographicHash::hash` arg 1, `QCryptographicHash::hashInto` arg 2,
  `QSslCertificate::digest` arg 0 (on any receiver of type `QSslCertificate`), `QMessageAuthenticationCode` ctor arg 0
  and `::hash` arg 2 / `::hashInto` arg 3 (mac), `QPasswordDigestor::deriveKeyPbkdf1/2` arg 0 (KDF). Import gate: any
  include whose last segment case-insensitively equals `QCryptographicHash`, `QMessageAuthenticationCode`,
  `QPasswordDigestor`, `QSslCertificate`, or `QtCore` / `QtNetwork` umbrella.
- **Windows**: identifier/string arguments `^(BCRYPT_SHA256_ALGORITHM|NCRYPT_SHA256_ALGORITHM)$` and `^L"(SHA256)"$`
  at arg 1 of `BCryptOpenAlgorithmProvider` (mac if arg 3 contains `BCRYPT_ALG_HANDLE_HMAC_FLAG`) and arg 0 of
  `CryptHashCertificate2`; `^(BCRYPT_SHA256_ALG_HANDLE)$` at arg 0 of `BCryptHash` / `BCryptCreateHash`;
  `^(BCRYPT_HMAC_SHA256_ALG_HANDLE)$` at arg 0 of `BCryptHash` / `BCryptCreateHash` (mac) and `BCryptDeriveKeyPBKDF2`
  (KDF); `^(CALG_SHA_256)$` at arg 1 of `CryptCreateHash` / `CryptHashCertificate`; `^(CERT_SHA256_HASH_PROP_ID)$` at
  arg 1 of `CertGetCertificateContextProperty`. The padding-struct, `HMAC_INFO.HashAlgid`, `BCryptBuffer.pvBuffer`,
  `BCryptSetProperty(.., BCRYPT_HKDF_HASH_ALGORITHM, ..)` and `pszObjId = szOID_NIST_sha256` shapes are initializers or
  member assignments, not call arguments: either match the identifier `BCRYPT_SHA256_ALGORITHM` / `CALG_SHA_256` /
  `szOID_NIST_sha256` anywhere outside a comparison, or accept missing them.
- **Mbed TLS**: `MethodsWithArguments` on the `is224` argument with pattern `^(?:0|false)$` (default to SHA-256 when
  it is not a literal): arg 3 of `mbedtls_sha256`, `mbedtls_sha256_ret`; arg 1 of `mbedtls_sha256_starts`,
  `mbedtls_sha256_starts_ret`. Identifier `^MBEDTLS_MD_(SHA256)$` at arg 0 of `mbedtls_md_info_from_type`,
  `mbedtls_pkcs5_pbkdf2_hmac_ext` (KDF), arg 1 of `mbedtls_pk_sign[_ext]` / `mbedtls_pk_verify[_ext]` /
  `mbedtls_ecdsa_write_signature` / `mbedtls_ecdsa_sign_det_ext`, arg 2 of `mbedtls_rsa_set_padding`; string
  `^(SHA256)$` (case-sensitive) at arg 0 of `mbedtls_md_info_from_string`. PSA: identifier `^(PSA_ALG_SHA_256)$` as any
  argument of `psa_hash_compute`, `psa_hash_setup`, `psa_hash_compare`, `PSA_ALG_HMAC` (mac), `PSA_ALG_HKDF`,
  `PSA_ALG_HKDF_EXTRACT`, `PSA_ALG_HKDF_EXPAND`, `PSA_ALG_PBKDF2_HMAC`, `PSA_ALG_TLS12_PRF` (KDF), `PSA_ALG_RSA_PSS`,
  `PSA_ALG_RSA_PKCS1V15_SIGN`, `PSA_ALG_RSA_OAEP`, `PSA_ALG_ECDSA`, `PSA_ALG_DETERMINISTIC_ECDSA` (digest). Exclude
  `PSA_HASH_LENGTH`, `PSA_HASH_BLOCK_LENGTH`.
- **Crypto++**: type reference `CryptoPP::SHA256` (or bare `SHA256` under a Crypto++ include) anywhere it appears as
  a declared type, `make_unique`/`new` argument, `using` target, or template argument; `CryptoFunction=mac` when the
  enclosing template is `HMAC`, unset for `HKDF` / `PKCS5_PBKDF2_HMAC` / `PKCS12_PBKDF` / `*_DRBG`. Exclude the
  `::DIGESTSIZE` / `::BLOCKSIZE` member access. Import gate: `cryptopp/*` or `crypto++/*`.
- **Standalone**: `Methods` by name with an Import gate: Import whose last segment is `sha256` (for
  `sha256_init`/`sha256_update`/`sha256_final`, class `SHA256` + free `sha256`), `crypto/sha256` /
  `crypto/hmac_sha256` / `crypto/hkdf_sha256_32` (for `CSHA256`, `SHA256D64`, `CHMAC_SHA256` (mac),
  `CHKDF_HMAC_SHA256_L32`), `picosha2` (for `picosha2::hash256`, `picosha2::hash256_hex_string`,
  `picosha2::hash256_one_by_one`). `CSHA256` and `CHMAC_SHA256` could match without the gate.

## Other implementations

Facts only (identifiers verified against headers as noted), no samples:

- **Botan 3** (`botan/hash`, `botan/mac`, `botan/kdf`, `botan/pwdhash`): string-driven and **case-sensitive**, only
  `"SHA-256"` (verified in `src/lib/hash/hash.cpp`; `"SHA256"` is not accepted). `Botan::HashFunction::create[_or_throw]("SHA-256")`,
  `Botan::MessageAuthenticationCode::create("HMAC(SHA-256)")`, `Botan::KDF::create("HKDF(SHA-256)")`,
  `Botan::PasswordHashFamily::create("PBKDF2(SHA-256)")`, signature padding strings `"EMSA_PKCS1(SHA-256)"`,
  `"PSS(SHA-256)"`, `"OAEP(SHA-256)"`, plain `"SHA-256"` as `PK_Signer` padding for ECDSA; FFI
  `botan_hash_init(&h, "SHA-256", 0)`. Regex `^(SHA-256)$` and `\((SHA-256)[,)]` inside the wrappers. Same rules as the
  MD5 research's Botan entry.
- **Apple CommonCrypto** (`CommonCrypto/CommonDigest`, `CommonCrypto/CommonHMAC`, `CommonCrypto/CommonKeyDerivation`;
  macOS SDK local): `CC_SHA256(data, len, md)`, `CC_SHA256_Init/Update/Final` on `CC_SHA256_CTX`, `CC_SHA256_DIGEST_LENGTH`;
  `CCHmac(kCCHmacAlgSHA256, ...)` / `CCHmacInit(&ctx, kCCHmacAlgSHA256, ...)` (mac); `CCKeyDerivationPBKDF(kCCPBKDF2,
  ..., kCCPRFHmacAlgSHA256, ...)` (KDF, arg 5). Traps: `CC_SHA224_*` takes `CC_SHA256_CTX`; with
  `COMMON_DIGEST_FOR_OPENSSL` the OpenSSL names `SHA256_Init` etc. are macros for `CC_SHA256_*`.
- **libsodium** (`sodium`; libsodium master headers): `crypto_hash_sha256`, `crypto_hash_sha256_init/update/final`
  (`crypto_hash_sha256_state`); `crypto_auth_hmacsha256`, `crypto_auth_hmacsha256_verify`, `crypto_auth_hmacsha256_init/
  update/final`, `crypto_auth_hmacsha256_keygen` (mac); `crypto_kdf_hkdf_sha256_extract[_init/_update/_final]`,
  `crypto_kdf_hkdf_sha256_expand`, `crypto_kdf_hkdf_sha256_keygen` (KDF). Exclude `*_bytes`, `*_statebytes`,
  `*_keybytes`, `*_bytes_min/max`. Note `crypto_hash_sha256` is SHA-256 but `crypto_generichash` is BLAKE2b.
- **Poco** (`Poco/SHA2Engine`, Poco `main` header): `Poco::SHA2Engine` with `ALGORITHM::SHA_256` - **the default
  constructor argument is `SHA_256`**, so `Poco::SHA2Engine engine;` is SHA-256 with no "256" text; also class
  `Poco::SHA2Engine256`; `Poco::HMACEngine<Poco::SHA2Engine256>` (mac). Traps: `SHA2Engine(SHA_224|SHA_384|SHA_512|
  SHA_512_224|SHA_512_256)`, `SHA2Engine224/384/512`. `Poco::Crypto::DigestEngine("SHA256")` takes OpenSSL names
  (case-insensitive in 3.x) - the OpenSSL regex applies.
- **libgcrypt** (`gcrypt`; Homebrew local): `GCRY_MD_SHA256` (8) at arg 0 of `gcry_md_hash_buffer` / arg 1 of
  `gcry_md_open` (HMAC when flags include `GCRY_MD_FLAG_HMAC`), arg 3 (subalgo) of `gcry_kdf_derive(.., GCRY_KDF_PBKDF2,
  GCRY_MD_SHA256, ..)`; `GCRY_MAC_HMAC_SHA256` (101) at arg 1 of `gcry_mac_open` (mac). Traps: `GCRY_MD_SHA224`,
  `GCRY_MD_SHA512_256`, `GCRY_MD_SHA3_256`.
- **Nettle** (`nettle/sha2`, `nettle/hmac`, `nettle/pbkdf2`; Homebrew local): `sha256_init/update/digest` (macros for
  `nettle_sha256_*`) on `struct sha256_ctx`, `nettle_sha256` (`struct nettle_hash`), `hmac_sha256_set_key/update/digest`
  (mac), `pbkdf2_hmac_sha256` (KDF). Trap: `sha224_update` / `sha224_digest` are SHA-224 even though `sha224_update`
  expands to `nettle_sha256_update`; `sha256_digest` name clashes with Brad-Conte-style snippets (both SHA-256).
- **wolfSSL** native API (`wolfssl/wolfcrypt/sha256`, `wolfssl/wolfcrypt/hmac`; upstream master): `wc_InitSha256`,
  `wc_InitSha256_ex`, `wc_Sha256Update`, `wc_Sha256Final`, `wc_Sha256FinalRaw`, `wc_Sha256Hash` on `wc_Sha256`;
  `wc_HmacSetKey(&hmac, WC_SHA256, ...)` (mac), `wc_PBKDF2(.., WC_SHA256)` (KDF), `WC_HASH_TYPE_SHA256`. Its OpenSSL
  compat layer (`wolfssl/openssl/sha`, `wolfssl/openssl/evp`) reuses the OpenSSL names. Trap: `wc_InitSha224` /
  `wc_Sha224*`.
- **stbrumme hash-library** (`sha256`, zlib license): class `SHA256` with `operator()(text)`, `add`, `getHash`; same
  generic-name problem as zedwood. **System-Glitch/SHA256**: class `SHA256` with `update`/`digest`/`toString`.
- Boost has no public SHA-256 (only `boost::uuids::detail::sha1`); Abseil has none; the C++ standard library has none.

## Compile checks

| Sample | Checked how |
|---|---|
| `openssl/sha256_evp.cpp`, `sha256_lowlevel.cpp`, `sha256_mac_kdf.cpp`, `not_sha256.cpp` | `c++ -std=c++20 -fsyntax-only -Wall -Wno-deprecated-declarations` against Homebrew OpenSSL 3.5.2: clean. `sha256_mac_kdf.cpp` was also linked and run against libcrypto 3.5.2 (HMAC via `HMAC()`, `EVP_MAC` "SHA256", `EVP_Q_mac` "SHA2-256" agree; HKDF via `EVP_PKEY` and `EVP_KDF` "SHA-256" agree; PBKDF2 via `PKCS5_PBKDF2_HMAC` and `EVP_KDF` "sha256" agree). Name aliases verified with a runtime probe (`EVP_MD_fetch` / `EVP_get_digestbyname`) |
| `openssl/sha256_boringssl.cpp` | same flags against BoringSSL main `include/` (f24cd3c): clean |
| `mbedtls/sha256_mbedtls.cpp`, `sha256_psa.cpp`, `not_sha256.cpp` | against Mbed TLS 3.6.8 `include/`: clean |
| `mbedtls/sha256_mbedtls2.cpp` | against Mbed TLS 2.28.10 `include/`: clean |
| `mbedtls/sha256_psa.cpp` | also against TF-PSA-Crypto 1.3.0 `include/` + `drivers/builtin/include/`: clean |
| `cryptopp/*.cpp` | against Crypto++ 8.9.0 headers: clean |
| `windows/*.cpp` | `clang++ -fsyntax-only --target=x86_64-w64-windows-gnu` against mingw-w64 master headers (8960fd4) with tiny local stand-ins for `<vector>`/`<memory>`/`<cstring>`: clean. **Not** compiled against the Microsoft Windows SDK; names also checked on learn.microsoft.com |
| `qt/*.cpp` | **not compiled against Qt** (no Qt locally). Syntax-checked against hand-written stub headers that transcribe the qtbase v6.10.1 signatures of `QCryptographicHash`, `QMessageAuthenticationCode`, `QPasswordDigestor`, `QSslCertificate`; every call was checked against the real upstream headers. `sha256_into_buffer` needs Qt 6.8+, `algorithm()`/`supportsAlgorithm()` 6.5+ |
| `standalone/*/use_sha256.cpp`, `standalone/not_sha256.cpp` | against their own declaration-only headers (written from upstream header texts): clean |

Header copies used for checking live only in the session scratchpad; nothing was installed. The `CMakeLists.txt` files
were not exercised.

## Sources

- OpenSSL: local `/opt/homebrew/opt/openssl@3/include/openssl/{evp,sha,obj_mac,core_names,kdf,hmac,rsa}.h` (3.5.2) and a
  runtime probe against libcrypto 3.5.2; https://docs.openssl.org/3.5/man3/EVP_MD_fetch/ ,
  https://docs.openssl.org/3.5/man7/EVP_MD-SHA2/
- BoringSSL: https://github.com/google/boringssl/blob/main/include/openssl/sha2.h, `.../digest.h`, `.../hkdf.h`, `.../hpke.h`
- Qt: https://github.com/qt/qtbase/blob/v6.10.1/src/corelib/tools/qcryptographichash.h,
  `.../src/corelib/tools/qmessageauthenticationcode.h`, `.../src/network/ssl/qpassworddigestor.h`,
  `.../src/network/ssl/qsslcertificate.h`; https://doc.qt.io/qt-6/qcryptographichash.html
- Windows: https://github.com/mingw-w64/mingw-w64/blob/master/mingw-w64-headers/include/bcrypt.h, `.../wincrypt.h`,
  `.../ncrypt.h`; https://learn.microsoft.com/en-us/windows/win32/seccng/cng-algorithm-identifiers,
  https://learn.microsoft.com/en-us/windows/win32/seccng/cng-algorithm-pseudo-handles,
  https://learn.microsoft.com/en-us/windows/win32/seccrypto/alg-id
- Mbed TLS: https://github.com/Mbed-TLS/mbedtls/tree/mbedtls-3.6.8 (`include/mbedtls/{sha256,md,hkdf,pkcs5,pk,rsa,ecdsa}.h`,
  `include/psa/crypto_values.h`, `library/md.c` name table), https://github.com/Mbed-TLS/mbedtls/tree/mbedtls-2.28.10
  (`include/mbedtls/sha256.h`), https://github.com/Mbed-TLS/TF-PSA-Crypto/tree/v1.3.0
- Crypto++ 8.9.0: https://github.com/weidai11/cryptopp/tree/CRYPTOPP_8_9_0 (`sha.h`, `hmac.h`, `hkdf.h`, `pwdbased.h`,
  `rsa.h`, `drbg.h`, `default.h`)
- Standalone: https://github.com/bitcoin/bitcoin/blob/master/src/crypto/sha256.h, `.../hmac_sha256.h`,
  `.../hkdf_sha256_32.h`, `.../src/hash.h`; https://github.com/B-Con/crypto-algorithms/blob/master/sha256.h;
  https://github.com/okdshin/PicoSHA2/blob/master/picosha2.h; http://www.zedwood.com/article/cpp-sha256-function;
  https://github.com/stbrumme/hash-library/blob/master/sha256.h; https://github.com/System-Glitch/SHA256
- Others: https://github.com/randombit/botan/blob/master/src/lib/hash/hash.cpp; local macOS SDK
  `usr/include/CommonCrypto/{CommonDigest,CommonHMAC,CommonKeyDerivation}.h`; https://github.com/jedisct1/libsodium/tree/master/src/libsodium/include/sodium
  (`crypto_hash_sha256.h`, `crypto_auth_hmacsha256.h`, `crypto_kdf_hkdf_sha256.h`);
  https://github.com/pocoproject/poco/blob/main/Foundation/include/Poco/SHA2Engine.h; local `/opt/homebrew/include/gcrypt.h`,
  `/opt/homebrew/include/nettle/{sha2,hmac}.h`; https://github.com/wolfSSL/wolfssl/blob/master/wolfssl/wolfcrypt/sha256.h
- GitHub code search counts: `gh api search/code` (legacy code search), 2026-12-26.
- LIM parity: `src/Lim.Common/Resources/FrameworkUsagesExtractors/{Go.Go,Java.,Kotlin.,Scala.,Node.,Python.,Rust.,Dotnet.}Sha256CryptographyAlgorithm.json`,
  `Dotnet.HmacSha256CryptographyAlgorithm.json`, `Node.RsaSignature.json`, `Scala.RsaSignature.json`.
