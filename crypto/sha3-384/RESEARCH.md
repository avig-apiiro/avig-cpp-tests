# SHA3-384 from C++ - detection research

This file covers what differs from SHA3-256. The machinery shared by every SHA-3 size is in
[../sha3-256/RESEARCH.md - SHA-3 family-wide facts](../sha3-256/RESEARCH.md#sha-3-family-wide-facts-shared-with-sha3-384--sha3-512):
how each library names a size, where Keccak and SHAKE hide, shared update/final calls, identifier collisions and regex
shapes. Read that section first. Below, every SHA3-256 fact is restated with the 384 values and checked again.

## Summary

SHA3-384 (FIPS 202, 2015) is the 384-bit fixed-output SHA-3: Keccak-f[1600] with rate 832 bits (104-byte block),
capacity 768 and the FIPS 202 suffix `0x06`. The digest is 48 bytes and the NIST OID is `2.16.840.1.101.3.4.2.9`. In
C++ it shows up as a plain digest, as HMAC-SHA3-384, in HKDF and PBKDF2, and as the digest of RSA-PSS and ECDSA
signatures, often next to P-384 for "192-bit security" profiles. LIM label: `"algorithm": "SHA3-384"`. It has no key
length, mode or padding. The only property any config sets is .NET's `CryptoFunction`: `digest` in
`Dotnet.Sha3384CryptographyAlgorithm.json` and `mac` in `Dotnet.HmacSha3384CryptographyAlgorithm.json`.

Parity: the 384 configs for Go, Java, Kotlin, Scala, Node, Python, Rust and .NET are the SHA3-256 configs with the
size and the OID arc swapped (`.8` becomes `.9`). A diff after normalizing the size shows no other change. So the SHA3-256
parity rules apply as they are:
- HMAC, HKDF and PBKDF2 over SHA3-384 get the SHA3-384 label. KDF uses get no `CryptoFunction`.
- A hash-only symbol inside a signature or OAEP call counts.
- Combined signature names belong to the signature label. `Node.RsaSignature.json` matches `SHA3-(?:224|256|384|512)`.
- Keccak-384, SHAKE, KMAC and cSHAKE are never labeled SHA3-384.

How SHA3-384 differs from SHA3-256 for detection:
1. **The main false positive is SHA-384 (SHA-2), not Keccak.** SHA-384 is far more common, and its spellings are one
   character away from SHA3-384: `"SHA-384"` vs `"SHA3-384"`, `SHA384` vs `SHA3_384`, `Sha384` vs `Sha3_384`,
   `EVP_sha384` vs `EVP_sha3_384`, `"SHA-384"` vs `"SHA-3(384)"` in Botan, `Botan::SHA_384` vs `SHA_3_384`.
   OpenSSL resolves `"SHA-384"`, `"SHA384"` and `"SHA2-384"` to SHA2-384 (verified). Any pattern with an optional
   `3`, such as `SHA-?3?[-_]?384`, is wrong.
2. **Keccak-384 is a weak trap.** Ethereum uses Keccak-256, so Keccak-384 is rare in practice. It still exists in
   OpenSSL (`"KECCAK-384"`), Crypto++ (`Keccak_384`), Qt (`Keccak_384`, and `Sha3_384` under `QT_SHA3_KECCAK_COMPAT`),
   Botan (`"Keccak-1600(384)"`), Boost.Hash2 (`keccak_384`), stbrumme (`Keccak::Keccak384`), SHA3IUF (Keccak flag) and
   XKCP (suffix `0x01`). AWS-LC (`EVP_keccak256` only) and ethash (keccak256/512) have no Keccak-384.
3. **No SHAKE shares the SHA3-384 machinery.** No SHAKE uses rate 832, and tiny_sha3's `sha3_init(c, 48)` matches no
   SHAKE macro (`shake256_init` is `sha3_init(c, 32)`). Nettle has no `sha3_384_shake` (only the 128 and 256 sizes
   have one). The tiny_sha3 and Nettle SHAKE suppressions needed for SHA3-256 are not needed here. The remaining SHAKE
   trap is SHAKE256 truncated to 48 bytes.
4. **Some sources lack the 384 size**: Bitcoin Core (`SHA3_256` class only) and ethash. Everything else that has
   SHA3-256 also has SHA3-384: OpenSSL, BoringSSL (`EVP_sha3_384`), AWS-LC, LibreSSL, Crypto++, Qt, Botan, Mbed TLS,
   libgcrypt, Nettle, wolfSSL, Windows CNG, Boost.Hash2, SHA3IUF, tiny_sha3, XKCP and stbrumme.
5. **stbrumme's default is 256**, so `SHA3 sha3;` is a negative for SHA3-384. Only `SHA3(SHA3::Bits384)` counts.
6. **"384" also names a curve**: `"P-384"`, `NID_secp384r1`, `"secp384r1"` and `CryptoPP::ASN1::secp384r1()` are
   EC curves. Never infer SHA3-384 from a bare `384`.

## Libraries chosen

Counts come from GitHub code search (`"<query>" language:C++`, legacy code search, 2026-12-26). The search is
case-insensitive and token-based, and the counts include vendored copies of the libraries.

| Query | Count |
|---|---|
| `SHA3_384 cryptopp` | 2560 |
| `Keccak_384 cryptopp` | 770 (mostly copies of Crypto++ itself) |
| `EVP_sha3_384` | 385 |
| `"SHA3_384" "sha3.h" -cryptopp` | 362 |
| `QCryptographicHash::Sha3_384` | 244 |
| `sha3_Init384` | 153 |
| `QCryptographicHash::Keccak_384` | 143 |
| `QCryptographicHash::RealSha3_384` | 120 |
| `"SHA3-384" EVP_get_digestbyname` | 101 |
| `CryptoPP::SHA3_384` | 67 |
| `"SHA-3(384)" Botan` | 67 |
| `"SHA3-384" EVP_MD_fetch` | 66 |
| `MBEDTLS_MD_SHA3_384` | 38 |
| `PSA_ALG_SHA3_384` | 29 |
| `GCRY_MD_SHA3_384` | 19 |
| `sha3_384_init sha3_384_digest` (Nettle) | 17 |
| `"SHA3-384" Botan` | 16 |
| `SHA3::Bits384` | 11 |
| `CryptoPP::Keccak_384` | 9 |
| `MBEDTLS_SHA3_384` | 7 |
| `wc_InitSha3_384` | 7 |
| `Keccak_HashInitialize_SHA3_384` | 4 |
| `BCRYPT_SHA3_384_ALGORITHM` | 4 |
| `SimpleFIPS202 SHA3_384` | 1 |
| `BCRYPT_SHA3_384_ALG_HANDLE` | 1 |

The library set is the same as for SHA3-256, because each of them implements SHA3-384.

| Library | Version checked | Header(s) (as LIM sees them) | Why chosen |
|---|---|---|---|
| Crypto++ | 8.9.0 (`CRYPTOPP_VERSION 890`) | `cryptopp/sha3` (Debian: `crypto++/sha3`), `cryptopp/keccak` (trap), `cryptopp/sha` (SHA-384 trap), `cryptopp/hmac`, `cryptopp/hkdf`, `cryptopp/pwdbased`, `cryptopp/rsa`, `cryptopp/pssr`, `cryptopp/eccrypto` | Highest count; the algorithm is named by a type, with heavy template use |
| OpenSSL 3.x (+ BoringSSL / AWS-LC / LibreSSL deltas) | 3.5.2 headers and runtime (Homebrew); BoringSSL main (f24cd3c); AWS-LC main (90c8f07) | `openssl/evp`, `openssl/hmac`, `openssl/kdf`, `openssl/core_names`, `openssl/obj_mac`, `openssl/rsa`, `openssl/x509`; BoringSSL/AWS-LC `openssl/digest`, `openssl/hkdf` | About 550 hits (getter plus strings); on every distro; EVP-only |
| Qt 5.9.2+ / 6.x | qtbase v6.10.1 and 5.15 headers | `QCryptographicHash` / `QtCore/QCryptographicHash` / `qcryptographichash`, `QMessageAuthenticationCode`, `QtNetwork/QPasswordDigestor`, `QtNetwork/QSslCertificate` | About 360 hits (`Sha3_384` plus `RealSha3_384`); the default hash API of Qt apps |
| Standalone vendored implementations | upstream master headers | `sha3` (SHA3IUF / tiny_sha3 / stbrumme), `SimpleFIPS202` / `KeccakHash` (XKCP) | `sha3_Init384` 153 plus 362 generic `sha3.h` hits; copying a sha3.c is a common route |
| Botan 3 (+ Botan 2, FFI) | 3.14 headers, master `hash.cpp`, 2.19 headers | `botan/hash`, `botan/mac`, `botan/kdf`, `botan/pwdhash`, `botan/pubkey`, `botan/pk_options`, `botan/ffi`; Botan 2 `botan/sha3`, `botan/hmac` | 83 hits; purely string-driven with an unusual spec. Mbed TLS (about 74) is a close tie; Botan was kept for symmetry with SHA3-256 |

Runners-up are listed in [Other implementations](#other-implementations) with facts only and no samples: Mbed TLS 3.5+
/ PSA, libgcrypt, Nettle, wolfSSL, Windows CNG and Boost.Hash2. Libraries without SHA-3 are the same as for SHA3-256:
libsodium, Apple CommonCrypto, Poco, Abseil and the C++ standard library. Libraries without the 384 size: Bitcoin
Core and ethash.

## Size table (SHA3-384 row of the family table, re-verified)

| Fact | Value | Verified in |
|---|---|---|
| rate / block bytes / digest bytes | 832 bits / 104 / 48 | libcrypto 3.5.2 `EVP_MD_get_block_size` = 104 (Keccak-384 too); Nettle `SHA3_384_BLOCK_SIZE 104`; XKCP macro |
| OID | `2.16.840.1.101.3.4.2.9` | `obj_mac.h` `OBJ_sha3_384 OBJ_nist_hashalgs,9L`; runtime fetch |
| OpenSSL NID | `NID_sha3_384` 1098 (AWS-LC: 967) | `obj_mac.h`; AWS-LC `nid.h` |
| OpenSSL HMAC PRF NID | `NID_hmac_sha3_384` 1104, SN `id-hmacWithSHA3-384`, LN `hmac-sha3-384` | `obj_mac.h` |
| Signature NIDs (other labels) | `NID_dsa_with_SHA3_384` 1110, `NID_ecdsa_with_SHA3_384` 1114, `NID_RSA_SHA3_384` 1118 (LN `RSA-SHA3-384`, SN `id-rsassa-pkcs1-v1_5-with-sha3-384`) | `obj_mac.h` |
| Qt | `Keccak_384` = 9, `RealSha3_384` = 13, `Sha3_384` = `RealSha3_384` (or `Keccak_384` under `QT_SHA3_KECCAK_COMPAT`); `Blake2b_384` is a separate enumerator | qtbase v6.10.1 `qcryptographichash.h` |
| Crypto++ | `class SHA3_384 : public SHA3_Final<48> {}`; `DOCUMENTED_TYPEDEF(Keccak_Final<48>, Keccak_384)`; `PKCS_DigestDecoration<SHA3_384>` exists | 8.9.0 `sha3.h`, `keccak.h`, `pkcspad.h` |
| Mbed TLS | `MBEDTLS_SHA3_384` (enum `mbedtls_sha3_id`), `MBEDTLS_MD_SHA3_384` = 0x12, `PSA_ALG_SHA3_384` = 0x02000012, md string `"SHA3-384"` | 3.6.8 `sha3.h`, `md.h`, `crypto_values.h`, `md.c` |
| libgcrypt | `GCRY_MD_SHA3_384` = 314, `GCRY_MAC_HMAC_SHA3_384` = 117 | local `gcrypt.h` 1.12.2 |
| Windows CNG | `BCRYPT_SHA3_384_ALG_HANDLE` 0x3C1, `BCRYPT_HMAC_SHA3_384_ALG_HANDLE` 0x3F1, `BCRYPT_SHA3_384_ALGORITHM` = `L"SHA3-384"` | mingw-w64 `bcrypt.h` (handles only; the string macro is in the Windows SDK, per learn.microsoft.com) |

## Per-library detection facts

### Crypto++ 8.9.0

Samples: `cryptopp/sha3_384_cryptopp.cpp`, `cryptopp/not_sha3_384.cpp`.

The shapes are the same as for SHA3-256, with `SHA3_384` / `SHA3_Final<48>` as the type:
- a local, member or temporary, with `CalculateDigest`, `Update`, `Final` or `HashFilter`, or
  `std::make_unique<CryptoPP::SHA3_384>()`.
- `CryptoPP::SHA3_Final<48>`.
- a template argument: `HMAC<SHA3_384>` (mac), `HKDF<SHA3_384>`, `PKCS5_PBKDF2_HMAC<SHA3_384>` (KDF),
  `RSASS<PSS, SHA3_384>`, `RSASS<PKCS1v15, SHA3_384>`, `ECDSA<ECP, SHA3_384>`, `RSAES<OAEP<SHA3_384>>` (digest).
- an alias: `using X = CryptoPP::SHA3_384;`, or the bare `SHA3_384` after `using namespace CryptoPP;`.

`StaticAlgorithmName()` is `"SHA3-384"`. The 5.6.2-5.6.3 version trap (`SHA3_*` was Keccak) applies to every size.

Traps:
- **`CryptoPP::SHA384`** (in `cryptopp/sha.h`, SHA-2) and its uses inside `HMAC<SHA384>` and `RSASS<PSS, SHA384>`.
  The names differ only by the `3_`.
- `Keccak_384` / `Keccak_Final<48>`.
- `SHAKE256 xof(48)`.
- `SHA3_256` / `SHA3_512`, the `SHA3` base, and `SHA3_384::DIGESTSIZE`.

### OpenSSL 3.x (and BoringSSL / AWS-LC / LibreSSL)

Samples: `openssl/sha3_384_evp.cpp`, `openssl/sha3_384_mac_kdf.cpp`, `openssl/sha3_384_boringssl_awslc.cpp`,
`openssl/not_sha3_384.cpp`.

There is no low-level `SHA3_384()` / `SHA3_384_Init`. Those names exist only in wolfSSL's compat layer.

By symbol:
- `EVP_sha3_384()` (in `openssl/evp`; in BoringSSL/AWS-LC `openssl/digest`), also as a function pointer.
- `NID_sha3_384`, `SN_sha3_384` ("SHA3-384"), `LN_sha3_384` ("sha3-384"), `OSSL_DIGEST_NAME_SHA3_384` ("SHA3-384").

Strings, from a runtime probe against libcrypto 3.5.2:
- `EVP_MD_fetch` accepts `SHA3-384`, `sha3-384`, `Sha3-384` and `2.16.840.1.101.3.4.2.9`.
- It rejects `SHA3_384`, `sha3_384`, `SHA3384`, `SHA-3-384`, `SHA-3(384)`, `SHA3` and `id-sha3-384`.
- `KECCAK-384` and `keccak-384` fetch the **separate Keccak-384** digest. `EVP_get_digestbyname` does not resolve them.
  The two digests differ: `"abc"` gives SHA3-384 `ec014982...` and Keccak-384 `f7df1165...`.
- `SHA-384`, `SHA384`, `sha384` and `SHA2-384` fetch **SHA2-384**.
- `SHAKE384`, `SHAKE-384`, `KECCAK-KMAC-384` and `SHA512-384` do not exist and return NULL.
- `EVP_get_digestbyname` also resolves `RSA-SHA3-384` and `id-rsassa-pkcs1-v1_5-with-sha3-384` to SHA3-384; both
  belong to the RSA label. `ecdsa_with_SHA3-384`, `dsa_with_SHA3-384`, `hmac-sha3-384` and `id-hmacWithSHA3-384`
  return NULL.

Argument positions are the same as for SHA3-256:

| Function | Argument holding the digest |
|---|---|
| `EVP_MD_fetch`, `EVP_Q_digest` | 1 |
| `EVP_get_digestbyname` | 0 |
| `EVP_Q_mac` (mac) | 3 |
| `EVP_DigestSignInit_ex` / `EVP_DigestVerifyInit_ex` | 2 |
| `EVP_PKEY_CTX_set_rsa_oaep_md_name` / `_set_rsa_mgf1_md_name` | 1 |
| `OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST \| OSSL_KDF_PARAM_DIGEST \| ..., "SHA3-384", 0)` | 1 |

Runtime check: `HMAC(EVP_sha3_384())`, `EVP_Q_mac "SHA3-384"` and `EVP_Q_mac "sha3-384"` give the same MAC. HKDF with
`"SHA3-384"` and PBKDF2 with `EVP_sha3_384()` both derive.

`CryptoFunction` rules are as for SHA3-256: `mac` when the getter is a direct argument of `HMAC` / `HMAC_Init_ex`,
when the string is in `EVP_Q_mac`, or in an `OSSL_MAC_PARAM_DIGEST` param. Unset for KDFs. `digest` otherwise.

Variants:
- BoringSSL main: `EVP_sha3_384()` only (digest.h). There are no NIDs and no name lookup. `HKDF*` takes the digest as
  arg 2.
- AWS-LC: the getter, `NID_sha3_384` = 967, and names. **No Keccak-384** (`EVP_keccak256` only).
- LibreSSL: `EVP_sha3_384()`, guarded by `OPENSSL_NO_SHA3`.

Traps:
- `EVP_sha384`, `NID_sha384` / `SN_sha384` / `LN_sha384`, `OSSL_DIGEST_NAME_SHA2_384` (`"SHA2-384"`), and the strings
  `"SHA-384"`, `"SHA384"`, `"SHA2-384"`.
- `"KECCAK-384"`.
- `EVP_shake256` with a 48-byte `EVP_DigestFinalXOF`.
- `EVP_sha3_256` / `EVP_sha3_512`.
- The signature NIDs and `NID_hmac_sha3_384`.
- `EVP_MD_is_a` / `EVP_MD_get_type ==` comparisons.
- The curve names `"P-384"` and `NID_secp384r1`.

### Qt (QtCore / QtNetwork) 5.9.2+ and 6.x

Samples: `qt/sha3_384_qt.cpp`, `qt/not_sha3_384.cpp`, `qt/not_sha3_384_keccak_compat.cpp`.

`RealSha3_384` (13) is always SHA3-384. `Sha3_384` is SHA3-384 on Qt 5.9.2 and later unless `QT_SHA3_KECCAK_COMPAT`
is defined. `Keccak_384` (9) is always Keccak. Positions are as for SHA-256 and SHA3-256:

| API | Argument | CryptoFunction |
|---|---|---|
| `QCryptographicHash` constructor | 0 | digest |
| `QCryptographicHash::hash` | 1 | digest |
| `QCryptographicHash::hashInto` (6.8+) | 2 | digest |
| `QSslCertificate::digest` | 0 | digest |
| `QMessageAuthenticationCode` constructor | 0 | mac |
| `QMessageAuthenticationCode::hash` | 2 | mac |
| `QMessageAuthenticationCode::hashInto` | 3 | mac |
| `QPasswordDigestor::deriveKeyPbkdf2` | 0 | unset (KDF) |

`deriveKeyPbkdf1` accepts only Sha1 and Md5. The size query, capability check and comparison are not uses.

Traps:
- **`QCryptographicHash::Sha384`** (SHA-2).
- `Keccak_384`.
- **`Blake2b_384`**, which has no SHA3-256 counterpart: the `Blake2b_*` enumerators are 160, 256, 384 and 512. A
  `\w*384` pattern would hit it.
- `Sha3_256` / `RealSha3_512`.

### Standalone vendored implementations

Samples: `standalone/{sha3iuf,tiny_sha3,xkcp,stbrumme}/use_sha3_384.cpp` and `not_sha3_384.cpp`. The headers are the
same upstream copies used for SHA3-256.

| Implementation | Include (as LIM sees it) | SHA3-384 symbols | Traps |
|---|---|---|---|
| brainhub/SHA3IUF | `sha3` | `sha3_Init384(ctx)`; `sha3_Init(ctx, 384)` (arg 1); `sha3_HashBuffer(384, SHA3_FLAGS_NONE, ...)` (arg 0 = 384 and arg 1 not `SHA3_FLAGS_KECCAK`) | `sha3_SetFlags(ctx, SHA3_FLAGS_KECCAK)` in the same function gives Keccak-384; `sha3_Init256`, `sha3_Init(.., 512)` |
| mjosaarinen/tiny_sha3 | `sha3` | `sha3(in, len, md, 48)` (arg 3 = **48 bytes**), `sha3_init(ctx, 48)` (arg 1) + `sha3_final` | No SHAKE collision at 48. `shake256_init` with `shake_out(.., 48)` is SHAKE256. `sha3(.., 384)` passes bits where bytes are expected: `sha3_init` does not validate, so the rate is negative and the code is broken, not SHA3-384 |
| XKCP | `SimpleFIPS202`, `KeccakHash` | `SHA3_384(out, in, len)`; macro `Keccak_HashInitialize_SHA3_384(&h)`; raw `Keccak_HashInitialize(&h, 832, 768, 384, 0x06)` | The raw call with `0x01` is Keccak-384; `SHAKE256(out, 48, ...)`; `SHA3_512`, `Keccak_HashInitialize_SHA3_256` |
| stbrumme hash-library | `sha3` | **only** `SHA3(SHA3::Bits384)` (as a local, temporary or member initializer) | **`SHA3 sha3;` and `SHA3()(..)` are SHA3-256** (default `Bits256`); `Keccak(Keccak::Keccak384)`; `SHA3(SHA3::Bits512)` |
| Bitcoin Core, ethash | - | none (no 384 size) | - |

### Botan 3 (and Botan 2, FFI)

Samples: `botan/sha3_384_botan3.cpp`, `botan/sha3_384_botan2_legacy.cpp`, `botan/sha3_384_botan_ffi.cpp`,
`botan/not_sha3_384.cpp`.

The spec is `"SHA-3(384)"`: exact and case-sensitive. Master `hash.cpp` matches `"SHA-3({bits:int=512})"`, so bare
`"SHA-3"` is SHA3-512, and `"SHA3-384"` is rejected. The positions and nested forms are the same as for SHA3-256:
- `HashFunction::create[_or_throw]`
- `botan_hash_init` (arg 1)
- `"HMAC(SHA-3(384))"` (mac)
- `"HKDF(SHA-3(384))"`, `"PBKDF2(SHA-3(384))"` (KDF)
- `"PSS(SHA-3(384))"`, `"PKCS1v15(SHA-3(384))"` / `"EMSA_PKCS1(SHA-3(384))"`, `"OAEP(SHA-3(384))"`
- plain `"SHA-3(384)"` as arg 2 of `PK_Signer` (ECDSA)
- `PK_Signature_Options().with_hash("SHA-3(384)")` (3.14+)

Botan 2 also has the classes `Botan::SHA_3_384` and `Botan::SHA_3(384)`.

Traps:
- **`"SHA-384"`** (SHA-2; `hash.cpp` `algo_spec == "SHA-384"`), `"HMAC(SHA-384)"`, and Botan 2 `Botan::SHA_384`
  (`botan/sha2_64.h`).
- `"Keccak-1600(384)"`: `Keccak_1600` accepts 224, 256, 384 and 512.
- `"SHAKE-256(384)"`, `"BLAKE2b(384)"`, `"SHA-3(256)"`, `"SHA-3"`.
- The OID names `"ECDSA/SHA-3(384)"`, `"DSA/SHA-3(384)"`, `"RSA/PKCS1v15(SHA-3(384))"` and `"RSA/EMSA3(SHA-3(384))"`
  (`static_oids.cpp`), used with `OID::from_string`. They are signature labels, and the `^\w+\(` anchor skips them.

### Other implementations

Facts only, checked against headers. These are the SHA3-256 facts with the size swapped and re-grepped:
- **Mbed TLS 3.5+** (3.6.8):
  - `mbedtls_sha3(MBEDTLS_SHA3_384, ...)` (arg 0) and `mbedtls_sha3_starts(&ctx, MBEDTLS_SHA3_384)` (arg 1).
  - `MBEDTLS_MD_SHA3_384` (0x12) to `mbedtls_md_info_from_type`.
  - `mbedtls_md_info_from_string("SHA3-384")`. The `md.c` table has `{ "SHA3-384", MBEDTLS_MD_SHA3_384 }` next to
    `{ "SHA384", MBEDTLS_MD_SHA384 }`. **`"SHA384"` is SHA-2.**
  - `PSA_ALG_SHA3_384` (0x02000012) and its wrappers `PSA_ALG_HMAC(..)` / `PSA_ALG_HKDF(..)` / `PSA_ALG_RSA_PSS(..)` /
    `PSA_ALG_ECDSA(..)`.
  - Traps: `MBEDTLS_MD_SHA384`, `PSA_ALG_SHA_384` (SHA-2, underscore after `SHA`).
- **libgcrypt** (1.12.2): `GCRY_MD_SHA3_384` (314) to `gcry_md_hash_buffer` (arg 0), `gcry_md_open` (arg 1) and
  `gcry_kdf_derive` (arg 3); `GCRY_MAC_HMAC_SHA3_384` (117) to `gcry_mac_open` (arg 1, mac). Traps:
  `GCRY_MD_SHA384` (9), `GCRY_MAC_HMAC_SHA384` (104).
- **Nettle** (4.0): `sha3_384_init` (a macro for `sha3_init` in Nettle 4), `sha3_384_update`, `sha3_384_digest`,
  `struct sha3_384_ctx` (macro for `sha3_ctx`), `nettle_sha3_384`. There is no `sha3_384_shake` (Nettle 4 has
  `sha3_128_shake` and `sha3_256_shake` only), so `sha3_384_digest` and `sha3_384_update` always mean SHA3-384. As
  source text, `sha3_384_init` still names the size. Traps: `sha384_*`, `nettle_sha384`, `nettle_hmac_sha384`.
- **wolfSSL** (master):
  - `wc_InitSha3_384`, `wc_Sha3_384_Update/Final/Free/Reset/GetHash/Copy`, `wc_Sha3_384Hash[_ex]`.
  - `WC_SHA3_384` (= `WC_HASH_TYPE_SHA3_384`) in `wc_HmacSetKey` (mac).
  - Compat names: `SHA3_384_Init/Update/Final`, `SHA3_384_CTX`, `#define SHA3_384 WC_SHA3_384` /
    `wolfSSL_SHA3_384`.
  - Trap: `wc_Sha3_SetFlags(&s, WC_HASH_SHA3_KECCAK256)`. Despite the name, the one flag switches any size to Keccak
    padding.
- **Windows CNG** (Windows 11 24H2+):
  - `BCRYPT_SHA3_384_ALGORITHM` (`L"SHA3-384"`) as arg 1 of `BCryptOpenAlgorithmProvider`; with
    `BCRYPT_ALG_HANDLE_HMAC_FLAG` it is HMAC.
  - `BCRYPT_SHA3_384_ALG_HANDLE` / `BCRYPT_HMAC_SHA3_384_ALG_HANDLE` (mac) as arg 0 of `BCryptHash` /
    `BCryptCreateHash`.
  - Traps: `BCRYPT_SHA384_ALGORITHM` (`L"SHA384"`), `BCRYPT_SHA384_ALG_HANDLE`, `BCRYPT_HMAC_SHA384_ALG_HANDLE`.
  - There is no SHA-3 in CryptoAPI `CALG_*`. The 4 code-search hits make this negligible.
- **Boost.Hash2** (1.88+): `boost::hash2::sha3_384`, `hmac_sha3_384` (mac). Traps: `keccak_384`, `hmac_keccak_384`,
  `sha2_384` / `hmac_sha2_384`.

## False-positive traps

- **SHA-384 (SHA-2)**, the most important trap:
  - OpenSSL: `EVP_sha384`, `"SHA-384"`, `"SHA384"`, `"SHA2-384"`, `NID_sha384`, `OSSL_DIGEST_NAME_SHA2_384`.
  - `CryptoPP::SHA384`; Qt `Sha384`; Botan `"SHA-384"` / `Botan::SHA_384`.
  - Mbed TLS `"SHA384"` / `MBEDTLS_MD_SHA384` / `PSA_ALG_SHA_384`; `GCRY_MD_SHA384`; CNG `BCRYPT_SHA384_*`.
- **Keccak-384**: OpenSSL `"KECCAK-384"` (fetch only); `CryptoPP::Keccak_384` / `Keccak_Final<48>`; Qt `Keccak_384`
  and `Sha3_384` under `QT_SHA3_KECCAK_COMPAT`; Botan `"Keccak-1600(384)"`; stbrumme `Keccak(Keccak::Keccak384)`;
  SHA3IUF with the Keccak flag; XKCP suffix `0x01`; wolfSSL `WC_HASH_SHA3_KECCAK256` flag; Boost `keccak_384`. Version
  traps are as for SHA3-256: Crypto++ 5.6.2-5.6.3 and Qt 5.0-5.9.1.
- **SHAKE256 truncated to 48 bytes**: `EVP_shake256` + `EVP_DigestFinalXOF(.., 48)`, `CryptoPP::SHAKE256(48)`,
  `"SHAKE-256(384)"`, XKCP `SHAKE256(out, 48, ..)`, tiny_sha3 `shake256_init` + `shake_out(.., 48)`. These carry the
  SHAKE256 label. There is no "SHAKE384".
- **Other SHA-3 sizes**: `EVP_sha3_256/512`, `"SHA-3"` (Botan default 512), `SHA3 sha3;` (stbrumme default 256),
  `sha3(.., 32|64)`, `sha3_Init256/512`.
- **The P-384 curve and other "384"s**: `"P-384"`, `"secp384r1"`, `NID_secp384r1`, `CryptoPP::ASN1::secp384r1()`,
  `"BLAKE2b(384)"`, Qt `Blake2b_384`.
- **Combined names owned by other labels**: `"RSA-SHA3-384"`, `"id-rsassa-pkcs1-v1_5-with-sha3-384"`,
  `NID_RSA_SHA3_384`, `NID_ecdsa_with_SHA3_384`, `NID_dsa_with_SHA3_384`, Botan `"ECDSA/SHA-3(384)"` /
  `"RSA/PKCS1v15(SHA-3(384))"`.
- **Not a use**: comparisons, size queries (`SHA3_384::DIGESTSIZE`, `hashLength(Sha3_384)`,
  `WC_SHA3_384_DIGEST_SIZE`, `PSA_HASH_LENGTH(PSA_ALG_SHA3_384)`), `supportsAlgorithm`, build macros
  (`OPENSSL_NO_SHA3`, `WOLFSSL_NOSHA3_384`, `MBEDTLS_MD_CAN_SHA3_384`), and `NID_hmac_sha3_384`.
- **Rejected strings that look right**: OpenSSL `"SHA3_384"`, `"SHA-3-384"`, `"SHA-3(384)"`; Botan `"SHA3-384"`; Mbed
  TLS anything but `"SHA3-384"`.
- **User identifiers**: `"sha3-384"` JSON or multihash keys, `QStringLiteral("sha3-384")`, user enums
  `HashKind::Sha3_384`.

## Suggested detection rules (LIM terms; suggestion, not a config)

The rules are the SHA3-256 rules with the following substitutions. All rules use `"algorithm": "SHA3-384"`.
- **Crypto++**: type `CryptoPP::SHA3_384` / bare `SHA3_384` under a `cryptopp/*` or `crypto++/*` include, plus
  `SHA3_Final<48>`, in any type position. `CryptoFunction=mac` inside `HMAC<...>`; unset inside `HKDF` /
  `PKCS5_PBKDF2_HMAC`. Exclude `::DIGESTSIZE`. Never match `SHA384`, `Keccak_384`, `Keccak_Final<48>`, `SHAKE256` or
  `SHA3`.
- **OpenSSL**:
  - Method `EVP_sha3_384`, with Import `openssl/evp` or `openssl/digest` (also as a bare identifier).
  - Regex `(?i)^(SHA3)-384$` plus OID `^(2\.16\.840\.1\.101\.3\.4\.2\.9)$` at the argument positions listed above.
  - Identifiers `^(?:SN|LN)_(sha3_384)$` and `^OSSL_DIGEST_NAME_(SHA3_384)$` in the same positions, and
    `^NID_(sha3_384)$` as arg 0 of `EVP_get_digestbynid`.
  - `CryptoFunction` as for SHA3-256.
  - These patterns do not match `SHA-384`, `SHA384`, `SHA2-384`, `KECCAK-384` or `RSA-SHA3-384`.
- **Qt**: identifier `^(?:\w+::)*(Sha3_384|RealSha3_384)$` at the Qt positions. Optionally suppress `Sha3_384` when
  the file has `#define QT_SHA3_KECCAK_COMPAT`. Never match `Sha384`, `Keccak_384` or `Blake2b_384`.
- **Standalone**:
  - `sha3` include: `sha3_Init384`; `sha3_Init` with arg 1 `^384$`; `sha3_HashBuffer` with arg 0 `^384$` and arg 1
    not `SHA3_FLAGS_KECCAK`. Suppress when the function calls `sha3_SetFlags(.., SHA3_FLAGS_KECCAK)`.
  - `sha3` with arg 3 `^48$`, and `sha3_init` with arg 1 `^48$`. No `shake_xof` suppression is needed at 48.
  - Class `SHA3` constructed with `SHA3::Bits384`, only without a Crypto++ include. **No default-constructor rule.**
  - `SimpleFIPS202` include: `SHA3_384`.
  - `KeccakHash` include: `Keccak_HashInitialize_SHA3_384`, or `Keccak_HashInitialize` with args `832, 768, 384,
    0x06`.
- **Botan**: string `^(SHA-3\(384\))$` and nested `^\w+\((SHA-3\(384\))[,)]` at the SHA3-256 positions. Botan 2 types
  `Botan::SHA_3_384`, and `Botan::SHA_3` with constructor arg `^384$`. Never match `"SHA-384"` or `Botan::SHA_384`.
- Mbed TLS, if added: `^(?:MBEDTLS_(?:MD_)?|PSA_ALG_)(SHA3_384)$` and md string `^(SHA3-384)$` (case-sensitive).
  libgcrypt: `^GCRY_(?:MD|MAC_HMAC)_(SHA3_384)$`. CNG: `^(?:BCRYPT_)(?:HMAC_)?(SHA3_384)_ALG(?:ORITHM|_HANDLE)$`.

## Compile checks

| Sample | Checked how |
|---|---|
| `openssl/sha3_384_evp.cpp`, `sha3_384_mac_kdf.cpp`, `not_sha3_384.cpp` | `c++ -std=c++20 -fsyntax-only -Wall -Wno-deprecated-declarations` against Homebrew OpenSSL 3.5.2: clean. A runtime probe against libcrypto 3.5.2 checked the accepted and rejected names, SHA3-384 vs Keccak-384 vs SHA2-384, HMAC equality, and HKDF/PBKDF2 |
| `openssl/sha3_384_boringssl_awslc.cpp` | same flags against BoringSSL main and AWS-LC main `include/`: clean |
| `cryptopp/*.cpp` | against Crypto++ 8.9.0 headers: clean |
| `botan/sha3_384_botan3.cpp`, `sha3_384_botan_ffi.cpp`, `not_sha3_384.cpp` | against Botan 3.14 headers: clean. Specs checked against master `hash.cpp`, `keccak.cpp` and `static_oids.cpp` (not run) |
| `botan/sha3_384_botan2_legacy.cpp` | `-std=c++17` against Botan 2.19 headers: no errors (only the "header will be made internal" pragma warnings) |
| `qt/*.cpp` | **not compiled against Qt** (no Qt locally). Checked against the SHA3-256 hand-written stub headers, which transcribe the qtbase v6.10.1 signatures and the real `QT_SHA3_KECCAK_COMPAT` enum block. The `static_assert` in `not_sha3_384_keccak_compat.cpp` passes |
| `standalone/*/*.cpp` | against the upstream headers copied next to them: clean |

Nothing was installed. The `CMakeLists.txt` files were not exercised. Mbed TLS, libgcrypt, Nettle, wolfSSL, Windows
CNG and Boost.Hash2 were checked against headers only.

## Sources

- The SHA3-256 research and its sources: `../sha3-256/RESEARCH.md#sources`.
- OpenSSL: local `/opt/homebrew/opt/openssl@3/include/openssl/{evp,obj_mac,core_names}.h` (3.5.2) and a runtime probe
  against libcrypto 3.5.2; https://docs.openssl.org/3.5/man7/EVP_MD-SHA3/
- BoringSSL / AWS-LC: https://github.com/google/boringssl/blob/main/include/openssl/digest.h,
  https://github.com/aws/aws-lc/blob/main/include/openssl/digest.h, `.../nid.h`
- Crypto++ 8.9.0: https://github.com/weidai11/cryptopp/tree/CRYPTOPP_8_9_0 (`sha3.h`, `keccak.h`, `pkcspad.h`,
  `hashfwd.h`)
- Qt: https://github.com/qt/qtbase/blob/v6.10.1/src/corelib/tools/qcryptographichash.h
- Botan: https://github.com/randombit/botan/blob/master/src/lib/hash/hash.cpp, `.../hash/keccak/keccak.cpp`,
  `.../asn1/static_oids.cpp`; Botan 2.19 `build/include/botan/{sha3,sha2_64}.h`
- Standalone: https://github.com/brainhub/SHA3IUF/blob/master/sha3.h,
  https://github.com/mjosaarinen/tiny_sha3/blob/master/sha3.c (`sha3_init`: `rsiz = 200 - 2 * mdlen`),
  https://github.com/XKCP/XKCP/blob/master/lib/high/Keccak/FIPS202/KeccakHash.h,
  https://github.com/stbrumme/hash-library/blob/master/sha3.h, https://github.com/bitcoin/bitcoin/blob/master/src/crypto/sha3.h
- Mbed TLS 3.6.8: `include/mbedtls/{sha3,md}.h`, `include/psa/crypto_values.h`, `library/md.c`
- libgcrypt / Nettle: local `/opt/homebrew/include/gcrypt.h` (1.12.2), `/opt/homebrew/include/nettle/{sha3,nettle-meta}.h` (4.0)
- wolfSSL master: `wolfssl/wolfcrypt/{sha3,hash,hmac,types}.h`, `wolfssl/openssl/sha3.h`
- Windows: https://learn.microsoft.com/en-us/windows/win32/seccng/cng-algorithm-identifiers,
  https://learn.microsoft.com/en-us/windows/win32/seccng/cng-algorithm-pseudo-handles; mingw-w64 master `bcrypt.h`
- Boost.Hash2: https://github.com/boostorg/hash2/blob/develop/include/boost/hash2/sha3.hpp
- GitHub code-search counts: `gh api search/code`, 2026-12-26.
- LIM parity: `src/Lim.Common/Resources/FrameworkUsagesExtractors/{Go.Go,Java.,Kotlin.,Scala.,Node.,Python.,Rust.,Dotnet.}Sha3384CryptographyAlgorithm.json`,
  `Dotnet.HmacSha3384CryptographyAlgorithm.json`, `Node.RsaSignature.json`.
