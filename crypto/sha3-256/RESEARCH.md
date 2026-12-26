# SHA3-256 from C++ - detection research

## Summary

SHA3-256 (FIPS 202, 2015) is the 256-bit fixed-output member of the SHA-3 family: the Keccak-f[1600] sponge with rate
1088 bits (136-byte block), capacity 512, and the FIPS 202 domain-separation suffix `0x06`; 32-byte digest. In C++
code it appears as a plain digest (content hashes, Tor v3 onion checksums, blockchain/ledger code that wants a non-SHA-2
hash), HMAC-SHA3-256, HKDF/PBKDF2 over SHA3-256, and as the digest of RSA-PSS/ECDSA signatures. LIM label:
`"algorithm": "SHA3-256"`. No key length / mode / padding; the only property any existing config sets is .NET's
`CryptoFunction` (`digest` in `Dotnet.Sha3256CryptographyAlgorithm.json`, `mac` in
`Dotnet.HmacSha3256CryptographyAlgorithm.json`).

**The dominant false positive is Keccak-256** - the pre-standard padding (`0x01`) that Ethereum, Solidity
`keccak256()`, the EVM `SHA3` opcode and pre-2016 library versions call "SHA3". It has the same rate, capacity and
output size, a different digest (`"abc"` -> SHA3-256 `3a985da7...`, Keccak-256 `4e03657a...`, verified with libcrypto
3.5.2), and **no LIM EncryptionAlgorithm label** (only the technology configs `Go.keccak256.json` / `Node.Keccak.json`,
`Types: ["Encryption"]`, no `algorithm`). In C++ the Keccak spellings outnumber the SHA3 ones (`Keccak_256` +
`cryptopp` 1010 hits; `keccak256` + `keccak.h` 1380; `ethash::keccak256` 271). See
[SHA-3 family-wide facts](#sha-3-family-wide-facts-shared-with-sha3-384--sha3-512) for the per-library switch.

Parity with existing configs (`{Go.Go,Java.,Kotlin.,Scala.,Node.,Python.,Rust.,Dotnet.}Sha3256CryptographyAlgorithm.json`,
`Dotnet.HmacSha3256CryptographyAlgorithm.json`):
- **HMAC-SHA3-256, HKDF-SHA3-256 and PBKDF2-HMAC-SHA3-256 are all labeled SHA3-256** (same rule as SHA-256). Go
  matches `sha3.New256`/`Sum256` (`crypto/sha3` and `golang.org/x/crypto/sha3`) and `hmac.New` / `hkdf.Key|Extract|
  Expand|New` with `sha3.New256` or `crypto.SHA3_256.New`; Node matches `createHash`/`createHmac`/`hash`/`pbkdf2[Sync]`/
  `hkdf[Sync]` with `^(sha3)-256$` and `^(SHA3)-256$` (two case variants), noble `sha3_256`; Python matches
  `hashlib.sha3_256`, `hashlib.new`/`pbkdf2_hmac`/`file_digest`, `hmac.new`/`digest`/`HMAC` with
  `(?i)^(?:hashlib\.)?sha3[-_]256$()`, PyCryptodome `SHA3_256.new`, `cryptography` `hashes.SHA3_256`; Rust matches
  `sha3::Sha3_256::new/digest/new_with_prefix/default`, `Hmac<Sha3_256>`, `SimpleHmac<Sha3_256>`,
  `openssl::MessageDigest::sha3_256`; Java/Kotlin/Scala match `MessageDigest.getInstance("SHA3-256"|"sha3-256"|OID
  2.16.840.1.101.3.4.2.8|MessageDigestAlgorithms.SHA3_256)` and commons-codec `DigestUtils.sha3_256*`; .NET matches
  `SHA3_256.Create/HashData`, `IncrementalHash.CreateHash(SHA3_256)`, BouncyCastle `Sha3Digest(256)` /
  `DigestUtilities.GetDigest("SHA3-256")` (`CryptoFunction=digest`) and `HMACSHA3_256`, `IncrementalHash.CreateHMAC`,
  `MacUtilities.GetMac("HMAC-SHA3-256")` (`CryptoFunction=mac`).
- KDF uses get no `CryptoFunction` (no config uses a `kdf` value) - leave it unset.
- A hash-only symbol inside a signature/OAEP call counts (Rust `MessageDigest::sha3_256()` wherever it is passed), so
  C++ `EVP_sha3_256()` in `EVP_DigestSignInit`, `CryptoPP::SHA3_256` in `RSASS<PSS, SHA3_256>`, `"PSS(SHA-3(256))"` in
  Botan are SHA3-256.
- **Combined signature names go to the signature label**: Node's `RSA-SHA3-256` is in `Node.RsaSignature.json`
  (`SHA3-(?:224|256|384|512)` alternative). C++ equivalents: `"RSA-SHA3-256"`, `NID_RSA_SHA3_256`,
  `NID_ecdsa_with_SHA3_256`, `NID_dsa_with_SHA3_256`.
- No config labels Keccak-256, SHAKE, KMAC or cSHAKE as SHA3-256 (SHAKE128/SHAKE256 have their own labels).

Traps: **Keccak-256** (above), **SHAKE256** (shares rate 1088 and, in several C libraries, the context/init call with
SHA3-256), **SHA-256** (`Sha256` vs `Sha3_256` differ by one character), **SHA-512/256**, **SHA3-384/512**, KMAC/cSHAKE,
ML-KEM/ML-DSA/SLH-DSA (use SHA3/SHAKE internally - their own labels), and user identifiers named `sha3`. See
[False-positive traps](#false-positive-traps).

## Libraries chosen

GitHub code-search counts (`"<query>" language:C++`, legacy code search, 2026-12-26; case-insensitive token search,
counts include vendored copies of the libraries themselves): `SHA3_256 cryptopp` 3248 (`CryptoPP::SHA3_256` 238),
`"SHA3_256" "sha3.h" -cryptopp` 1872 (mixed: XKCP, wolfSSL, Bitcoin forks, copies), `keccak256 keccak.h` 1380
(Ethereum), `"crypto/sha3.h" SHA3_256` 1028, `Keccak_256 cryptopp` 1010 (`CryptoPP::Keccak_256` 193), `EVP_sha3_256`
701, `QCryptographicHash::Sha3_256` 380, `QT_SHA3_KECCAK_COMPAT` 321, `ethash_keccak256` 293, `ethash::keccak256` 271,
`"SHA-3(256)" Botan` 209, `sha3_Init256` 173, `QCryptographicHash::Keccak_256` 165, `sha3_Finalize sha3_SetFlags` 151,
`QCryptographicHash::RealSha3_256` 122, `"SHA3-256" EVP_get_digestbyname` 121, `"SHA3-256" EVP_MD_fetch` 101,
`GCRY_MD_SHA3_256` 81, `"SHA3-256" Botan` 50, `MBEDTLS_MD_SHA3_256` 41, `sha3_init sha3_update sha3_final tiny_sha3`
34, `Keccak_HashInitialize_SHA3_256` 32, `PSA_ALG_SHA3_256` 32, `sha3_256_init sha3_256_digest` (Nettle) 26,
`SimpleFIPS202 SHA3_256` 22, `SHA3::Bits256` 22, `MBEDTLS_SHA3_256` 15, `wc_InitSha3_256` 10,
`BCRYPT_SHA3_256_ALGORITHM` 7, `BCRYPT_SHA3_256_ALG_HANDLE` 1, `SHA3Engine Poco` 2 (Poco has no SHA-3 engine).

| Library | Version checked | Header(s) (as LIM sees them) | Why chosen |
|---|---|---|---|
| Crypto++ | 8.9.0 (`CRYPTOPP_VERSION 890`) | `cryptopp/sha3` (Debian/Ubuntu: `crypto++/sha3`), `cryptopp/keccak` (trap), `cryptopp/shake` (trap), `cryptopp/hmac`, `cryptopp/hkdf`, `cryptopp/pwdbased`, `cryptopp/rsa`, `cryptopp/pssr`, `cryptopp/eccrypto` | Highest count; SHA3-256 named by type, heavy template use; ships the most-used Keccak class too |
| OpenSSL 3.x (+ BoringSSL / AWS-LC / LibreSSL deltas) | 3.5.2 headers + runtime (Homebrew); BoringSSL main (f24cd3c, 2026-12-25); AWS-LC main (90c8f07, 2026-12-24) | `openssl/evp`, `openssl/hmac`, `openssl/kdf`, `openssl/core_names`, `openssl/obj_mac`, `openssl/rsa`, `openssl/x509`; BoringSSL/AWS-LC `openssl/digest`, `openssl/hkdf` | ~900 (`EVP_sha3_256` + strings); on every distro; EVP-only for SHA-3 |
| Qt 5.9.2+ / 6.x | qtbase v6.10.1 and 5.15 headers, v6.10.1 `qpassworddigestor.cpp` | `QCryptographicHash` / `QtCore/QCryptographicHash` / `qcryptographichash`, `QMessageAuthenticationCode`, `QtNetwork/QPasswordDigestor`, `QtNetwork/QSslCertificate` | ~500 (`Sha3_256` + `RealSha3_256`); the default hashing API of Qt apps, with the `QT_SHA3_KECCAK_COMPAT` trap |
| Standalone vendored implementations | upstream master headers (2026-12-26) | `sha3` (`"sha3.h"`, SHA3IUF / tiny_sha3 / stbrumme), `crypto/sha3` (Bitcoin Core), `SimpleFIPS202` / `KeccakHash` (XKCP) | Together a large share (`sha3_Init256` 173, SHA3IUF flags 151, Bitcoin `crypto/sha3.h` forks, XKCP, tiny_sha3); copying a sha3.c is how much C++ gets SHA-3 |
| Botan 3 (+ Botan 2, FFI) | 3.14 headers, master `hash.cpp` (009bb54, 2026-12-25), 2.19 headers/sources | `botan/hash`, `botan/mac`, `botan/kdf`, `botan/pwdhash`, `botan/pubkey`, `botan/pk_options`, `botan/ffi`; Botan 2 `botan/sha3`, `botan/hmac` | 209 (`"SHA-3(256)"`); next-largest crypto library, purely string-driven with an unusual spec |

Close runners-up (facts only, no samples) in [Other implementations](#other-implementations): Mbed TLS 3.5+ / PSA
(~90), libgcrypt (81), Nettle (26), wolfSSL (10), Windows CNG (8 - Windows 11 24H2 only), Boost.Hash2 (new), ethash
(Keccak only - trap). libsodium, Apple CommonCrypto, Poco, Abseil and the C++ standard library have no SHA-3.

## SHA-3 family-wide facts (shared with SHA3-384 / SHA3-512)

Reusable for the SHA3-384 and SHA3-512 research; substitute the size. Everything here was verified in the headers
listed per library below.

| Size | Rate (block bytes) | Digest bytes | NIST OID (`2.16.840.1.101.3.4.2.x`) | OpenSSL NID | Qt `RealSha3_*` / `Keccak_*` | Crypto++ |
|---|---|---|---|---|---|---|
| SHA3-224 | 144 | 28 | `.7` | 1096 | 11 / 7 | `SHA3_224` = `SHA3_Final<28>` |
| SHA3-256 | 136 | 32 | `.8` | 1097 | 12 / 8 | `SHA3_256` = `SHA3_Final<32>` |
| SHA3-384 | 104 | 48 | `.9` | 1098 | 13 / 9 | `SHA3_384` = `SHA3_Final<48>` |
| SHA3-512 | 72 | 64 | `.10` | 1099 | 14 / 10 | `SHA3_512` = `SHA3_Final<64>` |
| SHAKE128 / SHAKE256 | 168 / 136 | variable | `.11` / `.12` | 1100 / 1101 | - | `SHAKE128` / `SHAKE256` |

AWS-LC uses different NIDs (`NID_sha3_256` = 966): match NID **names**, never values.

How each library names a SHA-3 size, and where Keccak / SHAKE hide:

| Library | SHA-3 is named by | Keccak (pre-FIPS, NOT SHA-3) | SHAKE sharing the SHA-3 machinery |
|---|---|---|---|
| OpenSSL 3.x | getter `EVP_sha3_<n>()`; strings `"SHA3-<n>"` (case-insensitive, also `LN_sha3_<n>` lowercase), OID; `NID_sha3_<n>`, `SN_/LN_sha3_<n>`, `OSSL_DIGEST_NAME_SHA3_<n>`. **No low-level `SHA3_*` API** | strings `"KECCAK-224/256/384/512"` (EVP_MD_fetch only, not EVP_get_digestbyname; present in 3.5.2), `"KECCAK-KMAC-128/256"` | `EVP_shake128/256`, `"SHAKE-128/256"`, `"SHAKE128/256"` - separate names |
| BoringSSL main | `EVP_sha3_256/384/512()` only (no SHA3-224, no NIDs, no names) | - | `EVP_shake128/256` |
| AWS-LC | `EVP_sha3_224..512()`, NIDs, names | **`EVP_keccak256()`** (Ethereum padding, documented as such) | `EVP_shake128/256` |
| Crypto++ ≥ 5.6.4 | classes `SHA3_<n>` / template `SHA3_Final<bytes>` (`cryptopp/sha3`) | `Keccak_<n>` / `Keccak_Final<bytes>` (`cryptopp/keccak`). **In 5.6.2-5.6.3 `SHA3_<n>` itself was Keccak**; 5.6.4 switched to FIPS 202 and added `Keccak_*` | `SHAKE128/256` (`cryptopp/shake`) - separate classes |
| Qt ≥ 5.9.2 | enums `RealSha3_<n>` (always SHA-3) and `Sha3_<n>` (SHA-3 unless `QT_SHA3_KECCAK_COMPAT`) | `Keccak_<n>`; **`Sha3_<n>` when `QT_SHA3_KECCAK_COMPAT` is defined**, and on Qt 5.0-5.9.1 | - |
| Botan 2/3 | string `"SHA-3(<n>)"` only; bare `"SHA-3"` = 512 bits; Botan 2 classes `SHA_3_<n>`, `SHA_3(<n>)` | `"Keccak-1600(<n>)"` (module marked Deprecated), Botan 2 class `Keccak_1600` | `"SHAKE-128(<bits>)"`, `"SHAKE-256(<bits>)"` |
| Mbed TLS 3.5+ | enum `MBEDTLS_SHA3_<n>` (arg of `mbedtls_sha3` / `mbedtls_sha3_starts`), `MBEDTLS_MD_SHA3_<n>`, md string `"SHA3-<n>"` (case-sensitive, **with** a dash - unlike `"SHA256"`), `PSA_ALG_SHA3_<n>` | - | - (no SHAKE in 3.6 `mbedtls/sha3.h`; `PSA_ALG_SHAKE256_512` exists) |
| Windows CNG (Win 11 24H2) | `BCRYPT_SHA3_<n>_ALGORITHM` = `L"SHA3-<n>"`, `BCRYPT_SHA3_<n>_ALG_HANDLE`, `BCRYPT_HMAC_SHA3_<n>_ALG_HANDLE` (n = 256/384/512 only) | - | `BCRYPT_CSHAKE128/256_*`, `BCRYPT_SHAKE128/256_ALGORITHM` (preview), `BCRYPT_KMAC128/256_*` |
| libgcrypt | `GCRY_MD_SHA3_<n>` (224 = 312, 256 = 313, 384 = 314, 512 = 315), `GCRY_MAC_HMAC_SHA3_<n>` | - | `GCRY_MD_SHAKE128/256`, `GCRY_MD_CSHAKE128/256` |
| Nettle 3/4 | `sha3_<n>_update` + **`sha3_<n>_digest`**, `nettle_sha3_<n>` | - | **`sha3_256_shake` / `sha3_256_shake_output` = SHAKE256** on the same `sha3_256_ctx` after the same `sha3_256_update`; Nettle 4 even makes `sha3_<n>_init` a macro for one shared `sha3_init` |
| wolfSSL | `wc_InitSha3_<n>` / `wc_Sha3_<n>_Update/Final`, `wc_Sha3_<n>Hash`, `WC_SHA3_<n>` hash type; compat `EVP_sha3_<n>`, `SHA3_<n>_Init` (OpenSSL itself has no such function) | **`wc_Sha3_SetFlags(&sha, WC_HASH_SHA3_KECCAK256)`** turns the same object into Keccak | `wc_InitShake256` etc. |
| SHA3IUF (`sha3.h`) | `sha3_Init256/384/512`, `sha3_Init(ctx, bits)`, `sha3_HashBuffer(bits, SHA3_FLAGS_NONE, ...)` | **same init + `sha3_SetFlags(ctx, SHA3_FLAGS_KECCAK)`**, or `sha3_HashBuffer(bits, SHA3_FLAGS_KECCAK, ...)` | - |
| tiny_sha3 (`sha3.h`) | `sha3_init(ctx, <bytes>)` + `sha3_final`, `sha3(in, len, md, <bytes>)` | - | **`shake256_init(c)` is `#define`d to `sha3_init(c, 32)`**; SHAKE only differs by `shake_xof`/`shake_out` |
| XKCP | `SHA3_<n>(out, in, len)`, `Keccak_HashInitialize_SHA3_<n>(&h)` | raw `Keccak_HashInitialize(&h, r, c, n, 0x01)` | `SHAKE128/256(...)`, `Keccak_HashInitialize_SHAKE128/256` |
| stbrumme hash-library | class `SHA3(SHA3::Bits<n>)`; **default ctor = `Bits256`** | class `Keccak(Keccak::Keccak<n>)`, default `Keccak256` | - |
| Boost.Hash2 (1.88+) | `boost::hash2::sha3_<n>`, `hmac_sha3_<n>` | `keccak_<n>`, `hmac_keccak_<n>` | `shake_128`, `shake_256` |
| Bitcoin Core | class `SHA3_256` only | - | - |

Family-wide detection rules:
- **The digest size is always explicit except for three defaults**: stbrumme `SHA3` (256), Botan `"SHA-3"` (512),
  Boost/others none. Never infer SHA3-256 from a family-wide name (`CryptoPP::SHA3`, `Botan::SHA_3` without an
  argument, `sha3_context`, `sha3_ctx_t`, `struct sha3_ctx`, `Keccak_HashInstance`, `mbedtls_sha3_context`,
  `wc_Sha3`).
- **Update/final calls and context types are shared** by all sizes, by Keccak, and (Nettle, tiny_sha3, XKCP,
  SHA3IUF) by SHAKE: only the init/getter/enum/string/template argument decides; in Nettle the *digest* call decides
  (`sha3_256_digest` vs `sha3_256_shake`), in tiny_sha3 the finish call (`sha3_final` vs `shake_xof`), in SHA3IUF and
  wolfSSL a later flag call (`sha3_SetFlags` / `wc_Sha3_SetFlags`) can turn SHA-3 into Keccak.
- **Identifier collision `SHA3_256`**: Crypto++ class, Bitcoin Core class, XKCP C function, wolfSSL `#define SHA3_256
  WC_SHA3_256` (hash-type enum) and wolfSSL compat `#define SHA3_256 wolfSSL_SHA3_256`. All of them mean SHA3-256, so
  a name-only match is correct; the include tells which library for property extraction.
- **Regex shapes** (anchored, like every existing config): OpenSSL/Node/Java `(?i)^(SHA3)-<n>$`; Mbed TLS md
  `^(SHA3-<n>)$` case-sensitive; Botan `^(SHA-3\(<n>\))$` and nested `\((SHA-3\(<n>\))[,)]`; Windows `^L"(SHA3-<n>)"$`;
  OID `^(2\.16\.840\.1\.101\.3\.4\.2\.<8|9|10>)$`. None of them matches `KECCAK-<n>`, `SHAKE`, `SHA<n>`, `SHA-<n>`,
  `SHA512-256` or `RSA-SHA3-<n>`.
- **Identifier shapes**: `^(?:\w+::)*(Sha3_<n>|RealSha3_<n>)$` (Qt; excludes `Keccak_<n>`), `^(?:\w+::)*(SHA3_<n>)$`
  (Crypto++/Bitcoin/XKCP/wolfSSL), `^(?:MBEDTLS_(?:MD_)?|PSA_ALG_|GCRY_MD_|WC_)(SHA3_<n>)$`,
  `^(?:BCRYPT_|NCRYPT_)(SHA3_<n>)_ALG(?:ORITHM|_HANDLE)$`. A pattern like `SHA3_?<n>` without the leading anchor also
  matches `HMAC_SHA3_<n>` handles (fine, still SHA3-<n>) and `RSA_SHA3_<n>` NIDs (wrong - RSA label), so anchor on the
  known prefixes.
- Keccak-<n> has no LIM label: every Keccak shape is a negative. SHAKE has its own labels (SHAKE128 / SHAKE256).

## Per-library detection facts

### Crypto++ 8.9.0

Samples: `cryptopp/sha3_256_cryptopp.cpp`, `cryptopp/not_sha3_256.cpp`.

Includes: `cryptopp/sha3` (Debian/Ubuntu package path `crypto++/sha3`; both spellings in the wild), plus
`cryptopp/hmac`, `cryptopp/hkdf`, `cryptopp/pwdbased`, `cryptopp/rsa`, `cryptopp/pssr`, `cryptopp/eccrypto`,
`cryptopp/filters`. `cryptopp/sha3` also defines `SHA3_224/384/512`, so the include alone is not enough.
`cryptopp/hashfwd` forward-declares `SHA3_256`; `cryptopp/pkcspad` has `PKCS_DigestDecoration<SHA3_256>` (that is why
`RSASS<PKCS1v15, SHA3_256>` works).

SHA3-256 is the class `CryptoPP::SHA3_256` (`class SHA3_256 : public SHA3_Final<32> {}`, `StaticAlgorithmName()` =
`"SHA3-256"`, `DIGESTSIZE` = 32, `BLOCKSIZE` = 136). Signal = the type, in the same positions as SHA-256:
- a local/member/temporary: `CryptoPP::SHA3_256 hash;` + `CalculateDigest` / `Update` / `Final`; `HashFilter(hash, ...)`;
  `std::make_unique<CryptoPP::SHA3_256>()` stored as `HashTransformation`.
- the template directly: `CryptoPP::SHA3_Final<32>` (rare but legal).
- a template argument: `HMAC<SHA3_256>` (mac), `HKDF<SHA3_256>`, `PKCS5_PBKDF2_HMAC<SHA3_256>` (KDF),
  `RSASS<PSS, SHA3_256>`, `RSASS<PKCS1v15, SHA3_256>`, `ECDSA<ECP, SHA3_256>`, `RSAES<OAEP<SHA3_256>>` (digest).
- an alias: `using Sha3Hasher = CryptoPP::SHA3_256;`; `using namespace CryptoPP;` makes the bare name `SHA3_256`,
  which collides with Bitcoin Core / XKCP / wolfSSL - all SHA3-256, so it is safe.

Version trap: in Crypto++ 5.6.2 and 5.6.3 the `SHA3_*` classes computed pre-FIPS Keccak; 5.6.4 (2016) switched them to
FIPS 202 and introduced `Keccak_224/256/384/512` (`keccak.h`: `DOCUMENTED_TYPEDEF(Keccak_Final<32>, Keccak_256)`,
`\since Crypto++ 5.6.4`). Code that wants Ethereum hashing now uses `Keccak_256`. Label `SHA3_256` as SHA3-256.

### OpenSSL 3.x (and BoringSSL / AWS-LC)

Samples: `openssl/sha3_256_evp.cpp`, `openssl/sha3_256_mac_kdf.cpp`, `openssl/sha3_256_boringssl_awslc.cpp`,
`openssl/not_sha3_256.cpp`.

Includes: `openssl/evp`, `openssl/hmac`, `openssl/kdf`, `openssl/core_names`, `openssl/params`, `openssl/obj_mac` /
`openssl/objects`, `openssl/rsa`, `openssl/x509`, `openssl/bio`. SHA3-256 is in the default **and FIPS** providers.
**There is no low-level SHA-3 API** in `openssl/sha.h` (no `SHA3_256()`, no `SHA3_256_Init`) - only wolfSSL's
OpenSSL-compat layer defines those names. All symbols are global C functions/macros; gate on any `openssl/*` include.

Named by symbol:

| Symbol | Header | Notes |
|---|---|---|
| `EVP_sha3_256()` | `openssl/evp` (BoringSSL/AWS-LC: `openssl/digest`) | The getter. Appears in `EVP_Digest`, `EVP_DigestInit[_ex]`, `HMAC`, `HMAC_Init_ex`, `EVP_DigestSignInit`/`VerifyInit`, `EVP_PKEY_CTX_set_signature_md`, `_set_rsa_mgf1_md`, `_set_rsa_oaep_md`, `_set_hkdf_md`, `PKCS5_PBKDF2_HMAC`, `X509_digest`, `X509_sign`, `BIO_set_md`, BoringSSL/AWS-LC `HKDF*` - matching the getter alone catches all of these. Also taken as a function pointer (`DigestGetter g = &EVP_sha3_256;`) |
| `NID_sha3_256` (1097; AWS-LC 966), `SN_sha3_256` "SHA3-256", `LN_sha3_256` "sha3-256", `OSSL_DIGEST_NAME_SHA3_256` "SHA3-256" | `openssl/obj_mac`, `openssl/core_names` | arguments to `EVP_get_digestbynid` / `EVP_get_digestbyname` / `EVP_MD_fetch`. BoringSSL main has none of them |
| `NID_hmac_sha3_256` (1103, SN "id-hmacWithSHA3-256", LN "hmac-sha3-256") | `openssl/obj_mac` | PRF OID; not accepted by `EVP_MD_fetch`/`EVP_get_digestbyname` (verified); seen in comparisons only |

Named by string (verified at runtime against libcrypto 3.5.2, probe in the session scratchpad):

- `EVP_MD_fetch(libctx, name, propq)` (name = arg 1) accepts `SHA3-256`, `sha3-256`, `Sha3-256` (case-insensitive),
  OID `2.16.840.1.101.3.4.2.8`. Rejects `SHA3_256`, `sha3_256`, `SHA3256`, `SHA-3-256`, `SHA-3(256)`, `SHA3`,
  `id-sha3-256`. `KECCAK-256` / `keccak-256` resolve to the **separate Keccak-256** digest; `KECCAK-KMAC-256` to the
  KMAC Keccak; `SHAKE256` / `SHAKE-256` to SHAKE-256.
- `EVP_get_digestbyname(name)` (arg 0) accepts the same SHA3 names (not `KECCAK-256`) plus the RSA signature aliases
  `RSA-SHA3-256` and `id-rsassa-pkcs1-v1_5-with-sha3-256` (both return SHA3-256; RSA label). `ecdsa_with_SHA3-256`,
  `dsa_with_SHA3-256`, `hmac-sha3-256` return NULL.
- `EVP_get_digestbynid(NID_sha3_256)`.
- `EVP_Q_digest(libctx, "SHA3-256", propq, ...)` (arg 1).
- `EVP_Q_mac(libctx, "HMAC", propq, "SHA3-256", params, key, ...)` - digest name is **arg 3** (case-insensitive:
  `"sha3-256"` gives the same MAC, verified).
- `EVP_DigestSignInit_ex(ctx, pctx, "SHA3-256", libctx, propq, pkey, params)` / `EVP_DigestVerifyInit_ex` - arg 2.
- `EVP_PKEY_CTX_set_rsa_oaep_md_name(ctx, "SHA3-256", props)`, `EVP_PKEY_CTX_set_rsa_mgf1_md_name` - arg 1.
- `OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST | OSSL_KDF_PARAM_DIGEST | OSSL_SIGNATURE_PARAM_DIGEST |
  "digest", "SHA3-256", 0)` for `EVP_MAC_fetch(.., "HMAC", ..)` / `EVP_KDF_fetch(.., "HKDF"|"PBKDF2"|..)`. HMAC via
  `HMAC()`, `EVP_Q_mac "SHA3-256"` and `EVP_Q_mac "sha3-256"` agree; HKDF with `"SHA3-256"` and PBKDF2 with
  `EVP_sha3_256()` derive (verified).

Properties: `CryptoFunction=digest`, or `mac` when the getter/string is an argument of `HMAC`, `HMAC_Init_ex`,
`EVP_Q_mac` or an `OSSL_MAC_PARAM_DIGEST` param. `EVP_DigestSignInit` with an HMAC `EVP_PKEY` cannot be told apart from
a signature statically - leave it `digest`.

C++ shapes in the samples: `auto md = EVP_sha3_256();`, function pointer, `std::unique_ptr<EVP_MD, Deleter>` around
`EVP_MD_fetch(nullptr, kSha3Name, nullptr)` with `constexpr const char *kSha3Name = "SHA3-256";` (constant
propagation), `static char kDigest[] = OSSL_DIGEST_NAME_SHA3_256;` (macro inside an array initializer),
`bssl::ScopedEVP_MD_CTX`.

BoringSSL main: only `EVP_sha3_256/384/512()` (declared in `digest.h` with a "prefer SHA-2" warning; no SHA3-224, no
NIDs, no name lookup), `HKDF` / `HKDF_extract` / `HKDF_expand` (digest = arg 2) in `openssl/hkdf.h`. AWS-LC: getters for
all four sizes, NIDs/names, `EVP_shake128/256`, and **`EVP_keccak256()`** (Ethereum Keccak, header comment: "NOT
FIPS 202 SHA3-256") - a negative. LibreSSL: `EVP_sha3_224/256/384/512()` in `openssl/evp.h` (guarded by
`OPENSSL_NO_SHA3`), 1.1.1-style API, no `EVP_MD_fetch`.

### Qt (QtCore / QtNetwork) 5.9.2+ and 6.x

Samples: `qt/sha3_256_qt.cpp`, `qt/not_sha3_256.cpp`, `qt/not_sha3_256_keccak_compat.cpp`.

Includes: `QCryptographicHash`, `QtCore/QCryptographicHash`, `qcryptographichash`, `QMessageAuthenticationCode` /
`QtCore/QMessageAuthenticationCode`, `QPasswordDigestor` / `QtNetwork/QPasswordDigestor`, `QSslCertificate` /
`QtNetwork/QSslCertificate`.

Enum `QCryptographicHash::Algorithm` (identical in 5.15 and 6.10): `Keccak_224 = 7, Keccak_256, Keccak_384,
Keccak_512, RealSha3_224 = 11, RealSha3_256, RealSha3_384, RealSha3_512`, then

```cpp
#  ifndef QT_SHA3_KECCAK_COMPAT
        Sha3_224 = RealSha3_224, Sha3_256 = RealSha3_256, ...
#  else
        Sha3_224 = Keccak_224,   Sha3_256 = Keccak_256, ...
#  endif
```

- `RealSha3_256` (12) is always SHA3-256; `Keccak_256` (8) is always Keccak-256.
- `Sha3_256` (enumerator since Qt 5.1) is SHA3-256 on Qt ≥ 5.9.2 **unless `QT_SHA3_KECCAK_COMPAT` is defined**; on Qt
  5.0-5.9.1 it computed Keccak-256 (Qt docs: "Before Qt 5.9, asking for SHA-3 actually produced Keccak output"; the
  `Keccak_*` / `RealSha3_*` enumerators were introduced in 5.9.2). `QT_SHA3_KECCAK_COMPAT` has 321 code-search hits:
  it is mostly set in build files (`DEFINES += QT_SHA3_KECCAK_COMPAT`, `add_compile_definitions(...)`) which LIM's C++
  source scan does not see. Recommended: label `Sha3_256` SHA3-256, and suppress only when the same translation unit
  has `#define QT_SHA3_KECCAK_COMPAT` before the Qt include.

Positions (same as SHA-256): `QCryptographicHash` ctor arg 0, `QCryptographicHash::hash` arg 1, `::hashInto` arg 2
(6.8+), `QSslCertificate::digest` arg 0, `QMessageAuthenticationCode` ctor arg 0 and `::hash` arg 2 / `::hashInto`
arg 3 (mac), `QPasswordDigestor::deriveKeyPbkdf2` arg 0 (KDF). `deriveKeyPbkdf1` accepts **only Sha1 and Md5**
(v6.10.1 `qpassworddigestor.cpp`: other algorithms log "The only supported algorithms for pbkdf1 are SHA-1 and MD5!"
and return empty) - a SHA3 argument there never hashes; optional to report. Not uses: `hashLength`,
`supportsAlgorithm`, `algorithm() == Sha3_256`.

### Standalone vendored implementations

Samples: `standalone/{sha3iuf,tiny_sha3,xkcp,bitcoin,stbrumme}/use_sha3_256.cpp`, `not_sha3_256.cpp` in `sha3iuf`,
`tiny_sha3`, `xkcp`, `stbrumme`, and `standalone/ethash/not_sha3_256.cpp`. Headers in the sample directories are
copies of the upstream public headers (XKCP ones trimmed to declarations).

| Implementation | Include (as LIM sees it) | SHA3-256 symbols | Shared / trap symbols |
|---|---|---|---|
| brainhub/SHA3IUF (public domain) | `sha3` | `sha3_Init256(ctx)`, `sha3_Init(ctx, 256)` (arg 1), `sha3_HashBuffer(256, SHA3_FLAGS_NONE, ...)` (arg 0 = 256 **and** arg 1 not `SHA3_FLAGS_KECCAK`) | `sha3_Update`, `sha3_Finalize`, `sha3_context` shared; `sha3_SetFlags(ctx, SHA3_FLAGS_KECCAK)` in the same function => Keccak-256 (Ethereum wallets) |
| mjosaarinen/tiny_sha3 (MIT) | `sha3` | `sha3(in, len, md, 32)` (arg 3 = 32 bytes), `sha3_init(ctx, 32)` (arg 1) + `sha3_final` | `shake256_init(c)` = `sha3_init(c, 32)` macro; `shake_xof`/`shake_out` => SHAKE256; `sha3_update`, `sha3_ctx_t` shared |
| XKCP (Keccak team, CC0) | `SimpleFIPS202`, `KeccakHash` (often under `XKCP/...`) | `SHA3_256(out, in, len)`, macro `Keccak_HashInitialize_SHA3_256(&h)`, raw `Keccak_HashInitialize(&h, 1088, 512, 256, 0x06)` | raw call with suffix `0x01` => Keccak-256; `Keccak_HashInitialize_SHAKE256`, `SHAKE256(...)` => SHAKE256; `Keccak_HashUpdate/Final` shared (lengths in **bits**) |
| Bitcoin Core (MIT, forks) | `crypto/sha3` | class `SHA3_256` (`Write`/`Finalize`/`Reset`, fluent; `OUTPUT_SIZE` = 32) - Tor v3 onion checksum | `KeccakF` (permutation only) |
| stbrumme hash-library (zlib) | `sha3` | class `SHA3`: `SHA3 sha3;` (default `Bits256`), `SHA3(SHA3::Bits256)`, `SHA3()(text)` | class `Keccak` (`keccak.h`, default `Keccak256`) => Keccak-256; `SHA3(SHA3::Bits512)` => SHA3-512 |
| chfast/ethash (Apache-2.0) | `ethash/keccak`, `ethash/keccak.hpp` | none | `ethash::keccak256`, `ethash_keccak256`, `ethash_keccak256_32`, `keccak512` => Keccak (all negatives) |

Names: `sha3_Init256`, `Keccak_HashInitialize_SHA3_256`, `CSHA3`-style classes are distinctive. `sha3_init`,
`sha3_update`, `sha3_final` and `sha3(...)` are generic (tiny_sha3, Nettle 4's `sha3_init`, user helpers) - require
a size argument. The class name `SHA3` (stbrumme) is generic and its default is 256 - require the `sha3` include and no
Crypto++ include (Crypto++'s `SHA3` is an abstract base). Ethereum code often names its own Keccak wrapper `sha3(...)`.

### Botan 3 (and Botan 2, FFI)

Samples: `botan/sha3_256_botan3.cpp`, `botan/sha3_256_botan2_legacy.cpp`, `botan/sha3_256_botan_ffi.cpp`,
`botan/not_sha3_256.cpp`.

Includes: `botan/hash`, `botan/mac`, `botan/kdf`, `botan/pwdhash`, `botan/pubkey`, `botan/pk_options` (3.14+),
`botan/ffi`; Botan 2 also `botan/sha3`, `botan/hmac`. All in namespace `Botan`.

SHA3-256 is named only by the spec string **`"SHA-3(256)"`** - exact, case-sensitive. `HashFunction::create` matches
`"SHA-3({bits:int=512})"` (master `src/lib/hash/hash.cpp`; Botan 2.19 `req.algo_name() == "SHA-3"` with
`arg_as_integer(0, 512)`), so bare `"SHA-3"` is **SHA3-512**, and `"SHA3-256"` / `"sha3-256"` / `"SHA-3-256"` are not
accepted (create returns nullptr). Positions:
- arg 0 of `Botan::HashFunction::create` / `create_or_throw`, FFI `botan_hash_init(&h, "SHA-3(256)", 0)` (arg 1).
- nested: `"HMAC(SHA-3(256))"` in `MessageAuthenticationCode::create[_or_throw]` / `botan_mac_init` (mac);
  `"HKDF(SHA-3(256))"` in `KDF::create[_or_throw]`, Botan 2 `get_kdf`, `botan_kdf`; `"PBKDF2(SHA-3(256))"` in
  `PasswordHashFamily::create[_or_throw]`, `botan_pwdhash` (KDF); `"PSS(SHA-3(256))"`, `"PKCS1v15(SHA-3(256))"` /
  `"EMSA_PKCS1(SHA-3(256))"` (RSA, arg 2 of `PK_Signer`), `"OAEP(SHA-3(256))"` (arg 2 of `PK_Encryptor_EME`); plain
  `"SHA-3(256)"` as arg 2 of `PK_Signer` for ECDSA; Botan 3.14+ `PK_Signature_Options().with_hash("SHA-3(256)")`.
- Botan 2 only: classes `Botan::SHA_3_256`, `Botan::SHA_3(256)` (ctor arg = bits), `Botan::HMAC(new Botan::SHA_3_256)`.
  In Botan 3 `sha3.h` is internal (`botan/internal/sha3.h`).

### Other implementations

Facts only (identifiers verified against headers as noted), no samples:

- **Mbed TLS 3.5+ / 3.6 LTS** (`mbedtls/sha3`, `mbedtls/md`, `psa/crypto`; 3.6.8 headers + `library/md.c`; SHA-3 added
  in 3.5.0; Mbed TLS 2.x has none): `mbedtls_sha3(MBEDTLS_SHA3_256, in, ilen, out, olen)` (arg 0),
  `mbedtls_sha3_starts(&ctx, MBEDTLS_SHA3_256)` (arg 1); `mbedtls_sha3_update/finish/init/free/clone` and
  `mbedtls_sha3_context` are shared by all sizes. Generic MD: `MBEDTLS_MD_SHA3_256` (0x11) at arg 0 of
  `mbedtls_md_info_from_type`, same positions as `MBEDTLS_MD_SHA256` in the SHA-256 research; `mbedtls_md_info_from_string("SHA3-256")`
  - case-sensitive **with** the dash (`md.c` table `{ "SHA3-256", MBEDTLS_MD_SHA3_256 }`, while SHA-2 entries are
  `"SHA256"`). PSA: `PSA_ALG_SHA3_256` (`0x02000011`) as argument of `psa_hash_compute`/`psa_hash_setup`,
  `PSA_ALG_HMAC(...)` (mac), `PSA_ALG_HKDF(...)`, `PSA_ALG_PBKDF2_HMAC(...)` (KDF), `PSA_ALG_RSA_PSS(...)`,
  `PSA_ALG_ECDSA(...)`, ... In TF-PSA-Crypto 1.x (Mbed TLS 4) `sha3.h` is under `mbedtls/private/`; `md.h` and PSA stay
  public. Traps: `MBEDTLS_SHA3_384/512`, `MBEDTLS_MD_SHA3_224`, `PSA_ALG_SHAKE256_512`.
- **libgcrypt** (`gcrypt`; 1.12.2 local): `GCRY_MD_SHA3_256` (313) at arg 0 of `gcry_md_hash_buffer` /
  `gcry_md_hash_buffers`, arg 1 of `gcry_md_open` (HMAC when flags include `GCRY_MD_FLAG_HMAC`), arg 3 of
  `gcry_kdf_derive(.., GCRY_KDF_PBKDF2, GCRY_MD_SHA3_256, ..)`; `GCRY_MAC_HMAC_SHA3_256` (116) at arg 1 of
  `gcry_mac_open` (mac). Traps: `GCRY_MD_SHAKE256` (317), `GCRY_MD_CSHAKE256`.
- **Nettle** (`nettle/sha3`, `nettle/nettle-meta`; 4.0 local): `sha3_256_init` (Nettle 3; a macro for `sha3_init` in
  Nettle 4), `sha3_256_update`, `sha3_256_digest` on `struct sha3_256_ctx` (= `sha3_ctx` in 4.0), `nettle_sha3_256`
  (`struct nettle_hash`). **`sha3_256_shake` / `sha3_256_shake_output` produce SHAKE256** from the same ctx - only
  `sha3_256_digest` is SHA3-256. No HMAC-SHA3 helpers in `nettle/hmac.h`.
- **wolfSSL** (`wolfssl/wolfcrypt/sha3`, `wolfssl/wolfcrypt/hash`, `wolfssl/wolfcrypt/hmac`; master 0829c74):
  `wc_InitSha3_256`, `wc_Sha3_256_Update`, `wc_Sha3_256_Final`, `wc_Sha3_256_Free/Copy/GetHash`, one-shot
  `wc_Sha3_256Hash[_ex]`; `wc_HmacSetKey(&hmac, WC_SHA3_256, ...)` (mac), `WC_HASH_TYPE_SHA3_256`; compat layer
  `wolfssl/openssl/sha3` defines `SHA3_256_Init/Update/Final` and `SHA3_256_CTX` (names OpenSSL never had),
  `wolfssl/openssl/evp` `EVP_sha3_256`, `NID_sha3_256`. Trap: `wc_Sha3_SetFlags(&sha, WC_HASH_SHA3_KECCAK256)` =>
  Keccak-256 (requires `WOLFSSL_HASH_FLAGS`).
- **Windows CNG** (`bcrypt`, `ncrypt`; learn.microsoft.com, mingw-w64 master 8960fd4): `BCRYPT_SHA3_256_ALGORITHM` =
  `L"SHA3-256"` (Windows 11 24H2+) at arg 1 of `BCryptOpenAlgorithmProvider` (HMAC with `BCRYPT_ALG_HANDLE_HMAC_FLAG`
  in arg 3) and in padding structs / `KDF_HASH_ALGORITHM` buffers, like SHA-256; pseudo-handles
  `BCRYPT_SHA3_256_ALG_HANDLE` (0x3B1) and `BCRYPT_HMAC_SHA3_256_ALG_HANDLE` (0x3E1, mac) at arg 0 of `BCryptHash` /
  `BCryptCreateHash` (the pseudo-handle page lists them under "Windows 11, version 23H2"). mingw-w64 has the handles but
  **not** the `BCRYPT_SHA3_*_ALGORITHM` string macros. No SHA-3 in legacy CryptoAPI (`CALG_*`); no `szOID_NIST_sha3_*`
  in the SDK 10.0.16299 `wincrypt.h` (newer SDKs not checked). Traps: `BCRYPT_CSHAKE256_*`, `BCRYPT_KMAC256_*`,
  `BCRYPT_SHAKE256_ALGORITHM` (preview).
- **Boost.Hash2** (`boost/hash2/sha3`; boostorg/hash2 master, first release Boost 1.88): `boost::hash2::sha3_256`,
  `boost::hash2::hmac_sha3_256` (mac). Traps: `keccak_256`, `hmac_keccak_256`, `shake_256`.
- No SHA-3: libsodium, Apple CommonCrypto (macOS SDK `CommonDigest.h`), Poco (Foundation has `SHA1Engine`/`SHA2Engine`
  only; `Poco::Crypto::DigestEngine("SHA3-256")` passes the name to OpenSSL - the OpenSSL regex applies), Abseil, the
  C++ standard library.

## False-positive traps

- **Keccak-256 (pre-FIPS padding 0x01)**: OpenSSL `"KECCAK-256"` (fetch only), AWS-LC `EVP_keccak256()`,
  `CryptoPP::Keccak_256` / `Keccak_Final<32>`, Qt `Keccak_256` and `Sha3_256` under `QT_SHA3_KECCAK_COMPAT`, Botan
  `"Keccak-1600(256)"` / Botan 2 `Keccak_1600`, Boost.Hash2 `keccak_256`, stbrumme `Keccak`, ethash
  `ethash::keccak256` / `ethash_keccak256`, SHA3IUF `sha3_SetFlags(.., SHA3_FLAGS_KECCAK)` /
  `sha3_HashBuffer(256, SHA3_FLAGS_KECCAK, ..)`, XKCP `Keccak_HashInitialize(.., 0x01)`, wolfSSL
  `WC_HASH_SHA3_KECCAK256`, and Ethereum code that calls Keccak "sha3" (EVM opcode `SHA3`, web3 `sha3`). Version traps:
  Crypto++ 5.6.2-5.6.3 `SHA3_256` and Qt 5.0-5.9.1 `Sha3_256` computed Keccak.
- **SHAKE256 / cSHAKE / KMAC**: `EVP_shake256`, `"SHAKE-256"`, `CryptoPP::SHAKE256`, `"SHAKE-256(256)"`, Nettle
  `sha3_256_shake`, tiny_sha3 `shake256_init` (= `sha3_init(c, 32)`), XKCP `Keccak_HashInitialize_SHAKE256` (same
  rate 1088), `GCRY_MD_SHAKE256`, `"KMAC-256"`, `BCRYPT_KMAC256_ALG_HANDLE`. Label SHAKE256 / none.
- **One character away**: `EVP_sha256`, `QCryptographicHash::Sha256`, `CryptoPP::SHA256`, `MBEDTLS_MD_SHA256`,
  `GCRY_MD_SHA256` (SHA-256); `EVP_sha512_256`, `"SHA2-512/256"`, `"SHA-512-256"` (SHA-512/256); `Blake2s_256`,
  `Blake2b_256`, `"BLAKE2b(256)"` (BLAKE2). A regex like `[Ss][Hh][Aa]_?3?_?256` is wrong.
- **Other SHA-3 sizes**: `EVP_sha3_384`, `"SHA3-384"`, `Sha3_384`, `RealSha3_512`, `"SHA-3"` (Botan default 512),
  `"SHA-3(384)"`, `SHA3(SHA3::Bits512)`, `sha3(.., 64)`, `sha3_Init384`.
- **Combined names owned by other labels**: `"RSA-SHA3-256"`, `"id-rsassa-pkcs1-v1_5-with-sha3-256"` (resolvable by
  `EVP_get_digestbyname`), `NID_RSA_SHA3_256`, `NID_ecdsa_with_SHA3_256`, `NID_dsa_with_SHA3_256`; PQC parameter sets
  built on SHA-3/SHAKE (`"ML-DSA-65"`, `"ML-KEM-768"`, `"SLH-DSA-SHAKE-128s"`, `"SLH-DSA-SHA2-..."`).
- **Not a use**: comparisons (`EVP_MD_is_a(md, "SHA3-256")`, `EVP_MD_get_type(md) == NID_sha3_256`,
  `algorithm() == Sha3_256`), size queries (`hashLength(Sha3_256)`, `SHA3_256::DIGESTSIZE`, `SHA3_256::OUTPUT_SIZE`,
  `WC_SHA3_256_DIGEST_SIZE`, `PSA_HASH_LENGTH(PSA_ALG_SHA3_256)`), capability checks (`supportsAlgorithm`), build
  macros (`OPENSSL_NO_SHA3`, `MBEDTLS_SHA3_C`, `WOLFSSL_SHA3`, `WOLFSSL_NOSHA3_256`), the permutation alone
  (`KeccakF`, `sha3_keccakf`, `keccak_permute`), `NID_hmac_sha3_256` (PRF OID).
- **Rejected strings that look right**: OpenSSL `"SHA3_256"`, `"SHA-3-256"`, `"SHA-3(256)"`; Botan `"SHA3-256"`;
  Mbed TLS `"SHA3_256"` / `"sha3-256"` (case-sensitive `"SHA3-256"` only). Anchored regexes skip them.
- **User identifiers**: `std::string sha3;` fields, `"sha3-256"` JSON keys/multihash names, user enums
  `HashKind::Sha3_256`, `QStringLiteral("sha3-256")`, user functions `sha3(...)` (often Keccak in Ethereum code).

## Suggested detection rules (LIM terms; suggestion, not a config)

As for SHA-256, C++ needs method and argument matching, identifier-reference matching (getters as function pointers,
enum constants as arguments, type names as template arguments) and ideally light constant propagation. Gate C APIs on
any include under the library directory. All rules: `"algorithm": "SHA3-256"`; `CryptoFunction` as noted.

- **Crypto++**: type reference `CryptoPP::SHA3_256` / bare `SHA3_256` under a `cryptopp/*` or `crypto++/*` include,
  and `SHA3_Final<32>`, anywhere as declared type, `make_unique`/`new` argument, `using` target or template argument;
  `CryptoFunction=mac` inside `HMAC<...>`, unset inside `HKDF` / `PKCS5_PBKDF2_HMAC` / `PKCS12_PBKDF`. Exclude
  `::DIGESTSIZE` / `::BLOCKSIZE`. Never match `Keccak_256`, `Keccak_Final<...>`, `SHAKE256`, `SHA3` alone.
- **OpenSSL**
  - `Methods` (Import `openssl/evp` or `openssl/digest`, no Class): `EVP_sha3_256` (also as a bare identifier).
  - `MethodsWithArguments`, `ArgumentParsing: Regexp`, pattern `(?i)^(SHA3)-256$` plus OID
    `^(2\.16\.840\.1\.101\.3\.4\.2\.8)$`: arg 1 of `EVP_MD_fetch`, `EVP_Q_digest`; arg 0 of `EVP_get_digestbyname`;
    arg 3 of `EVP_Q_mac` (mac); arg 2 of `EVP_DigestSignInit_ex` / `EVP_DigestVerifyInit_ex`; arg 1 of
    `EVP_PKEY_CTX_set_rsa_oaep_md_name` / `_set_rsa_mgf1_md_name`; arg 1 of
    `OSSL_PARAM_construct_utf8_string` (mac when arg 0 is `OSSL_MAC_PARAM_DIGEST`). Also the identifiers
    `^(?:SN|LN)_(sha3_256)$`, `^OSSL_DIGEST_NAME_(SHA3_256)$` in the same positions (and inside a `char[]`
    initializer), `^NID_(sha3_256)$` as arg 0 of `EVP_get_digestbynid`.
  - `CryptoFunction=mac` when `EVP_sha3_256()` is a direct argument of `HMAC` / `HMAC_Init_ex`; unset for
    `PKCS5_PBKDF2_HMAC`, `EVP_PKEY_CTX_set_hkdf_md`, `HKDF*`; otherwise `digest`.
  - Never: `"KECCAK-256"`, `EVP_keccak256`, `EVP_shake256`, `"RSA-SHA3-256"`, `NID_RSA_SHA3_256`.
- **Qt**: identifier pattern `^(?:\w+::)*(Sha3_256|RealSha3_256)$` at the SHA-256 positions (`QCryptographicHash` ctor
  arg 0, `::hash` arg 1, `::hashInto` arg 2, `QSslCertificate::digest` arg 0, `QMessageAuthenticationCode` ctor arg 0 /
  `::hash` arg 2 / `::hashInto` arg 3 (mac), `QPasswordDigestor::deriveKeyPbkdf2` arg 0 (KDF)). Optional
  suppression of `Sha3_256` (not `RealSha3_256`) when the file has `#define QT_SHA3_KECCAK_COMPAT`. Never `Keccak_256`.
- **Standalone**: by include gate - `sha3` include: `sha3_Init256`, `sha3_Init` with arg 1 `^256$`, `sha3_HashBuffer`
  with arg 0 `^256$` and arg 1 not `SHA3_FLAGS_KECCAK` (suppress the init match when the function also calls
  `sha3_SetFlags(.., SHA3_FLAGS_KECCAK)`); `sha3` with arg 3 `^32$` / `sha3_init` with arg 1 `^32$` (suppress when the
  function calls `shake_xof`); class `SHA3` constructed with no argument or `SHA3::Bits256` (only without a Crypto++
  include). `SimpleFIPS202` include: `SHA3_256`. `KeccakHash` include: macro `Keccak_HashInitialize_SHA3_256`, or
  `Keccak_HashInitialize` with args `1088, 512, 256, 0x06`. `crypto/sha3` include: class `SHA3_256`.
- **Botan**: string pattern `^(SHA-3\(256\))$` at arg 0 of `HashFunction::create[_or_throw]`, arg 1 of
  `botan_hash_init`, arg 2 of `PK_Signer` (ECDSA), arg 0 of `PK_Signature_Options::with_hash`; nested pattern
  `^\w+\((SHA-3\(256\))[,)]` (i.e. the spec inside `HMAC(...)` (mac), `HKDF(...)`, `PBKDF2(...)` (KDF), `PSS(...)`,
  `PKCS1v15(...)`, `EMSA_PKCS1(...)`, `OAEP(...)`) at arg 0 of `MessageAuthenticationCode::create[_or_throw]`,
  `KDF::create[_or_throw]`, `get_kdf`, `PasswordHashFamily::create[_or_throw]`, `botan_mac_init` (arg 1),
  `botan_kdf`, `botan_pwdhash`, arg 2 of `PK_Signer` / `PK_Encryptor_EME` / `PK_Decryptor_EME` / `PK_Verifier`.
  Botan 2 types `Botan::SHA_3_256`, and `Botan::SHA_3` with ctor arg `^256$`. Import gate `botan/*`.

## Compile checks

| Sample | Checked how |
|---|---|
| `openssl/sha3_256_evp.cpp`, `sha3_256_mac_kdf.cpp`, `not_sha3_256.cpp` | `c++ -std=c++20 -fsyntax-only -Wall -Wno-deprecated-declarations` against Homebrew OpenSSL 3.5.2: clean. Every accepted/rejected name, the Keccak-256 vs SHA3-256 digests, HMAC (`HMAC()` = `EVP_Q_mac "SHA3-256"` = `"sha3-256"`), HKDF `"SHA3-256"` and PBKDF2 `EVP_sha3_256()` verified by a runtime probe against libcrypto 3.5.2 |
| `openssl/sha3_256_boringssl_awslc.cpp` | same flags against BoringSSL main `include/` (f24cd3c) and AWS-LC main `include/` (90c8f07; compiles the `EVP_keccak256` branch): clean |
| `cryptopp/*.cpp` | against Crypto++ 8.9.0 headers: clean |
| `botan/sha3_256_botan3.cpp`, `sha3_256_botan_ffi.cpp`, `not_sha3_256.cpp` | against Botan 3.14 headers: clean. Spec strings checked against master `hash.cpp`/`mac.cpp` and 2.19 `hash.cpp` (not run) |
| `botan/sha3_256_botan2_legacy.cpp` | `-std=c++17` against Botan 2.19 headers: clean (only the "header will be made internal" pragma warnings) |
| `qt/*.cpp` | **not compiled against Qt** (no Qt locally). Syntax-checked against hand-written stub headers transcribing the qtbase v6.10.1 signatures, with the real `QT_SHA3_KECCAK_COMPAT` `#ifndef` block of the enum (the `static_assert` in `not_sha3_256_keccak_compat.cpp` passes); every call checked against the real upstream headers. `sha3_256_into_buffer` needs Qt 6.8+, `algorithm()`/`supportsAlgorithm()` 6.5+ |
| `standalone/*/*.cpp` | against the upstream headers copied next to them (SHA3IUF, tiny_sha3, Bitcoin Core, stbrumme, ethash verbatim; XKCP trimmed to declarations): clean. SHA3IUF's upstream `sha3.h` uses `size_t` without `<stddef.h>`, so the samples include `<cstddef>` first |

Header copies used for checking (other than those in `standalone/`) live only in the session scratchpad; nothing was
installed. The `CMakeLists.txt` files were not exercised. Mbed TLS, libgcrypt, Nettle, wolfSSL, Windows CNG and
Boost.Hash2 facts were checked against headers/docs only (no samples).

## Sources

- OpenSSL: local `/opt/homebrew/opt/openssl@3/include/openssl/{evp,obj_mac,core_names,sha,hmac,kdf}.h` (3.5.2), man
  pages `EVP_MD-SHA3(7)`, `EVP_MD-KECCAK(7)`, runtime probe against libcrypto 3.5.2;
  https://docs.openssl.org/3.5/man7/EVP_MD-SHA3/
- BoringSSL: https://github.com/google/boringssl/blob/main/include/openssl/digest.h, `.../hkdf.h`, `.../nid.h`
- AWS-LC: https://github.com/aws/aws-lc/blob/main/include/openssl/digest.h, `.../nid.h`, `.../hkdf.h`
- Crypto++ 8.9.0: https://github.com/weidai11/cryptopp/tree/CRYPTOPP_8_9_0 (`sha3.h`, `keccak.h`, `shake.h`,
  `pkcspad.h`, `hashfwd.h`)
- Qt: https://github.com/qt/qtbase/blob/v6.10.1/src/corelib/tools/qcryptographichash.h,
  `.../src/network/ssl/qpassworddigestor.cpp`; qtbase `5.15` `qcryptographichash.h`;
  https://doc.qt.io/qt-6/qcryptographichash.html, https://doc.qt.io/qt-5.15/qcryptographichash.html
- Botan: https://github.com/randombit/botan/blob/master/src/lib/hash/hash.cpp, `.../src/lib/mac/mac.cpp`,
  `.../src/lib/hash/keccak/info.txt`, `.../src/lib/pk_pad/sig_padding/sig_padding.cpp`, `.../src/lib/ffi/ffi.h`;
  Botan 2.19 `src/lib/hash/hash.cpp`, `build/include/botan/{sha3,hmac,kdf}.h`
- Standalone: https://github.com/brainhub/SHA3IUF/blob/master/sha3.h; https://github.com/mjosaarinen/tiny_sha3/blob/master/sha3.h;
  https://github.com/XKCP/XKCP/blob/master/lib/high/Keccak/FIPS202/SimpleFIPS202.h, `.../KeccakHash.h`;
  https://github.com/bitcoin/bitcoin/blob/master/src/crypto/sha3.h; https://github.com/stbrumme/hash-library/blob/master/sha3.h,
  `.../keccak.h`; https://github.com/chfast/ethash/blob/master/include/ethash/keccak.hpp, `.../keccak.h`
- Mbed TLS: https://github.com/Mbed-TLS/mbedtls/tree/mbedtls-3.6.8 (`include/mbedtls/{sha3,md}.h`,
  `include/psa/crypto_values.h`, `library/md.c`, `ChangeLog`); TF-PSA-Crypto 1.3.0 headers
- libgcrypt / Nettle: local `/opt/homebrew/include/gcrypt.h` (1.12.2), `/opt/homebrew/include/nettle/{sha3,hmac,nettle-meta}.h` (4.0)
- wolfSSL: https://github.com/wolfSSL/wolfssl/blob/master/wolfssl/wolfcrypt/sha3.h, `.../hash.h`, `.../hmac.h`,
  `.../types.h`, `wolfssl/openssl/{sha3,evp}.h`
- Windows: https://learn.microsoft.com/en-us/windows/win32/seccng/cng-algorithm-identifiers,
  https://learn.microsoft.com/en-us/windows/win32/seccng/cng-algorithm-pseudo-handles; mingw-w64 master `bcrypt.h`
- Boost.Hash2: https://github.com/boostorg/hash2/blob/develop/include/boost/hash2/sha3.hpp; Poco:
  https://github.com/pocoproject/poco/tree/main/Foundation/include/Poco
- GitHub code search counts: `gh api search/code` (legacy code search), 2026-12-26.
- LIM parity: `src/Lim.Common/Resources/FrameworkUsagesExtractors/{Go.Go,Java.,Kotlin.,Scala.,Node.,Python.,Rust.,Dotnet.}Sha3256CryptographyAlgorithm.json`,
  `Dotnet.HmacSha3256CryptographyAlgorithm.json`, `Node.RsaSignature.json`, `Go.keccak256.json`, `Node.Keccak.json`.
