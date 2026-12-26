# SHAKE128 from C++ - detection research

## Summary

SHAKE128 (FIPS 202, 2015) is the 128-bit-security extendable-output function (XOF) of the SHA-3 family: the
Keccak-f[1600] sponge with rate 1344 bits (168-byte block), capacity 256 and the XOF domain-separation suffix `0x1F`
(SHA3-* use `0x06`, pre-FIPS Keccak `0x01`). Output length is chosen by the caller (32 bytes gives the full 128-bit
strength). In C++ it appears as a plain XOF (seed expansion, deterministic test-vector generators, content hashes with a
chosen length) and, very often, inside post-quantum code (ML-KEM matrix generation, ML-DSA, FrodoKEM, SPHINCS+/SLH-DSA)
that vendors a `fips202.c`. LIM label: `"algorithm": "SHAKE128"`. No existing config sets a property for SHAKE128
(no `CryptoFunction`, no output length) - leave properties unset.

**The algorithm is almost always named by the symbol itself** (`EVP_shake128()`, `CryptoPP::SHAKE128`,
`shake128_absorb`, `GCRY_MD_SHAKE128`, `wc_InitShake128`, `sha3_128_shake`) - string naming matters only for OpenSSL
(`"SHAKE128"` / `"SHAKE-128"`, case-insensitive), Botan (`"SHAKE-128"` / `"SHAKE-128(<bits>)"`, case-sensitive) and
libgcrypt `gcry_md_map_name`. The finalize/squeeze calls (`EVP_DigestFinalXOF`, `EVP_DigestSqueeze`, `Keccak_HashSqueeze`,
`shake_xof`/`shake_out`, `xof->output`) are shared with SHAKE256 and never decide by themselves; only tiny_sha3 needs
the finish call to tell SHAKE from SHA-3 (see [SHAKE family-wide facts](#shake-family-wide-facts-shared-with-shake256)).

Parity with existing configs (`Go.GoShake128CryptographyAlgorithm.json`, `{Java,Kotlin,Scala,Python,Rust,Node}.Shake128CryptographyAlgorithm.json`):
- **cSHAKE128 is labeled SHAKE128**: Go matches `crypto/sha3.NewCSHAKE128` and `golang.org/x/crypto/sha3.NewCShake128`
  next to `NewSHAKE128`/`SumSHAKE128`/`NewShake128`/`ShakeSum128`. No other language has a cSHAKE API in its config.
  So in C++ also label cSHAKE128 (`"CSHAKE-128"` in OpenSSL 4.0+, `GCRY_MD_CSHAKE128`, XKCP `cSHAKE128*`, wolfSSL
  `wc_InitCshake128`/`wc_Cshake128`, `BCRYPT_CSHAKE128_*`) as SHAKE128.
- **KMAC128, TurboSHAKE128, KangarooTwelve (KT128) have no config in any language** and no LIM label - they are
  negatives here (KMAC is a MAC built on cSHAKE; TurboSHAKE/K12 use 12-round Keccak-p, different outputs).
- Java/Kotlin/Scala: `MessageDigest.getInstance` / `DigestUtils.getDigest` with `^(SHAKE128)(?:-256)?$`,
  `^(shake128)(?:-256)?$` (two case variants), OID `^(?:OID\.)?(2\.16\.840\.1\.101\.3\.4\.2\.11)$`,
  `MessageDigestAlgorithms.SHAKE128_256`, commons-codec `shake128_256*`. The `-256` suffix is BouncyCastle's
  fixed-length name; no C++ library accepts it (OpenSSL rejects `"SHAKE128-256"`, verified).
- Node: `createHash`/`createHmac`/`hash`/`pbkdf2[Sync]`/`hkdf[Sync]` with `^(shake)128$` and `^(SHAKE)128$` (no dash),
  noble `shake128`. Python: `hashlib.shake_128`, `hashlib.new` with `(?i)^(?:hashlib\.)?shake[-_]?128$()`,
  PyCryptodome `SHAKE128.new`, `cryptography` `hashes.SHAKE128`. Rust: `sha3::Shake128::{new,digest,new_with_prefix,
  default}`, `openssl::MessageDigest::shake_128`.
- SHAKE inside a PQC scheme's own API (ML-KEM, ML-DSA, SLH-DSA-SHAKE-*, FrodoKEM-*-SHAKE, SPHINCS+-shake) is never
  labeled SHAKE128 in other languages (Rust `pqcrypto_sphincsplus::sphincsshake128*` is in the SPHINCS+ config only).

Traps: **SHAKE256**, **cSHAKE256**, **KMAC128 / KECCAK-KMAC-128**, **TurboSHAKE128 / KangarooTwelve**, SHA3-*,
Keccak (pre-FIPS suffix), PQC parameter-set strings containing `SHAKE-128`, and PQC-internal wrappers
(`kyber_shake128_absorb`, `xof_absorb`, `stream128_init`). See [False-positive traps](#false-positive-traps).

## Libraries chosen

GitHub code-search counts (`"<query>" language:C++`, legacy code search, 2026-12-26; token search, counts include
vendored copies of the libraries themselves): `EVP_shake128` 204 (`EVP_shake256` 326), `"SHAKE128" EVP_get_digestbyname`
53, `"SHAKE128" EVP_MD_fetch` 49, `"SHAKE-128" EVP_MD_fetch` 22, `EVP_DigestFinalXOF` 533 (all XOFs), `EVP_DigestSqueeze`
50; `SHAKE128 cryptopp` 1276 (mostly vendored Crypto++), `CryptoPP::SHAKE128` 40; `"SHAKE-128" Botan` 365,
`"SHAKE-128(" Botan` 85, `SHAKE_128_XOF` 17, `"SHAKE128" XOF::create` 3, `botan_hash_init SHAKE-128` 2; `shake128_absorb`
280, `"shake128" "fips202.h"` 238, `shake128_squeezeblocks` 237, `shake128_init shake128_absorb_once` 27,
`shake128_inc_init` 15, `OQS_SHA3_shake128` 2; `Keccak_HashInitialize_SHAKE128` 130 (XKCP copies), `SHAKE128
SimpleFIPS202` 3; `shake_xof shake_out` 55, `shake128 tiny_sha3` 37; `boost::hash2::shake_128` 80 (mostly Boost's own
tests); `GCRY_MD_SHAKE128` 12; `mbedtls SHAKE128` 15; `wc_Shake128_Update` 3; `sha3_128_init sha3_128_shake` (Nettle) 2;
`BCRYPT_CSHAKE128_ALG_HANDLE` 1, `BCRYPT_SHAKE128_ALGORITHM` 0. Traps for scale: `KangarooTwelve` 427, `KMAC128` 418,
`cshake128` 278, `TurboSHAKE128` 124. (`GCRY_MD_CSHAKE128` and `wc_InitShake128` hit the search rate limit; not counted.)

| Library | Version checked | Header(s) (as LIM sees them) | Why chosen |
|---|---|---|---|
| OpenSSL 3.x (+ BoringSSL / AWS-LC) | 3.5.2 headers + runtime (Homebrew); 4.0.0 / 4.1.0 / master (7c7d4fd) `names.h` and `EVP_MD-SHAKE.pod`; BoringSSL main f24cd3c; AWS-LC main 90c8f07 | `openssl/evp`, `openssl/obj_mac`, `openssl/objects`, `openssl/core_names`, `openssl/params`, `openssl/bio`; BoringSSL/AWS-LC `openssl/digest`, `openssl/nid` | Largest (~330 getter + string hits); on every distro; EVP-only |
| Crypto++ | 8.9.0 (SHAKE since 8.1) | `cryptopp/shake` (Debian/Ubuntu `crypto++/shake`), `cryptopp/filters` | Most-used C++ class library; SHAKE named by type |
| Botan 3 (+ Botan 2, FFI) | 3.14 headers, master 009bb54 `hash.cpp`/`xof.cpp`/`stream_cipher.cpp`, 3.0.0 and 3.6 `hash.cpp`, 2.19.5 `hash.cpp`/`stream_cipher.cpp` | `botan/hash`, `botan/xof`, `botan/stream_cipher`, `botan/ffi`; Botan 2 `botan/shake`, `botan/shake_cipher` | 365 hits; purely string-driven, three different spec rules |
| PQC fips202 code (PQClean, pq-crystals ref, liboqs) | PQClean master 0586a82 `common/fips202.h`; pq-crystals/kyber main 3edd5af `ref/fips202.h`, `symmetric.h`, `params.h`; liboqs 0.15.0 installed headers + main 3868cd0 | `fips202` (vendored, any path), `oqs/sha3`, `oqs/sha3x4`, `oqs/oqs` | ~500 hits: by far the most common source of direct SHAKE128 calls in C/C++ |
| Standalone (XKCP, tiny_sha3) | XKCP master 79847d2; tiny_sha3 master | `KeccakHash`, `SimpleFIPS202`, `SP800-185` (often under `XKCP/...`); `sha3` | XKCP 130+ (reference code, also the only common cSHAKE C API); tiny_sha3 ~50 |
| Nettle (sampled, small) | 4.0 local headers + runtime; 3.10 `sha3.h` | `nettle/sha3` | Requested; SHAKE128 since 3.10 only; compile-checkable locally |
| libgcrypt (sampled, small) | 1.12.2 local headers + runtime; master NEWS | `gcrypt` | Requested; GnuPG stack; has cSHAKE128 |
| wolfSSL (sampled, small) | master 0829c74 headers; 5.9.6 / 5.9.4 / 5.7.6 `sha3.h` | `wolfssl/wolfcrypt/sha3`, `wolfssl/wolfcrypt/hash`, `wolfssl/openssl/evp`, `wolfssl/options` | Requested; embedded/FIPS; has cSHAKE128 since 5.9.4 |

Facts only, no samples: Mbed TLS / TF-PSA-Crypto 1.1+ (PSA XOF API), Windows CNG, Boost.Hash2. No SHAKE at all:
LibreSSL (`evp.h` has `EVP_sha3_*` only), Qt (`QCryptographicHash` has no SHAKE), libsodium, Apple CommonCrypto, Poco,
Abseil, Bitcoin Core (`crypto/sha3.h` is `SHA3_256` only), SHA3IUF, stbrumme hash-library, Mbed TLS 3.6 LTS
(`mbedtls/sha3.h` has no SHAKE).

## SHAKE family-wide facts (shared with SHAKE256)

For the SHAKE256 research: everything here was verified in the headers / runtime noted per library; substitute the size.

| | SHAKE128 | SHAKE256 |
|---|---|---|
| Rate / capacity / suffix | 1344 / 256 / `0x1F` (168-byte block) | 1088 / 512 / `0x1F` (136-byte block - **same rate as SHA3-256**) |
| Full-strength output | 32 bytes | 64 bytes |
| NIST OID (`2.16.840.1.101.3.4.2.x`) | `.11` | `.12` |
| OpenSSL NID / SN / LN | `NID_shake128` 1100, `"SHAKE128"`, `"shake128"` | `NID_shake256` 1101, `"SHAKE256"`, `"shake256"` |
| AWS-LC NID (different!) | 979 | 980 |
| cSHAKE | cSHAKE128 (labeled SHAKE128 per Go) | cSHAKE256 (Go `NewCSHAKE256` - check the SHAKE256 configs) |
| KMAC / TurboSHAKE / K12 (no label) | KMAC128, TurboSHAKE128, KT128 | KMAC256, TurboSHAKE256, KT256 |

Per library, how a SHAKE size is named and what is shared:

| Library | SHAKE named by | Shared / generic (never decides alone) | cSHAKE | Traps in the same API |
|---|---|---|---|---|
| OpenSSL 3.x | getter `EVP_shake<n>()`; names `"SHAKE-<n>"`/`"SHAKE<n>"` (case-insensitive, canonical `SHAKE-<n>`), OID; `SN_/LN_/NID_shake<n>`. **No `OSSL_DIGEST_NAME_SHAKE*` macro**, no low-level API | `EVP_DigestFinalXOF` (1.1.1+; 3.5.2 even accepts it on SHA3-256), `EVP_DigestSqueeze` (3.3+), `OSSL_DIGEST_PARAM_XOFLEN` / `"xoflen"` / `"size"`, `EVP_MD_xof`, `EVP_MD_FLAG_XOF` | 4.0+: `"CSHAKE-<n>"`/`"CSHAKE<n>"` (fetch only; params `"function-name"`, `"customization"`) | `"KECCAK-KMAC-<n>"` (= `"CSHAKE-KECCAK-<n>"` in 4.0+), `EVP_MAC "KMAC-<n>"`, master-only `"TURBOSHAKE-<n>"`, `"SLH-DSA-SHAKE-*"`, `EVP_PKEY_SLH_DSA_SHAKE_*`, `"ML-KEM-*"`, `"ML-DSA-*"`, `ED448` (SHAKE256 inside) |
| BoringSSL | `EVP_shake<n>()` only (no NID/name) | `EVP_DigestFinalXOF`, `EVP_DigestSqueeze` | - | **`EVP_turboshake128/256()`** |
| AWS-LC | `EVP_shake<n>()`, `NID_shake<n>` | same | - | ML-DSA "mu" = SHAKE256 internally |
| Crypto++ ≥ 8.1 | classes `SHAKE<n>` / template `SHAKE_Final<n>` (`cryptopp/shake`); ctor arg = output BYTES (default 32 / 64) | abstract base `SHAKE` | none | `SHA3_<n>`, `Keccak_<n>` |
| Botan 3 | `HashFunction::create("SHAKE-<n>(<bits>)")` (bits required), `XOF::create("SHAKE-<n>")`, `StreamCipher::create("SHAKE-<n>"|"SHAKE-<n>-XOF")` (deprecated), FFI `botan_hash_init` / `botan_xof_init` (3.11+); classes internal | `XOF` / `HashFunction` interfaces | internal only (no public factory) | `"KMAC-<n>(<bits>)"`, `"Ascon-XOF128"`, `"SLH-DSA-SHAKE-*"`, `"FrodoKEM-*-SHAKE"`, `"SphincsPlus-shake-*"` |
| Botan 2 | same strings, but bare `"SHAKE-<n>"` in `HashFunction::create` = `<n>` output bits; public classes `SHAKE_<n>(bits)`, `SHAKE_<n>_Cipher` | | - | |
| PQClean `fips202.h` | `shake<n>(...)`, `shake<n>_absorb`/`_squeezeblocks`/`_ctx_*` on `shake<n>ctx`, `shake<n>_inc_*` on `shake<n>incctx` | - | none | `sha3_256*`, `sha3_384*`, `sha3_512*` in the same header |
| pq-crystals ref `fips202.h` | `shake<n>_init/_absorb/_finalize/_squeeze/_absorb_once/_squeezeblocks`, `shake<n>(...)`; macros rename to `pqcrystals_{kyber,dilithium}_fips202_ref_shake<n>_*` | **context `keccak_state` shared** | none | scheme wrappers: Kyber `kyber_shake128_absorb`, `kyber_shake256_prf`, `xof_absorb`, `prf`; Dilithium `dilithium_shake128_stream_init`, `stream128_init`, `dilithium_shake256_stream_init`, `stream256_init` |
| liboqs (`oqs/sha3`, `oqs/sha3x4`) | `OQS_SHA3_shake<n>`, `OQS_SHA3_shake<n>_inc_*`, `OQS_SHA3_shake<n>_x4[_inc_*]` | `OQS_SHA3_callbacks` struct members `SHA3_shake<n>*` (implementation override, not a use) | none | `OQS_KEM_new(...)`, `OQS_SIG_new(...)` |
| XKCP | `SHAKE<n>(...)` (SimpleFIPS202), macro `Keccak_HashInitialize_SHAKE<n>`, raw `Keccak_HashInitialize(h, rate, cap, 0, 0x1F)` | **`Keccak_HashUpdate/Final/Squeeze`, `Keccak_HashInstance` shared with SHA3-*** | `cSHAKE<n>`, `cSHAKE<n>_Initialize/_Update/_Final/_Squeeze` (SP800-185.h) | `KMAC<n>*`, `TupleHash<n>*`, `ParallelHash<n>*`, `TurboSHAKE<n>_Initialize`, `TurboSHAKE(cap,...)`, `KT128`/`KT256`/`KangarooTwelve(level,...)`; raw init with SHA3 params (`hashbitlen` ≠ 0, suffix `0x06`) |
| tiny_sha3 | **only init + finish together**: `shake128_init(c)` = `sha3_init(c, 16)`, `shake256_init(c)` = `sha3_init(c, 32)`, then `shake_xof` + `shake_out` | `shake_update` = `sha3_update`, `sha3_ctx_t` | none | **`sha3_init(c, 32)` + `sha3_final` = SHA3-256**; `sha3_init(c, 16)` + `sha3_final` = non-standard "SHA3-128" |
| Nettle 3.10+ / 4.0 | SHAKE128: `sha3_128_init/_update/_shake/_shake_output` (all unique). SHAKE256: **`sha3_256_shake` / `sha3_256_shake_output` after the shared `sha3_256_init/_update`** (`sha3_256_shake` since Nettle 3.6, `sha3_256_shake_output` since 3.10; 3.5.1 / 3.6 / 3.9.1 headers checked) | Nettle 4: `sha3_init` and `struct sha3_ctx` shared by every size | none | `sha3_256_digest` = SHA3-256 |
| libgcrypt | `GCRY_MD_SHAKE128` (316) / `GCRY_MD_SHAKE256` (317); `gcry_md_map_name("SHAKE128"|"shake128"|OID)` (no dash) | `gcry_md_write`, `gcry_md_read` | `GCRY_MD_CSHAKE128` (329) / `GCRY_MD_CSHAKE256` (330), 1.11.0+, `GCRYCTL_MD_CUSTOMIZE` | `GCRY_MAC_*KMAC*` (none in 1.12.2 header) |
| wolfSSL | `wc_InitShake<n>`, `wc_Shake<n>_Update/_Final/_Absorb/_SqueezeBlocks/_Free/_Reset/_Copy`, `wc_Shake<n>Hash[_ex]`, `WC_HASH_TYPE_SHAKE<n>`, `WC_SHAKE<n>`, old-name macro `SHAKE<n>`; compat `EVP_shake<n>`, `NID_shake<n>`, `SN_shake<n>` | `wc_Shake` = `wc_Sha3` typedef | `wc_InitCshake<n>`, `wc_Cshake<n>_*`, `wc_Cshake<n>` (5.9.4+) | `wc_InitKmac<n>`, `wc_Kmac<n>*` |
| Mbed TLS | TF-PSA-Crypto 1.1+: `PSA_ALG_SHAKE128` (`0x0d000100`) / `PSA_ALG_SHAKE256` (`0x0d000200`) at arg 1 of `psa_xof_setup` | `psa_xof_update/_output/_abort/_set_context` | - | **`PSA_ALG_SHAKE256_512`** (`0x02000015`, a fixed 64-byte *hash* alg, Mbed TLS 3.x and TF-PSA; used for Ed448 prehash) - it IS SHAKE256 output, label it SHAKE256 |
| Windows CNG | `BCRYPT_SHAKE128_ALGORITHM` = `L"SHAKE128"` / `BCRYPT_SHAKE256_ALGORITHM` (prerelease per Microsoft Learn) | - | `BCRYPT_CSHAKE<n>_ALGORITHM` = `L"CSHAKE<n>"`, `BCRYPT_CSHAKE<n>_ALG_HANDLE` (0x411 / 0x421), Windows 11 24H2 | `BCRYPT_KMAC<n>_ALGORITHM`, `BCRYPT_KMAC<n>_ALG_HANDLE` (0x431 / 0x441) |
| Boost.Hash2 (1.88+) | `boost::hash2::shake_128` / `shake_256` (`boost/hash2/sha3`; `result()` returns one rate-sized block per call: 168 / 136 bytes) | - | - | `sha3_*`, `keccak_*`, `hmac_sha3_*` |

Family-wide detection rules:
- **The size is always in the symbol / enum / string** - nothing defaults to SHAKE128 except tiny_sha3's `sha3_init(c, 16)`
  (needs the `shake_xof` finish) and Botan 2's bare `"SHAKE-128"` (128 output bits, still SHAKE128). Never infer a size
  from family-wide names (`CryptoPP::SHAKE`, `keccak_state`, `Keccak_HashInstance`, `sha3_ctx_t`, `wc_Shake`,
  `Botan::XOF`).
- **XOF plumbing is generic**: do not match `EVP_DigestFinalXOF`, `EVP_DigestSqueeze`, `EVP_MD_xof`, `xoflen`,
  `Keccak_HashSqueeze`, `shake_out`, `psa_xof_output`, `XOF::output` on their own.
- **OpenSSL 3.x refuses SHAKE outside plain digesting** (verified on 3.5.2 for both sizes): `HMAC(EVP_shake128(), ...)`,
  `EVP_Q_mac(.., "HMAC", .., "SHAKE128", ..)`, HKDF with `"SHAKE128"`, `PKCS5_PBKDF2_HMAC(.., EVP_shake128(), ..)`,
  `EVP_DigestSignInit(.., EVP_shake128(), .., rsa|ec key)` all fail. There is no RFC 8702 `id-RSASSA-PSS-SHAKE*` /
  `id-ecdsa-with-shake*` OID in OpenSSL's `obj_mac.h`. So no `mac`/KDF/signature property is needed; matching the
  getter/name anywhere is enough (a SHAKE getter inside `HMAC(...)` is still reported - it is SHAKE in the code, even if
  it fails at runtime).
- **Since OpenSSL 3.4 SHAKE has no default output length**: `EVP_Digest(.., EVP_shake128(), ..)`,
  `EVP_Q_digest(.., "SHAKE128", ..)` and `EVP_DigestFinal_ex` without `xoflen` return 0 (verified, 3.5.2). Before 3.4 the
  default was 16 / 32 bytes (`EVP_MD_get_size` still reports 16 / 32). Still SHAKE uses.
- **Identifier collision `SHAKE128` / `SHAKE256`**: Crypto++ class, XKCP C function, wolfSSL old-name macro
  (`#define SHAKE128 WC_SHAKE128`, hash-type enum). All mean SHAKE128 - a name-only match is correct.
- **Regex shapes** (anchored like every existing config): OpenSSL names `(?i)^(C?SHAKE-?<n>)$` + OID
  `^(2\.16\.840\.1\.101\.3\.4\.2\.<11|12>)$`; Botan `^(SHAKE-<n>)(?:\(\d+\)|-XOF)?$`; libgcrypt
  `(?i)^(C?SHAKE<n>)$`; Windows `^L"(C?SHAKE<n>)"$`. None of them matches `KECCAK-KMAC-<n>`, `KMAC-<n>`,
  `TURBOSHAKE-<n>`, `SLH-DSA-SHAKE-<n>s`, `SHAKE-256` when looking for 128, or `SHAKE_<n>`.
- **Identifier shapes**: `^EVP_(shake<n>)$`, `^(?:SN|LN|NID)_(shake<n>)$`, `^(?:\w+::)*(SHAKE<n>|SHAKE_Final<<n>>)$`,
  `^(?:GCRY_MD_C?|WC_HASH_TYPE_|WC_|PSA_ALG_)(SHAKE<n>)$` (excludes `PSA_ALG_SHAKE256_512` only if anchored at `$` -
  handle that one explicitly for SHAKE256), `^BCRYPT_(C?SHAKE<n>)_ALG(?:ORITHM|_HANDLE)$`, function families anchored at
  `^` (`^shake<n>(_|$)`, `^OQS_SHA3_shake<n>`, `^sha3_128_`, `^wc_(Init)?C?[Ss]hake<n>`, `^c?SHAKE<n>(_|$)`,
  `^Keccak_HashInitialize_SHAKE<n>$`). The `^` anchor is what keeps `kyber_shake128_absorb`,
  `dilithium_shake128_stream_init`, `TurboSHAKE128_Initialize`, `KMAC128` out.

## Per-library detection facts

### OpenSSL 3.x (and BoringSSL / AWS-LC)

Samples: `openssl/shake128_evp.cpp`, `openssl/shake128_boringssl_awslc.cpp`, `openssl/not_shake128.cpp`.

Includes: `openssl/evp` (getter, EVP_MD_fetch, EVP_get_digestby*), `openssl/obj_mac` / `openssl/objects` (SN/LN/NID),
`openssl/core_names` / `openssl/params` (xoflen param), `openssl/bio`. BoringSSL/AWS-LC: `openssl/digest`,
`openssl/nid`. All symbols are global C functions/macros; gate on any `openssl/*` include. SHAKE128 is in the default
**and FIPS** providers. **No low-level API** (`openssl/sha.h` has nothing for SHA-3/SHAKE).

Named by symbol:

| Symbol | Header | Notes |
|---|---|---|
| `EVP_shake128()` | `openssl/evp` (BoringSSL/AWS-LC `openssl/digest`; wolfSSL compat `wolfssl/openssl/evp`) | The getter; appears in `EVP_DigestInit[_ex|_ex2]`, `EVP_Digest`, `BIO_set_md`, and as a function pointer (`XofGetter g = &EVP_shake128;`) |
| `NID_shake128` (1100; AWS-LC 979), `SN_shake128` `"SHAKE128"`, `LN_shake128` `"shake128"` | `openssl/obj_mac` | args of `EVP_get_digestbynid` / `EVP_get_digestbyname` / `EVP_MD_fetch`. BoringSSL main has none of them |

Named by string (verified at runtime against libcrypto 3.5.2, probe in the session scratchpad):
- `EVP_MD_fetch(libctx, name, propq)` (name = arg 1) accepts `SHAKE128`, `shake128`, `Shake128`, `SHAKE-128`,
  `shake-128` (case-insensitive, canonical name `SHAKE-128`), OID `2.16.840.1.101.3.4.2.11`. Rejects `SHAKE_128`,
  `shake_128`, `SHAKE128-256`, `SHAKE-128(256)`, `SHAKE`, `id-shake128`.
- `EVP_get_digestbyname(name)` (arg 0): the same accepted set.
- `EVP_get_digestbynid(NID_shake128)`.
- `EVP_Q_digest(libctx, "SHAKE128", propq, ...)` (arg 1) - fails at runtime on 3.4+ (no default length), still a use.
- cSHAKE128, **OpenSSL 4.0+ only** (`PROV_NAMES_CSHAKE_128 "CSHAKE-128:CSHAKE128"`, `EVP_MD-SHAKE.pod` "CSHAKE-128 and
  CSHAKE-256 were added in OpenSSL 4.0"): `EVP_MD_fetch(.., "CSHAKE-128" | "CSHAKE128", ..)` with params
  `OSSL_DIGEST_PARAM_FUNCTION_NAME` (`"function-name"`: `""`, `"TupleHash"`, `"ParallelHash"`, `"KMAC"`) and
  `OSSL_DIGEST_PARAM_CUSTOMIZATION` (`"customization"`); default output 32 bytes. No getter, NID or SN. Not in 3.x
  (fetch returns NULL on 3.5.2).
- Not SHAKE128: `"KECCAK-KMAC-128"` / `"KECCAK-KMAC128"` (KMAC's Keccak, in 4.0 also `"CSHAKE-KECCAK-128"`), MAC
  `"KMAC-128"` / `"KMAC128"` / `OSSL_MAC_NAME_KMAC128` (EVP_MAC_fetch), `"TURBOSHAKE-128"` (master after 4.1.1 only).

Plumbing to ignore: `EVP_DigestFinalXOF(ctx, out, len)` (1.1.1+), `EVP_DigestSqueeze(ctx, out, len)` (3.3+; multiple
calls), `OSSL_PARAM_construct_size_t(OSSL_DIGEST_PARAM_XOFLEN, &len)` before `EVP_DigestFinal_ex`. Output length lives
in the `len` argument of those calls or in the `xoflen` param - not needed by LIM.

C++ shapes in the samples: `auto md = EVP_shake128();`, function pointer, `std::unique_ptr<EVP_MD, Deleter>` around
`EVP_MD_fetch(nullptr, kShakeName, nullptr)` with `constexpr const char *kShakeName = "SHAKE-128";`,
`bssl::ScopedEVP_MD_CTX`.

BoringSSL main: `EVP_shake128/256()` (digest.h comment "WARNING: SHAKE is slow. Prefer SHA-2, or TurboSHAKE"),
`EVP_DigestSqueeze`, `EVP_DigestFinalXOF`; **`EVP_turboshake128/256()`** (RFC 9861) right next to them - a negative.
AWS-LC: `EVP_shake128/256`, `NID_shake128` = 979. LibreSSL: no SHAKE.

### Crypto++ 8.1+ (checked 8.9.0)

Samples: `cryptopp/shake128_cryptopp.cpp`, `cryptopp/not_shake128.cpp`.

Include `cryptopp/shake` (Debian/Ubuntu `crypto++/shake`); `cryptopp/hashfwd` forward-declares `SHAKE128`.
`class SHAKE128 : public SHAKE_Final<128>` (`\since Crypto++ 8.1`), `StaticAlgorithmName()` = `"SHAKE-128"`,
`DIGESTSIZE` = 32, `BLOCKSIZE` = 168; ctors `SHAKE128()` and `SHAKE128(unsigned int outputSize)` (bytes). Output
length: ctor argument, or the size argument of `TruncatedFinal`. Signal = the type, in every position: local/member,
temporary in `HashFilter(shake, ...)`, `std::make_unique<CryptoPP::SHAKE128>()` returned as `HashTransformation`,
`using XofHasher = CryptoPP::SHAKE128;`, template argument of a user template, and the template itself
`CryptoPP::SHAKE_Final<128>`. `using namespace CryptoPP;` makes the bare name `SHAKE128` (collides with XKCP / wolfSSL -
all SHAKE128). No cSHAKE, KMAC or TurboSHAKE in Crypto++. Not uses: `SHAKE128::DIGESTSIZE` / `::BLOCKSIZE`, the
abstract `CryptoPP::SHAKE` base.

### Botan 3 (and Botan 2, FFI)

Samples: `botan/shake128_botan3.cpp`, `botan/shake128_botan2_legacy.cpp`, `botan/shake128_botan_ffi.cpp`,
`botan/not_shake128.cpp`.

Includes: `botan/hash`, `botan/xof` (3.2+), `botan/stream_cipher`, `botan/ffi`; Botan 2 also `botan/shake`,
`botan/shake_cipher`. All in namespace `Botan`. Spec strings are exact and case-sensitive:

| Factory | Botan 3 | Botan 2.19 |
|---|---|---|
| `HashFunction::create[_or_throw]` (arg 0) | `"SHAKE-128(<bits>)"` only - master `req.match("SHAKE-128({bits:int})")`, 3.0-3.6 `algo_name() == "SHAKE-128" && arg_count() == 1`; **bare `"SHAKE-128"` returns nullptr** | `"SHAKE-128"` (= 128 output bits, `arg_as_integer(0, 128)`) or `"SHAKE-128(<bits>)"` |
| `XOF::create[_or_throw]` (arg 0) | exactly `"SHAKE-128"` (master `xof.cpp`) | - (no XOF class) |
| `StreamCipher::create[_or_throw]` (arg 0) | `"SHAKE-128"` or `"SHAKE-128-XOF"` (module `shake_cipher`, lifecycle Deprecated) | same |
| FFI | `botan_hash_init(&h, "SHAKE-128(256)", 0)` (arg 1); `botan_xof_init(&x, "SHAKE-128", 0)` (arg 1, FFI 3.11+) | `botan_hash_init` |
| Classes | `SHAKE_128`, `SHAKE_128_XOF`, `SHAKE_128_Cipher` are **internal** (`botan/internal/...`, modules have no `<header:public>`) | public `Botan::SHAKE_128(size_t output_bits)`, `Botan::SHAKE_128_Cipher` |

Output length: `(<bits>)` argument, `SHAKE_128` ctor bits, or the XOF `output(n)` size. Botan exposes no cSHAKE publicly
(module `cshake_xof` is `type -> "Internal"`, used by KMAC). Traps: `"KMAC-128(<bits>)"` (MessageAuthenticationCode),
`"Ascon-XOF128"`, `"SHAKE128(256)"` (no dash - rejected), `"SLH-DSA-SHAKE-128s"`, `"SphincsPlus-shake-128s-r3.1"`,
`"FrodoKEM-640-SHAKE"`, `xof.name() == "SHAKE-128"` (comparison).

### PQC fips202 code: PQClean, pq-crystals reference, liboqs

Samples: `pqc_fips202/pqclean/use_shake128.cpp`, `pqc_fips202/kyber_ref/use_shake128.cpp`,
`pqc_fips202/kyber_ref/not_shake128.cpp`, `pqc_fips202/liboqs/use_shake128.cpp` (headers copied verbatim next to the
PQClean / Kyber samples).

- **PQClean** `common/fips202.h` (include path is whatever the project vendors, usually `fips202`):
  `shake128(out, outlen, in, inlen)`; `shake128_absorb(shake128ctx*, in, inlen)`, `shake128_squeezeblocks(out,
  nblocks, shake128ctx*)`, `shake128_ctx_clone`, `shake128_ctx_release`; `shake128_inc_init`, `_inc_absorb`,
  `_inc_finalize`, `_inc_squeeze`, `_inc_ctx_clone`, `_inc_ctx_release` (`shake128incctx`). `SHAKE128_RATE` = 168.
- **pq-crystals ref** (`kyber/ref/fips202.h`, same in `dilithium/ref`): `shake128_init`, `shake128_absorb`,
  `shake128_finalize`, `shake128_squeeze`, `shake128_absorb_once`, `shake128_squeezeblocks`, `shake128` on
  `keccak_state` (shared with SHAKE256). Each is `#define`d to `FIPS202_NAMESPACE(name)` =
  `pqcrystals_kyber_fips202_ref_<name>` - source uses the short name; the long form may also be written out.
- **liboqs** (`oqs/sha3`, `oqs/sha3x4`; NOT included by `oqs/oqs.h`, which only pulls `sha3_ops.h`):
  `OQS_SHA3_shake128`, `OQS_SHA3_shake128_inc_init/_absorb/_finalize/_squeeze/_ctx_release/_ctx_clone/_ctx_reset`
  (`OQS_SHA3_shake128_inc_ctx`), `OQS_SHA3_shake128_x4`, `OQS_SHA3_shake128_x4_inc_*`. `OQS_SHA3_callbacks` members
  (`SHA3_shake128`, ...) are an implementation-override table, not a use.

**Decision on SHAKE inside ML-KEM / ML-DSA code.** No other-language config ever sees library internals, and the
ML-KEM/ML-DSA/SLH-DSA research labels the scheme APIs with their own labels. Recommended for C++:
- Do label direct `shake128*` / `OQS_SHA3_shake128*` calls - they are real SHAKE128 computations, even inside a vendored
  scheme (e.g. `symmetric-shake.c`'s `kyber_shake128_absorb` body calls `shake128_absorb_once`).
- Do NOT label scheme-level wrappers or macros whose names merely contain `shake128` (`kyber_shake128_absorb`,
  `xof_absorb`, `xof_squeezeblocks` in Kyber's `symmetric.h`; Dilithium `dilithium_shake128_stream_init`,
  `stream128_init`) and never expand macros to find SHAKE (`xof_squeezeblocks` expands to `shake128_squeezeblocks`).
- Never label scheme APIs (`OQS_KEM_new(OQS_KEM_alg_ml_kem_768)`, `EVP_PKEY_CTX_new_from_name(.., "ML-KEM-768", ..)`,
  `PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair`) as SHAKE128.
- If vendored PQC trees turn out noisy, an optional path filter (`/(kyber|dilithium|ml-?kem|ml-?dsa|sphincs|slh-?dsa|
  frodo|falcon|pqclean)/`) is the cheapest suppression; not recommended by default.

### Standalone: XKCP and tiny_sha3

Samples: `standalone/xkcp/{use_shake128,not_shake128}.cpp`, `standalone/tiny_sha3/{use_shake128,not_shake128}.cpp`.
Headers are declaration-only copies of the upstream public headers (XKCP trimmed; tiny_sha3 verbatim).

| Implementation | Include (as LIM sees it) | SHAKE128 symbols | Shared / trap symbols |
|---|---|---|---|
| XKCP (CC0) | `SimpleFIPS202`, `KeccakHash`, `SP800-185` (often under `XKCP/...`, `libkeccak`) | `SHAKE128(out, outLen, in, inLen)`; macro `Keccak_HashInitialize_SHAKE128(&h)`; raw `Keccak_HashInitialize(&h, 1344, 256, 0, 0x1F)` (args 1, 2, 4); `cSHAKE128`, `cSHAKE128_Initialize/_Update/_Final/_Squeeze` (cSHAKE, lengths in bits) | `Keccak_HashUpdate/Final/Squeeze`, `Keccak_HashInstance` shared; raw init suffix `0x01` = Keccak; rate 1088 = SHAKE256/SHA3-256; `KMAC128*`, `TupleHash128*`, `ParallelHash128*`, `TurboSHAKE128_Initialize`, `TurboSHAKE(256, ...)`, `KT128`, `KangarooTwelve(128, ...)` |
| mjosaarinen/tiny_sha3 (MIT) | `sha3` | `shake128_init(c)` macro (= `sha3_init(c, 16)`) or `sha3_init(c, 16)`, **plus `shake_xof` in the same function** | `shake_update` = `sha3_update`; `sha3_init(c, 16)` + `sha3_final` / `sha3(.., 16)` = non-standard "SHA3-128" (no label); `shake256_init` = `sha3_init(c, 32)` (SHAKE256 with `shake_xof`, SHA3-256 with `sha3_final`) |

Bitcoin Core, SHA3IUF and stbrumme have no SHAKE.

### Nettle 3.10+ (checked 4.0 and 3.10)

Samples: `nettle/shake128_nettle.cpp`, `nettle/not_shake128.cpp`. Include `nettle/sha3`. `sha3_128_init`,
`sha3_128_update`, `sha3_128_shake` (final), `sha3_128_shake_output` (incremental); `struct sha3_128_ctx`,
`SHA3_128_BLOCK_SIZE` 168. Nettle 3.10 declares them as functions on `struct sha3_128_ctx`; Nettle 4.0 makes
`sha3_128_ctx` a macro for `sha3_ctx` and `sha3_128_init` a macro for the shared `sha3_init`. There is no SHA3-128, so
every `sha3_128_*` call is SHAKE128 (runtime check: `"abc"` -> `5881092d...` = OpenSSL `EVP_shake128` output). Nettle
< 3.10 has no SHAKE128 (3.9.1 `sha3.h` checked). No cSHAKE / KMAC.

### libgcrypt (checked 1.12.2)

Samples: `libgcrypt/shake128_gcrypt.cpp`, `libgcrypt/not_shake128.cpp`. Include `gcrypt`. `GCRY_MD_SHAKE128` (316,
since 1.7.0) at arg 1 of `gcry_md_open`, arg 1 of `gcry_md_extract`, arg 0 of `gcry_md_hash_buffer` /
`gcry_md_hash_buffers` / `gcry_md_hash_buffers_ext` (1.11+, output length = arg 3); `gcry_md_map_name` arg 0
`"SHAKE128"` / `"shake128"` / OID (verified; `"SHAKE-128"`, `"shake_128"` return 0). cSHAKE128: `GCRY_MD_CSHAKE128`
(329, 1.11.0+) with `gcry_md_ctl(h, GCRYCTL_MD_CUSTOMIZE, &struct gcry_cshake_customization, ..)` (verified at
runtime). libgcrypt 1.11 also added "SHAKE as MGF in RSA" (s-expression flags; not checked, rare). Not uses:
`gcry_md_get_algo_dlen(GCRY_MD_SHAKE128)` (returns 32), `gcry_md_algo_name(...)`.

### wolfSSL (checked master 0829c74)

Samples: `wolfssl/shake128_wolfssl.cpp`, `wolfssl/not_shake128.cpp`. Includes `wolfssl/wolfcrypt/sha3`,
`wolfssl/wolfcrypt/hash`, `wolfssl/openssl/evp`, `wolfssl/options`. Requires `WOLFSSL_SHAKE128`. Symbols listed in the
family table: `wc_InitShake128`, `wc_Shake128_Update/_Final/_Absorb/_SqueezeBlocks/_Free/_Reset/_Copy`,
`wc_Shake128Hash[_ex]`, `WC_HASH_TYPE_SHAKE128` (arg 0 of `wc_Hash` / `wc_HashInit`; `wc_Hash` handles it, default
output 32 bytes), `WC_SHAKE128`, old-name `SHAKE128`; cSHAKE128 since 5.9.4 (`wc_InitCshake128(cshake, name, nameLen,
custom, customLen, heap, devId)`, `wc_Cshake128_Update/_Final/_Copy/_Free`, one-shot `wc_Cshake128`); compat
`EVP_shake128` (= `wolfSSL_EVP_shake128`), `NID_shake128` 1100, `SN_shake128` `"SHAKE128"` (`wolfSSL_EVP_get_digestbyname`
compares against `WC_SN_shake128`). Traps: `wc_InitKmac128`, `wc_Kmac128*` (KMAC, 5.9.4+), `wc_*Shake256*`.

### Other implementations (facts only)

- **Mbed TLS / TF-PSA-Crypto** (`psa/crypto`; TF-PSA-Crypto main and v1.1.0-v1.3.0 `crypto_values.h`, ChangeLog
  "Implement SHAKE (PSA_ALG_SHAKE128, PSA_ALG_SHAKE256)" in 1.1.0; not in v1.0.0 nor Mbed TLS 3.6.8): `PSA_ALG_SHAKE128`
  (`0x0d000100`, category `PSA_ALG_CATEGORY_XOF`) at arg 1 of `psa_xof_setup(&op, alg)`, then `psa_xof_update` /
  `psa_xof_output` / `psa_xof_abort` (`psa_xof_operation_t`, `PSA_XOF_OPERATION_INIT`). Mbed TLS 3.6 LTS `mbedtls/sha3.h`
  has no SHAKE. Trap: `PSA_ALG_SHAKE256_512` (SHAKE256).
- **Windows CNG** (`bcrypt`; Microsoft Learn "CNG Algorithm Identifiers" / "CNG Algorithm Pseudo-handles", mingw-w64
  master `bcrypt.h`): `BCRYPT_SHAKE128_ALGORITHM` = `L"SHAKE128"` ("part of a prerelease product"; at arg 1 of
  `BCryptOpenAlgorithmProvider`; not in mingw-w64), `BCRYPT_CSHAKE128_ALGORITHM` = `L"CSHAKE128"` (Windows 11 24H2),
  pseudo-handle `BCRYPT_CSHAKE128_ALG_HANDLE` (0x411, arg 0 of `BCryptHash` / `BCryptCreateHash`; in mingw-w64). There is
  no `BCRYPT_SHAKE128_ALG_HANDLE`. Traps: `BCRYPT_KMAC128_ALGORITHM` / `_ALG_HANDLE` (0x431).
- **Boost.Hash2** (`boost/hash2/sha3`, Boost 1.88+): `boost::hash2::shake_128` (ctors: default, `uint64_t seed`,
  `(p, n)` key); `result_type` = `digest<168>`, `result()` may be called repeatedly for more output. Traps `shake_256`,
  `sha3_*`, `keccak_*`.

## False-positive traps

- **SHAKE256 / cSHAKE256** everywhere: `EVP_shake256`, `"SHAKE-256"`, `NID_shake256`, `CryptoPP::SHAKE256`,
  `SHAKE_Final<256>`, `"SHAKE-256(512)"`, `shake256*`, `OQS_SHA3_shake256*`, `SHAKE256(...)`,
  `Keccak_HashInitialize_SHAKE256`, `cSHAKE256`, `shake256_init`, `sha3_256_shake`, `GCRY_MD_SHAKE256`,
  `wc_InitShake256`, `PSA_ALG_SHAKE256[_512]`, `BCRYPT_CSHAKE256_*`, `boost::hash2::shake_256`.
- **KMAC128 (MAC on cSHAKE128) and its Keccak core**: OpenSSL `EVP_MAC_fetch(.., "KMAC-128"|"KMAC128"|OSSL_MAC_NAME_KMAC128)`,
  `EVP_MD_fetch(.., "KECCAK-KMAC-128"|"CSHAKE-KECCAK-128")`, `NID_kmac128`; Botan `"KMAC-128(<bits>)"`; XKCP `KMAC128*`;
  wolfSSL `wc_*Kmac128*`; CNG `BCRYPT_KMAC128_*`. No LIM label.
- **TurboSHAKE128 / KangarooTwelve (RFC 9861)**: BoringSSL `EVP_turboshake128`, OpenSSL master `"TURBOSHAKE-128"`,
  XKCP `TurboSHAKE128_Initialize`, `TurboSHAKE(256, ...)`, `KT128`, `KangarooTwelve(128, ...)`. Different permutation
  rounds and outputs; no label. An unanchored `SHAKE128` regex would catch `TurboSHAKE128` - anchor it.
- **SHA-3 / Keccak**: `EVP_sha3_256`, `CryptoPP::SHA3_256`, `"SHA-3(256)"`, tiny_sha3 `sha3_init(c, 16|32)` +
  `sha3_final`, `Keccak_HashInitialize(.., 0x01)` / `(.., 0x06)`, `Keccak_256`, `"Keccak-1600(256)"`.
- **PQC parameter sets and scheme internals**: `"SLH-DSA-SHAKE-128s|f"`, `EVP_PKEY_SLH_DSA_SHAKE_128S`,
  `NID_SLH_DSA_SHAKE_128s_WITH_SHAKE128` / `"SLH-DSA-SHAKE-128s-WITH-SHAKE128"` (HashSLH-DSA OID - SLH-DSA label),
  `"SphincsPlus-shake-128s-r3.1"`, `"FrodoKEM-640-SHAKE"`, `"ML-KEM-768"`, `"ML-DSA-65"`, `OQS_KEM_alg_ml_kem_768`;
  wrappers `kyber_shake128_absorb`, `xof_absorb`, `xof_squeezeblocks`, `dilithium_shake128_stream_init`,
  `stream128_init`; Rust-style names like `sphincsshake128fsimple`.
- **Generic XOF plumbing**: `EVP_DigestFinalXOF`, `EVP_DigestSqueeze`, `EVP_MD_xof`, `EVP_MD_FLAG_XOF`, `xoflen`,
  `Keccak_HashSqueeze`, `shake_out`, `shake_update`, `psa_xof_output`, `Botan::XOF::output`, `gcry_md_extract` without a
  SHAKE constant.
- **Not a use**: comparisons (`EVP_MD_is_a(md, "SHAKE128")`, `EVP_MD_get_type(md) == NID_shake128`,
  `xof.name() == "SHAKE-128"`), size constants/queries (`SHAKE128_RATE`, `OQS_SHA3_SHAKE128_RATE`,
  `CryptoPP::SHAKE128::DIGESTSIZE`, `SHA3_128_BLOCK_SIZE`, `WC_SHA3_128_BLOCK_SIZE`, `gcry_md_get_algo_dlen`),
  `gcry_md_algo_name`, `OQS_SHA3_callbacks` members, build macros (`WOLFSSL_SHAKE128`, `WOLFSSL_CSHAKE`, `BOTAN_HAS_SHAKE`, `BOTAN_HAS_SHAKE_XOF`).
- **Rejected strings that look right**: OpenSSL `"SHAKE_128"`, `"SHAKE128-256"`, `"SHAKE-128(256)"`, `"SHAKE"`; Botan 3
  `"SHAKE-128"` in `HashFunction::create` (nullptr), `"SHAKE128"` anywhere in Botan; libgcrypt `"SHAKE-128"`.
- **User identifiers**: `std::string shake128;`, JSON/multihash names `"shake128"`, user enums `HashKind::Shake128`,
  user wrappers named `shake128(...)` with no fips202-style include (they usually wrap one of the libraries above).

## Suggested detection rules (LIM terms; suggestion, not a config)

As for SHA3-256, C++ needs method/function-name matching, identifier-reference matching (getters as function pointers,
enum constants as arguments, type names as template arguments) and ideally light constant propagation. All rules:
`"algorithm": "SHAKE128"`, no properties.

- **OpenSSL** (gate: any `openssl/*` include; also `wolfssl/openssl/*`)
  - `Methods` (no Class): `EVP_shake128` (also as a bare identifier / `&EVP_shake128`).
  - `MethodsWithArguments`, `ArgumentParsing: Regexp`, pattern `(?i)^(C?SHAKE-?128)$` plus OID
    `^(2\.16\.840\.1\.101\.3\.4\.2\.11)$`: arg 1 of `EVP_MD_fetch`, `EVP_Q_digest`; arg 0 of `EVP_get_digestbyname`.
    Identifiers `^(?:SN|LN)_(shake128)$` in the same positions, `^NID_(shake128)$` as arg 0 of `EVP_get_digestbynid`.
  - Never: `EVP_shake256`, `"KECCAK-KMAC-128"`, `"KMAC-128"`, `"TURBOSHAKE-128"`, `EVP_turboshake128`,
    `EVP_DigestFinalXOF`, `EVP_DigestSqueeze`.
- **Crypto++** (gate `cryptopp/*` or `crypto++/*`): type reference `CryptoPP::SHAKE128` / bare `SHAKE128` and
  `SHAKE_Final<128>` as declared type, `make_unique`/`new` argument, `using` target, template argument. Exclude
  `::DIGESTSIZE` / `::BLOCKSIZE`. Never `SHAKE`, `SHAKE256`, `SHAKE_Final<256>`.
- **Botan** (gate `botan/*`): pattern `^(SHAKE-128)(?:\(\d+\)|-XOF)?$` at arg 0 of `HashFunction::create[_or_throw]`,
  `XOF::create[_or_throw]`, `StreamCipher::create[_or_throw]`, arg 1 of `botan_hash_init` / `botan_xof_init`. Accepting
  bare `"SHAKE-128"` in `HashFunction::create` is right for Botan 2 and harmless for Botan 3 (it returns nullptr there);
  `not_shake128.cpp` marks it NOT detected for Botan 3 - either outcome is acceptable, prefer the simpler single
  pattern. Botan 2 types `Botan::SHAKE_128`, `Botan::SHAKE_128_Cipher`.
- **PQC fips202 / liboqs**: function names `^shake128$`, `^shake128_(init|absorb|absorb_once|finalize|squeeze|
  squeezeblocks|inc_init|inc_absorb|inc_finalize|inc_squeeze)$`, `^pqcrystals_\w+_fips202_\w+_shake128_\w+$` (gate: an
  include whose last segment is `fips202`); `^OQS_SHA3_shake128(?:_x4)?(?:_inc_(init|absorb|finalize|squeeze))?$`
  (gate `oqs/sha3`, `oqs/sha3x4` or `oqs/oqs`). Do not match `*_ctx_release`/`_clone` alone (optional), wrappers that
  do not start with `shake128`, or macros (`xof_absorb`).
- **XKCP**: `SimpleFIPS202` include: `SHAKE128`; `KeccakHash` include: macro `Keccak_HashInitialize_SHAKE128`, or
  `Keccak_HashInitialize` with args `1344, 256, *, 0x1F`; `SP800-185` include: `cSHAKE128`, `cSHAKE128_Initialize`.
  Never `KMAC128*`, `TurboSHAKE*`, `KT128`, `KangarooTwelve`.
- **tiny_sha3** (`sha3` include): `shake128_init`, or `sha3_init` with arg 1 `^16$` - only when the same function calls
  `shake_xof`. (Same include name as SHA3IUF / stbrumme, which have no `shake_xof`.)
- **Nettle** (`nettle/sha3`): `sha3_128_init`, `sha3_128_update`, `sha3_128_shake`, `sha3_128_shake_output`.
- **libgcrypt** (`gcrypt`): identifier `^GCRY_MD_C?SHAKE128$` as argument of `gcry_md_open` (arg 1), `gcry_md_extract`
  (arg 1), `gcry_md_hash_buffer[s][_ext]` (arg 0); `gcry_md_map_name` arg 0 with `(?i)^(C?SHAKE128)$` or the OID.
- **wolfSSL** (`wolfssl/*`): functions `^wc_(InitShake128|Shake128_(Update|Final|Absorb|SqueezeBlocks)|Shake128Hash(_ex)?|
  InitCshake128|Cshake128(_Update|_Final)?)$`; identifiers `WC_HASH_TYPE_SHAKE128` / `WC_SHAKE128` as arg 0 of
  `wc_Hash` / `wc_HashInit`; compat as OpenSSL.
- **Mbed TLS PSA**: `PSA_ALG_SHAKE128` at arg 1 of `psa_xof_setup` (gate `psa/crypto`).
- **Windows CNG**: `BCRYPT_SHAKE128_ALGORITHM`, `BCRYPT_CSHAKE128_ALGORITHM`, `L"SHAKE128"`, `L"CSHAKE128"` at arg 1 of
  `BCryptOpenAlgorithmProvider`; `BCRYPT_CSHAKE128_ALG_HANDLE` at arg 0 of `BCryptHash` / `BCryptCreateHash`.
- **Boost.Hash2**: type `boost::hash2::shake_128`.

## Compile checks

| Sample | Checked how |
|---|---|
| `openssl/shake128_evp.cpp`, `openssl/not_shake128.cpp` | `c++ -std=c++20 -fsyntax-only -Wall` against Homebrew OpenSSL 3.5.2: clean. Accepted/rejected names, `SHAKE128("abc", 32)` = `5881092d...`, `EVP_DigestSqueeze` = `EVP_DigestFinalXOF` output, EVP_Digest / EVP_Q_digest / DigestFinal_ex without xoflen failing, HMAC / HKDF / PBKDF2 / RSA & EC DigestSignInit failing, KMAC-128 working, cSHAKE/TurboSHAKE names absent - all verified by a runtime probe against libcrypto 3.5.2. cSHAKE names checked against OpenSSL 4.0.0 / 4.1.0 / master `names.h` and `EVP_MD-SHAKE.pod` (not run) |
| `openssl/shake128_boringssl_awslc.cpp` | same flags against BoringSSL main `include/` (f24cd3c) and AWS-LC main `include/` (90c8f07): clean |
| `cryptopp/*.cpp` | against Crypto++ 8.9.0 headers: clean |
| `botan/shake128_botan3.cpp`, `shake128_botan_ffi.cpp`, `not_shake128.cpp` | against Botan 3.14 headers: clean. Spec strings checked against master `hash.cpp` / `xof.cpp` / `stream_cipher.cpp` / `mac.cpp`, 3.0.0 and 3.6 `hash.cpp` (not run) |
| `botan/shake128_botan2_legacy.cpp` | `-std=c++17` against Botan 2.19 headers: clean; specs checked against 2.19.5 `hash.cpp` / `stream_cipher.cpp` (not run) |
| `pqc_fips202/pqclean/*.cpp`, `pqc_fips202/kyber_ref/*.cpp` | against the upstream headers copied next to them (verbatim): clean |
| `pqc_fips202/liboqs/use_shake128.cpp` | against liboqs 0.15.0 installed headers: clean |
| `standalone/xkcp/*.cpp`, `standalone/tiny_sha3/*.cpp` | against the header copies next to them (tiny_sha3 verbatim; XKCP trimmed to declarations with stand-in sponge structs): clean |
| `nettle/*.cpp` | against local Nettle 4.0 headers: clean; `shake128_nettle.cpp` also against the Nettle 3.10 `sha3.h`; runtime output matched OpenSSL |
| `libgcrypt/*.cpp` | against local libgcrypt 1.12.2: clean; `map_name` spellings, extract / hash_buffer / hash_buffers_ext / cSHAKE128 verified at runtime |
| `wolfssl/*.cpp` | against wolfSSL master 0829c74 headers with a stub `wolfssl/options.h` (`WOLFSSL_SHA3`, `WOLFSSL_SHAKE128/256`, `WOLFSSL_CSHAKE`, `WOLFSSL_KMAC`, `OPENSSL_EXTRA`): no errors (only wolfSSL's own "no configuration" / "harden" `#warning`s) |

Header copies used for checking (other than those inside the sample directories) live only in the session scratchpad;
nothing was installed. The `CMakeLists.txt` files were not exercised. Mbed TLS / TF-PSA-Crypto, Windows CNG and
Boost.Hash2 facts were checked against headers/docs only (no samples).

## Sources

- OpenSSL: local `/opt/homebrew/opt/openssl@3/include/openssl/{evp,obj_mac,core_names}.h` (3.5.2), man page
  `EVP_MD-SHAKE(7)` (3.5.2), runtime probe; https://github.com/openssl/openssl/blob/openssl-4.0.0/doc/man7/EVP_MD-SHAKE.pod,
  `providers/implementations/include/prov/names.h` at `openssl-3.6.0`, `openssl-4.0.0`, `openssl-4.1.0`, master
- BoringSSL: https://github.com/google/boringssl/blob/main/include/openssl/digest.h
- AWS-LC: https://github.com/aws/aws-lc/blob/main/include/openssl/digest.h, `.../nid.h`
- LibreSSL: https://github.com/libressl/openbsd/blob/master/src/lib/libcrypto/evp/evp.h
- Crypto++ 8.9.0: https://github.com/weidai11/cryptopp/blob/CRYPTOPP_8_9_0/shake.h, `hashfwd.h`
- Botan: https://github.com/randombit/botan/blob/master/src/lib/hash/hash.cpp, `.../src/lib/xof/xof.cpp`,
  `.../src/lib/stream/stream_cipher.cpp`, `.../src/lib/mac/mac.cpp`, `.../src/lib/{hash/shake,xof/shake_xof,
  xof/cshake_xof,stream/shake_cipher,mac/kmac}/info.txt`, `.../src/lib/ffi/ffi.h`, `.../src/lib/pubkey/slh_dsa/
  slh_dsa_parameters.cpp`; tags 3.0.0 and 2.19.5 `hash.cpp`, 2.19.5 `stream_cipher.cpp`
- PQClean: https://github.com/PQClean/PQClean/blob/master/common/fips202.h
- pq-crystals: https://github.com/pq-crystals/kyber/blob/main/ref/fips202.h, `.../ref/symmetric.h`, `.../ref/params.h`
- liboqs: https://github.com/open-quantum-safe/liboqs/blob/main/src/common/sha3/sha3.h, `.../sha3x4.h`, `.../sha3_ops.h`
- XKCP: https://github.com/XKCP/XKCP/tree/master/lib/high (`Keccak/FIPS202/{KeccakHash,SimpleFIPS202}.h`,
  `Keccak/SP800-185/SP800-185.h`, `TurboSHAKE/TurboSHAKE.h`, `KangarooTwelve/KangarooTwelve.h`, `common/Phases.h`)
- tiny_sha3: https://github.com/mjosaarinen/tiny_sha3/blob/master/sha3.h
- Nettle: local `/opt/homebrew/include/nettle/sha3.h` (4.0);
  https://git.lysator.liu.se/nettle/nettle/-/raw/nettle_3.10_release_20240616/sha3.h, `.../nettle_3.9.1_release_20230601/sha3.h`
- libgcrypt: local `/opt/homebrew/include/gcrypt.h` (1.12.2); https://github.com/gpg/libgcrypt/blob/master/NEWS
- wolfSSL: https://github.com/wolfSSL/wolfssl/blob/master/wolfssl/wolfcrypt/sha3.h, `.../hash.h`, `.../types.h`,
  `wolfssl/openssl/evp.h`, `wolfcrypt/src/hash.c`, `wolfcrypt/src/evp.c`; tags v5.9.6-stable, v5.9.4-stable,
  v5.9.2-stable, v5.7.6-stable `sha3.h`
- Mbed TLS: https://github.com/Mbed-TLS/TF-PSA-Crypto/blob/main/include/psa/crypto_values.h, `.../include/psa/crypto.h`,
  `.../ChangeLog`, tags v1.0.0-v1.3.0; https://github.com/Mbed-TLS/mbedtls/blob/mbedtls-3.6.8/include/psa/crypto_values.h
- Windows: https://learn.microsoft.com/en-us/windows/win32/seccng/cng-algorithm-identifiers,
  https://learn.microsoft.com/en-us/windows/win32/seccng/cng-algorithm-pseudo-handles; mingw-w64 master `bcrypt.h`
- Boost.Hash2: https://github.com/boostorg/hash2/blob/develop/include/boost/hash2/sha3.hpp (also `boost-1.88.0`)
- Bitcoin Core: https://github.com/bitcoin/bitcoin/blob/master/src/crypto/sha3.h
- GitHub code search counts: `gh api search/code` (legacy code search), 2026-12-26.
- LIM parity: `src/Lim.Common/Resources/FrameworkUsagesExtractors/{Go.Go,Java.,Kotlin.,Scala.,Python.,Rust.,Node.}Shake128CryptographyAlgorithm.json`,
  `Rust.SphincsPlusSignature.json`, `Kotlin.MlDsa.json`, `Node.MlDsa.json`.
