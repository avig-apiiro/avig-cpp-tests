# SHAKE256 from C++ - detection research

## Summary

SHAKE256 (FIPS 202, 2015) is the 256-bit-security extendable-output function (XOF) of the SHA-3 family: the
Keccak-f[1600] sponge with rate 1088 bits (136-byte block), capacity 512 and the XOF suffix `0x1F`. **Rate and capacity
are the same as SHA3-256** (suffix `0x06`) and Keccak-256 (`0x01`), which is why several C libraries share the SHA3-256
context, init and update with SHAKE256 and only the finish call differs. Output length is the caller's choice (64 bytes
gives the full 256-bit strength). In C++ it appears as a plain XOF (key/seed derivation, content hashes of chosen length),
as the Ed448ph prehash (`PSA_ALG_SHAKE256_512`, Botan `"SHAKE-256(512)"`), and very often inside post-quantum code
(ML-DSA mu/challenge, ML-KEM PRF, SLH-DSA, Falcon) that vendors a `fips202.c`. LIM label: `"algorithm": "SHAKE256"`.
No existing config sets a property for SHAKE256 (no `CryptoFunction`, no output length) - leave properties unset.

**The algorithm is almost always named by the symbol itself** (`EVP_shake256()`, `CryptoPP::SHAKE256`,
`shake256_squeezeblocks`, `OQS_SHA3_shake256`, `GCRY_MD_SHAKE256`, `wc_InitShake256`, `sha3_256_shake`) - string naming
matters only for OpenSSL (`"SHAKE256"` / `"SHAKE-256"`, case-insensitive), Botan (`"SHAKE-256"` / `"SHAKE-256(<bits>)"`,
case-sensitive) and libgcrypt `gcry_md_map_name`. Unlike SHAKE128, **three libraries need the finish call to decide**:
Nettle (`sha3_256_shake[_output]` vs `sha3_256_digest` on the same ctx), tiny_sha3 (`shake256_init` is
`#define`d to `sha3_init(c, 32)`, the SHA3-256 init; `shake_xof` vs `sha3_final` decides) and raw XKCP
`Keccak_HashInitialize(&h, 1088, 512, ...)` (the suffix argument decides).

This file follows the structure, library set and decisions of the SHAKE128 research
(`../shake128/RESEARCH.md`); its **"SHAKE family-wide facts (shared with SHAKE256)"** section applies unchanged with
`<n>` = 256 and is not repeated here - only SHAKE256-specific values and deltas are.

Parity with existing configs (`Go.GoShake256CryptographyAlgorithm.json`, `{Java,Kotlin,Scala,Python,Rust,Node}.Shake256CryptographyAlgorithm.json`;
there is no .NET SHAKE256 config):
- **cSHAKE256 is labeled SHAKE256**: Go matches `crypto/sha3.NewCSHAKE256` and `golang.org/x/crypto/sha3.NewCShake256`
  next to `NewSHAKE256`/`SumSHAKE256`/`NewShake256`/`ShakeSum256`. So in C++ label cSHAKE256 (`"CSHAKE-256"` in OpenSSL
  4.0+, `GCRY_MD_CSHAKE256`, XKCP `cSHAKE256*`, wolfSSL `wc_InitCshake256`/`wc_Cshake256`, `BCRYPT_CSHAKE256_*`) as
  SHAKE256. No other language's config has a cSHAKE API.
- **KMAC256, TurboSHAKE256, KangarooTwelve (KT256), TupleHash256, ParallelHash256 have no config in any language** and
  no LIM label - negatives (same decision as SHAKE128).
- Java/Kotlin/Scala: `MessageDigest.getInstance` / `DigestUtils.getDigest` with `^(SHAKE256)(?:-512)?$`,
  `^(shake256)(?:-512)?$`, OID `^(?:OID\.)?(2\.16\.840\.1\.101\.3\.4\.2\.12)$`, `MessageDigestAlgorithms.SHAKE256_512`,
  commons-codec `shake256_512[Hex]`, `getShake256_512Digest`. The `-512` suffix is BouncyCastle's fixed-length name; no
  C++ library accepts it (OpenSSL rejects `"SHAKE256-512"`, verified).
- Node: `createHash`/`createHmac`/`hash`/`pbkdf2[Sync]`/`hkdf[Sync]` with `^(shake)256$` and `^(SHAKE)256$`, noble
  `shake256`. Python: `hashlib.shake_256`, `hashlib.new`/`file_digest` with `(?i)^(?:hashlib\.)?shake[-_]?256$()`,
  PyCryptodome `SHAKE256.new`, `cryptography` `hashes.SHAKE256`. Rust: `sha3::Shake256::{new,digest,new_with_prefix,
  default}`, `openssl::MessageDigest::shake_256` (Rust has no `CShake256` entry).
- Node labels `createHmac('shake256')` / `pbkdf2` / `hkdf` even though OpenSSL 3 rejects SHAKE there; in C++ the same
  falls out of "match the getter/name anywhere" (see OpenSSL below).
- SHAKE inside a PQC scheme's API (ML-KEM, ML-DSA, SLH-DSA-SHAKE-*, SPHINCS+-shake, XMSS-SHAKE, FrodoKEM-*-SHAKE, Ed448)
  is never labeled SHAKE256 in other languages (Rust `pqcrypto_sphincsplus::sphincsshake256*` is in the SPHINCS+ config).

Traps: **SHA3-256** (shared init/ctx in Nettle, tiny_sha3, XKCP raw init), **SHAKE128**, **SHA3-512** (64-byte output),
**KMAC256 / KECCAK-KMAC-256**, **TurboSHAKE256 / KT256**, Keccak-256, Ed448/Ed448ph (`ED448`, `PSA_ALG_ED448PH`),
**HashSLH-DSA names ending in `-WITH-SHAKE256`**, PQC parameter strings containing `SHAKE-256`/`shake_256`, and PQC
wrappers (`kyber_shake256_prf`, `prf`, `rkprf`, `stream256_init`, `dilithium_shake256_stream_init`). See
[False-positive traps](#false-positive-traps).

## Libraries chosen

GitHub code-search counts (`"<query>" language:C++`, legacy code search, 2026-12-26; token search, counts include
vendored copies): `EVP_shake256` 326, `"SHAKE256" EVP_MD_fetch` 63, `"SHAKE-256" EVP_MD_fetch` 25, `"SHAKE256"
EVP_get_digestbyname` 52; `SHAKE256 cryptopp` 1286 (mostly vendored Crypto++), `CryptoPP::SHAKE256` 40; `"SHAKE-256"
Botan` 301; `shake256 fips202.h` 387, `shake256_squeezeblocks` 207, `shake256_inc_init` 62, `OQS_SHA3_shake256` 6;
`Keccak_HashInitialize_SHAKE256` 78; `shake256 tiny_sha3` 41; `boost::hash2::shake_256` 80 (mostly Boost's own tests);
`GCRY_MD_SHAKE256` 12; `sha3_256_shake` (Nettle) 5; `wc_InitShake256` 5; `PSA_ALG_SHAKE256_512` 0. Traps for scale:
`cshake256` 400, `KMAC256` 358.

| Library | Version checked | Header(s) (as LIM sees them) | Why chosen |
|---|---|---|---|
| OpenSSL 3.x (+ BoringSSL / AWS-LC) | 3.5.2 headers + runtime (Homebrew); master `providers/implementations/include/prov/names.h` (18d04d5, 2026-12-08); BoringSSL main f24cd3c; AWS-LC main 90c8f07 | `openssl/evp`, `openssl/obj_mac`, `openssl/objects`, `openssl/core_names`, `openssl/params`, `openssl/bio`; BoringSSL/AWS-LC `openssl/digest`, `openssl/nid` | Largest (~460 getter + string hits); on every distro; EVP-only |
| Crypto++ | 8.9.0 (SHAKE since 8.1) | `cryptopp/shake` (Debian/Ubuntu `crypto++/shake`), `cryptopp/filters` | Most-used C++ class library; SHAKE256 named by type |
| Botan 3 (+ Botan 2, FFI) | 3.14 headers; master 009bb54 `hash.cpp`/`xof.cpp`/`stream_cipher.cpp`/`ed448.cpp`/`pk_options_impl.cpp`/`mac.cpp`; 3.0.0 `hash.cpp`/`stream_cipher.cpp`, 3.2.0 `xof.cpp`; 2.19.5 `hash.cpp`/`stream_cipher.cpp`/`shake.h` | `botan/hash`, `botan/xof`, `botan/stream_cipher`, `botan/pubkey`, `botan/ffi`; Botan 2 `botan/shake` | 301 hits; purely string-driven, three spec rules + Ed448ph |
| PQC fips202 code (PQClean, pq-crystals ref, liboqs) | PQClean `common/fips202.h`, pq-crystals/kyber `ref/fips202.h`/`symmetric.h`/`params.h` (same copies as the SHAKE128 research); liboqs 0.15.0 installed headers | `fips202` (vendored, any path), `oqs/sha3`, `oqs/sha3x4`, `oqs/oqs` | ~650 hits: the most common source of direct SHAKE256 calls (every Dilithium/SPHINCS+/Falcon tree) |
| Standalone (XKCP, tiny_sha3) | XKCP master 79847d2; tiny_sha3 master | `KeccakHash`, `SimpleFIPS202`, `SP800-185` (often under `XKCP/...`); `sha3` | XKCP 78+ (also the only common cSHAKE C API); tiny_sha3 ~40, with the SHA3-256-init trap |
| Nettle (sampled, small) | 4.0 local headers; 3.10 and 3.9.1 `sha3.h`; master NEWS | `nettle/sha3` | Requested; SHAKE256 shares the SHA3-256 ctx - the finish call decides |
| libgcrypt (sampled, small) | 1.12.2 local headers + runtime | `gcrypt` | Requested; GnuPG stack; has cSHAKE256 |
| wolfSSL (sampled, small) | master 0829c74 headers; v5.9.6-stable `sha3.h` | `wolfssl/wolfcrypt/sha3`, `wolfssl/wolfcrypt/hash`, `wolfssl/openssl/evp`, `wolfssl/options` | Requested; embedded/FIPS; has cSHAKE256 |

Facts only, no samples: Mbed TLS / TF-PSA-Crypto (PSA XOF API and `PSA_ALG_SHAKE256_512`), Windows CNG, Boost.Hash2.
No SHAKE256: LibreSSL, Qt, libsodium, Apple CommonCrypto, Poco, Abseil, Bitcoin Core, SHA3IUF, stbrumme hash-library,
Mbed TLS 3.6 LTS `mbedtls/sha3.h` (it only has the `PSA_ALG_SHAKE256_512` *value*, not an implementation).

## SHAKE family-wide facts

See `../shake128/RESEARCH.md`, section "SHAKE family-wide facts (shared with SHAKE256)" - its per-library table and
family-wide rules (generic XOF plumbing never decides; OpenSSL refuses SHAKE in HMAC/HKDF/PBKDF2/signatures; no default
length since OpenSSL 3.4; `SHAKE<n>` identifier collision Crypto++/XKCP/wolfSSL; anchored regex/identifier shapes) were
re-verified for 256 where noted below. SHAKE256 values:

| | SHAKE256 |
|---|---|
| Rate / capacity / suffix | 1088 / 512 / `0x1F` (136-byte block; SHA3-256 = same rate/capacity, suffix `0x06`) |
| Full-strength output | 64 bytes (Crypto++ `DIGESTSIZE` 64, `gcry_md_get_algo_dlen` 64; OpenSSL `EVP_MD_get_size` 32) |
| NIST OID | `2.16.840.1.101.3.4.2.12` |
| OpenSSL | `EVP_shake256`, `NID_shake256` 1101, `SN_shake256` `"SHAKE256"`, `LN_shake256` `"shake256"` (AWS-LC NID 980) |
| cSHAKE | cSHAKE256 - labeled SHAKE256 (Go `NewCSHAKE256` confirmed in `Go.GoShake256CryptographyAlgorithm.json`) |
| No label | KMAC256, TurboSHAKE256, KT256, TupleHash256, ParallelHash256, Keccak-256 |
| `"abc"`, 32 bytes | `483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739` (OpenSSL and libgcrypt agree) |

SHAKE256-specific deltas to the family table:
- **Shared-with-SHA3-256 constructions** (only SHAKE256 has these; SHAKE128 has no SHA3 twin):
  Nettle `sha3_256_init`/`sha3_256_update`/`struct sha3_256_ctx` (decided by `sha3_256_shake[_output]` vs
  `sha3_256_digest`); tiny_sha3 `shake256_init(c)` = `sha3_init(c, 32)` (decided by `shake_xof` vs `sha3_final`); XKCP
  raw `Keccak_HashInitialize(&h, 1088, 512, hashbitlen, suffix)` (decided by suffix `0x1F` and hashbitlen 0).
- **`PSA_ALG_SHAKE256_512`** (`0x02000015`): a fixed 64-byte *hash* algorithm, defined in Mbed TLS 3.x and
  TF-PSA-Crypto `psa/crypto_values.h`, documented as the Ed448ph prehash. It IS SHAKE256 - label it SHAKE256. An
  identifier pattern `^PSA_ALG_(SHAKE256)$` misses it; use `^PSA_ALG_(SHAKE256)(?:_512)?$`. Never label
  `PSA_ALG_ED448PH` (Ed448 label).
- **Ed448 / Ed448ph**: Ed448 always uses SHAKE256 internally. Only an explicit SHAKE256 spec is a use (Botan
  `PK_Signer(key, rng, "SHAKE-256(512)")`, `PSA_ALG_SHAKE256_512`); `"Ed448ph"`, `"Pure"`, `EVP_PKEY_ED448`,
  `"ED448"` are not.
- Botan 2 bare `"SHAKE-256"` in `HashFunction::create` = **256** output bits (`arg_as_integer(0, 256)`); Botan 2 has
  **no** SHAKE-256 stream cipher (only `SHAKE_128_Cipher`); Botan 3.0+ has `"SHAKE-256"` / `"SHAKE-256-XOF"` stream
  ciphers.

## Per-library detection facts

### OpenSSL 3.x (and BoringSSL / AWS-LC)

Samples: `openssl/shake256_evp.cpp`, `openssl/shake256_boringssl_awslc.cpp`, `openssl/not_shake256.cpp`.

Includes and gating as for SHAKE128 (`openssl/evp`, `openssl/obj_mac`, `openssl/objects`, `openssl/core_names`,
`openssl/params`, `openssl/bio`; BoringSSL/AWS-LC `openssl/digest`, `openssl/nid`). SHAKE256 is in the default and FIPS
providers. **No low-level API, no `OSSL_DIGEST_NAME_SHAKE256` macro.**

Named by symbol: `EVP_shake256()` (in `EVP_DigestInit[_ex|_ex2]`, `EVP_Digest`, `BIO_set_md`, user helpers, as a
function pointer `&EVP_shake256`); `NID_shake256` (1101; AWS-LC 980), `SN_shake256` `"SHAKE256"`, `LN_shake256`
`"shake256"` as arguments of `EVP_get_digestbynid` / `EVP_get_digestbyname` / `EVP_MD_fetch`. BoringSSL main has only
the getter.

Named by string (verified at runtime against libcrypto 3.5.2, probe in the session scratchpad):
- `EVP_MD_fetch(libctx, name, propq)` (arg 1) and `EVP_get_digestbyname(name)` (arg 0) accept `SHAKE256`, `shake256`,
  `Shake256`, `SHAKE-256`, `shake-256` (canonical `SHAKE-256`), OID `2.16.840.1.101.3.4.2.12`. Rejected: `SHAKE_256`,
  `shake_256`, `SHAKE256-512`, `SHAKE-256-512`, `SHAKE-256(512)`, `SHAKE256(512)`, `SHAKE`, `id-shake256`.
- `EVP_Q_digest(libctx, "SHAKE256", ...)` (arg 1) - returns 0 on 3.4+ (no default length; verified), still a use.
- cSHAKE256, **OpenSSL 4.0+ only**: `EVP_MD_fetch(.., "CSHAKE-256" | "CSHAKE256", ..)` (master `names.h`
  `PROV_NAMES_CSHAKE_256 "CSHAKE-256:CSHAKE256"`; NULL on 3.5.2, verified), params `"function-name"`,
  `"customization"`. No getter/NID/SN.
- Not SHAKE256: `"KECCAK-KMAC-256"` / `"KECCAK-KMAC256"` / `OSSL_DIGEST_NAME_KECCAK_KMAC256` (KMAC's Keccak; master alias
  of `"CSHAKE-KECCAK-256"`; resolves on 3.5.2), `EVP_MAC_fetch(.., "KMAC-256"|"KMAC256"|OSSL_MAC_NAME_KMAC256)` (works on
  3.5.2), master-only `"TURBOSHAKE-256"`, `"KT-256"`/`"KT256"`; `"SLH-DSA-SHAKE-256s"`,
  `"SLH-DSA-SHAKE-256s-WITH-SHAKE256"` / `NID_SLH_DSA_SHAKE_256s_WITH_SHAKE256` (HashSLH-DSA, SLH-DSA label),
  `"ML-DSA-*"`, `"ML-KEM-*"`, `"ED448"` / `EVP_PKEY_ED448`.

Verified failing on 3.5.2 with SHAKE256: `HMAC(EVP_shake256(), ..)`, `EVP_Q_mac(.., "HMAC", .., "SHAKE256", ..)`, HKDF
with `"SHAKE256"`, `PKCS5_PBKDF2_HMAC(.., EVP_shake256(), ..)`, `EVP_DigestSignInit(.., EVP_shake256(), ..)` with RSA,
EC and Ed448 keys. Matching the getter/name anywhere is still right (Node parity) and needs no `CryptoFunction`.

BoringSSL main: `EVP_shake256()`, plus **`EVP_turboshake256()`** next to it (negative). AWS-LC: `EVP_shake256`,
`NID_shake256` = 980; its ML-DSA external-mu docs mention SHAKE256 (internal). LibreSSL: no SHAKE.

### Crypto++ 8.1+ (checked 8.9.0)

Samples: `cryptopp/shake256_cryptopp.cpp`, `cryptopp/not_shake256.cpp`.

`class SHAKE256 : public SHAKE_Final<256>` in `cryptopp/shake` (`\since Crypto++ 8.1`), `StaticAlgorithmName()` =
`"SHAKE-256"`, `DIGESTSIZE` = **64**, `BLOCKSIZE` = 136; ctors `SHAKE256()` and `SHAKE256(unsigned int outputSize)`
(bytes). Signal = the type in every position (local/member, `HashFilter` temporary, `std::make_unique`, `using` alias,
user template argument, `SHAKE_Final<256>`). No cSHAKE/KMAC. Not uses: `::DIGESTSIZE`/`::BLOCKSIZE`, abstract `SHAKE`.
Traps: `SHAKE128`, `SHAKE_Final<128>`, `SHA3_256`, `SHA3_512`, `Keccak_256`.

### Botan 3 (and Botan 2, FFI)

Samples: `botan/shake256_botan3.cpp`, `botan/shake256_botan2_legacy.cpp`, `botan/shake256_botan_ffi.cpp`,
`botan/not_shake256.cpp`.

| Factory | Botan 3 | Botan 2.19 |
|---|---|---|
| `HashFunction::create[_or_throw]` (arg 0) | `"SHAKE-256(<bits>)"` only (master `req.match("SHAKE-256({bits:int})")`, 3.0 `algo_name() == "SHAKE-256" && arg_count() == 1`); **bare `"SHAKE-256"` returns nullptr** | `"SHAKE-256"` (= 256 output bits) or `"SHAKE-256(<bits>)"` |
| `XOF::create[_or_throw]` (arg 0) | exactly `"SHAKE-256"` (3.2+; no `xof.cpp` in 3.1) | - |
| `StreamCipher::create[_or_throw]` (arg 0) | `"SHAKE-256"` or `"SHAKE-256-XOF"` (3.0+; module `shake_cipher`, lifecycle Deprecated) | **none** (only `"SHAKE-128"`) |
| Ed448 signer/verifier (arg 2 of `PK_Signer` / `PK_Verifier`) | a hash spec selects Ed448ph with that prehash (`pk_options_impl.cpp`: anything but `""`/`"Identity"`/`"Pure"`/`"Ed448"`/`"Ed448ph"` -> `with_prehash(params)`); `"SHAKE-256(512)"` is the RFC 8032 prehash | - |
| FFI | `botan_hash_init(&h, "SHAKE-256(512)", 0)`, `botan_xof_init(&x, "SHAKE-256", 0)` (3.11+), arg 1 | `botan_hash_init` |
| Classes | `SHAKE_256`, `SHAKE_256_XOF`, `SHAKE_256_Cipher` internal | public `Botan::SHAKE_256(size_t output_bits)` |

cSHAKE-256 exists only as internal `cSHAKE_256_XOF` ("not exposed via XOF::create()"). Traps: `"KMAC-256(<bits>)"`,
`"SHAKE256(512)"` (no dash, rejected), `"Keccak-1600(512)"`, `"SLH-DSA-SHAKE-256s"`, `"SphincsPlus-shake-256s-r3.1"`,
`"XMSS-SHAKE_10_256"`, `"HSS-LMS(SHAKE-256(192),HW(5,8))"` (a nested SHAKE-256 that is an HSS-LMS parameter - anchor
the regex at the start of the argument so it does not match), `"FrodoKEM-1344-SHAKE"`, `"Ed448ph"`.

### PQC fips202 code: PQClean, pq-crystals reference, liboqs

Samples: `pqc_fips202/pqclean/use_shake256.cpp`, `pqc_fips202/kyber_ref/{use,not}_shake256.cpp`,
`pqc_fips202/liboqs/use_shake256.cpp` (headers copied verbatim next to the PQClean/Kyber samples).

- **PQClean** `common/fips202.h`: `shake256(out, outlen, in, inlen)`; `shake256_absorb` / `shake256_squeezeblocks` /
  `shake256_ctx_clone` / `shake256_ctx_release` on `shake256ctx`; `shake256_inc_init` / `_inc_absorb` /
  `_inc_finalize` / `_inc_squeeze` / `_inc_ctx_clone` / `_inc_ctx_release` on `shake256incctx`. `SHAKE256_RATE` 136.
- **pq-crystals ref** (`kyber/ref`, `dilithium/ref`): `shake256_init`, `_absorb`, `_finalize`, `_squeeze`,
  `_absorb_once`, `_squeezeblocks`, `shake256` on `keccak_state` (shared with SHAKE128); each `#define`d to
  `pqcrystals_{kyber,dilithium}_fips202_ref_shake256*`. Dilithium `sign.c` calls `shake256_*` directly (mu, rhoprime,
  challenge) - reported.
- **liboqs** (`oqs/sha3`, `oqs/sha3x4`, not pulled in by `oqs/oqs`): `OQS_SHA3_shake256`,
  `OQS_SHA3_shake256_inc_init/_absorb/_finalize/_squeeze/_ctx_release/_ctx_clone/_ctx_reset`
  (`OQS_SHA3_shake256_inc_ctx`), `OQS_SHA3_shake256_x4`, `OQS_SHA3_shake256_x4_inc_*`. Scheme macros like
  `OQS_SIG_alg_slh_dsa_pure_shake_256s`, `OQS_SIG_alg_slh_dsa_sha3_256_prehash_shake_256s` are SLH-DSA.

Decision (same as SHAKE128): label direct `shake256*` / `OQS_SHA3_shake256*` calls even inside vendored scheme code;
do NOT label scheme wrappers/macros whose names merely contain `shake256` (Kyber `kyber_shake256_prf`,
`kyber_shake256_rkprf`, macros `prf`, `rkprf`; Dilithium `dilithium_shake256_stream_init`, `stream256_init`) and never
expand macros; never label scheme APIs. Optional path filter for noisy vendored trees as in the SHAKE128 research.

### Standalone: XKCP and tiny_sha3

Samples: `standalone/xkcp/{use,not}_shake256.cpp`, `standalone/tiny_sha3/{use,not}_shake256.cpp`. XKCP headers are
the SHAKE128 research's declaration-only copies; `SP800-185.h` here also carries the verbatim `cSHAKE256_*` and
`KMAC256*` prototypes.

| Implementation | Include | SHAKE256 symbols | Shared / trap symbols |
|---|---|---|---|
| XKCP | `SimpleFIPS202`, `KeccakHash`, `SP800-185` | `SHAKE256(out, outLen, in, inLen)`; macro `Keccak_HashInitialize_SHAKE256(&h)`; raw `Keccak_HashInitialize(&h, 1088, 512, 0, 0x1F)` (args 1, 2, 4; arg 3 = 0); `cSHAKE256`, `cSHAKE256_Initialize/_Update/_Final/_Squeeze` (bits) | **raw `(1088, 512, 256, 0x06)` = SHA3-256**, `(1088, 512, 0, 0x01)` = Keccak; `Keccak_HashUpdate/Final/Squeeze` shared; `KMAC256*`, `TupleHash256*`, `ParallelHash256*`, `TurboSHAKE256_Initialize`, `TurboSHAKE(512, ...)`, `KangarooTwelve(256, ...)` |
| tiny_sha3 | `sha3` | `shake256_init(c)` (= `sha3_init(c, 32)`) or `sha3_init(c, 32)`, **plus `shake_xof` in the same function** | `sha3_init(c, 32)` + `sha3_final`, `sha3(in, n, md, 32)` = SHA3-256; `shake_update`/`shake_out`/`sha3_ctx_t` shared |

### Nettle (checked 4.0, 3.10, 3.9.1)

Samples: `nettle/shake256_nettle.cpp`, `nettle/not_shake256.cpp`. Include `nettle/sha3`. SHAKE256 =
`sha3_256_shake(ctx, length, out)` (Nettle 3.6+, NEWS "Support for SHAKE256") or `sha3_256_shake_output(ctx, length,
out)` (3.10+, absent in 3.9.1) after the **shared** `sha3_256_init` / `sha3_256_update` on `struct sha3_256_ctx`.
`sha3_256_digest` on the same ctx is SHA3-256. Names are macros for `nettle_sha3_256_shake[_output]` (both spellings
may appear). Nettle 4.0: `sha3_256_ctx` -> `sha3_ctx`, `sha3_256_init` -> `sha3_init`, and every `*_digest` lost its
length argument (`sha3_256_digest(ctx, out)`); the shake functions kept theirs. No `struct nettle_hash` for SHAKE256,
no cSHAKE/KMAC.

### libgcrypt (checked 1.12.2)

Samples: `libgcrypt/shake256_gcrypt.cpp`, `libgcrypt/not_shake256.cpp`. `GCRY_MD_SHAKE256` (317, since 1.7.0) at
arg 1 of `gcry_md_open` / `gcry_md_extract`, arg 0 of `gcry_md_hash_buffer` / `_buffers` / `_buffers_ext`;
`gcry_md_map_name` arg 0 `"SHAKE256"` / `"shake256"` / OID / `"OID.<oid>"` (all 317, verified; `"SHAKE-256"`,
`"shake_256"` -> 0). cSHAKE256: `GCRY_MD_CSHAKE256` (330, 1.11.0+; `gcry_md_map_name("CSHAKE256")` = 330) with
`GCRYCTL_MD_CUSTOMIZE` (verified at runtime). `gcry_md_get_algo_dlen` = 64, but `gcry_md_hash_buffer` writes 32 bytes;
`gcry_md_open(.., GCRY_MD_SHAKE256, GCRY_MD_FLAG_HMAC)` + `gcry_md_setkey` succeed (still SHAKE256). No KMAC.

### wolfSSL (checked master 0829c74, v5.9.6-stable)

Samples: `wolfssl/shake256_wolfssl.cpp`, `wolfssl/not_shake256.cpp`. Requires `WOLFSSL_SHA3` + `WOLFSSL_SHAKE256`.
`wc_InitShake256(shake, heap, devId)`, `wc_Shake256_Update/_Final(shake, out, outLen)/_Absorb/_SqueezeBlocks/_Free/
_Reset/_Copy` on `wc_Shake` (= `wc_Sha3`), `wc_Shake256Hash[_ex]` (hash.h), `WC_HASH_TYPE_SHAKE256` (enum value 19 or
21 depending on the build - match the name) at arg 0 of `wc_Hash`, `WC_SHAKE256`, old-name `#define SHAKE256
WC_SHAKE256`. cSHAKE256 (`WOLFSSL_CSHAKE256`, auto-defined with `WOLFSSL_KMAC`/`WOLFSSL_CSHAKE` + SHAKE256; present in
v5.9.6-stable): `wc_InitCshake256(cshake, name, nameLen, custom, customLen, heap, devId)`, `wc_Cshake256_Update/_Final/
_Copy/_Free`, one-shot `wc_Cshake256`. Compat: `EVP_shake256` (= `wolfSSL_EVP_shake256`), `NID_shake256` 1101.
Traps: `wc_InitKmac256`, `wc_Kmac256_*`, `wc_Kmac256Hash[Xof]`, `wc_*Shake128*`, `wc_*Sha3_256*`.

### Other implementations (facts only)

- **Mbed TLS / TF-PSA-Crypto** (`psa/crypto`): `PSA_ALG_SHAKE256` (`0x0d000200`, XOF category) at arg 1 of
  `psa_xof_setup(&op, alg)` + `psa_xof_update` / `psa_xof_output` / `psa_xof_abort` - TF-PSA-Crypto 1.1+ ("Implement
  SHAKE (PSA_ALG_SHAKE128, PSA_ALG_SHAKE256)"; `PSA_WANT_ALG_SHAKE256` in 1.3.0 `crypto_config.h`; not in v1.0.0).
  `PSA_ALG_SHAKE256_512` (`0x02000015`, hash category) in Mbed TLS 3.6.x and TF-PSA `crypto_values.h`, at arg 0 of
  `psa_hash_compute` / arg 1 of `psa_hash_setup` - label SHAKE256 (Mbed TLS 3.6 has no implementation of it; still the
  code asks for SHAKE256). `PSA_ALG_ED448PH` = `PSA_ALG_HASH_EDDSA_BASE | (PSA_ALG_SHAKE256_512 & ...)` - Ed448, not a
  match (the macro name is `PSA_ALG_ED448PH` at the call site).
- **Windows CNG** (Microsoft Learn identifiers / pseudo-handles pages): `BCRYPT_SHAKE256_ALGORITHM` = `L"SHAKE256"`
  ("part of a prerelease product"), `BCRYPT_CSHAKE256_ALGORITHM` = `L"CSHAKE256"` (Windows 11 24H2) at arg 1 of
  `BCryptOpenAlgorithmProvider`; pseudo-handle `BCRYPT_CSHAKE256_ALG_HANDLE` (0x421) at arg 0 of `BCryptHash` /
  `BCryptCreateHash`. No `BCRYPT_SHAKE256_ALG_HANDLE`. Traps: `BCRYPT_KMAC256_ALGORITHM` (`L"KMAC256"`),
  `BCRYPT_KMAC256_ALG_HANDLE` (0x441).
- **Boost.Hash2** (`boost/hash2/sha3`, 1.88+): `boost::hash2::shake_256` (`keccak_base<0x1f, 512, 1600 - 512>`; ctors
  default / `uint64_t seed` / `(p, n)`); `result()` returns 136 bytes per call. Traps `shake_128`, `sha3_256`,
  `keccak_256`.

## False-positive traps

- **SHA3-256 sharing SHAKE256's machinery**: Nettle `sha3_256_init/_update` + `sha3_256_digest`; tiny_sha3
  `sha3_init(c, 32)` + `sha3_final`, `sha3(.., 32)`; XKCP `Keccak_HashInitialize(.., 1088, 512, 256, 0x06)` /
  `Keccak_HashInitialize_SHA3_256`; `EVP_sha3_256`, `CryptoPP::SHA3_256`, `"SHA-3(256)"`, `GCRY_MD_SHA3_256`,
  `wc_InitSha3_256`. Also SHA3-512 (64-byte output): `EVP_sha3_512`, `"SHA3-512"`, `CryptoPP::SHA3_512`, `sha3_512`.
- **SHAKE128 / cSHAKE128** everywhere (`EVP_shake128`, `"SHAKE-128"`, `CryptoPP::SHAKE128`, `shake128*`,
  `OQS_SHA3_shake128*`, `GCRY_MD_[C]SHAKE128`, `wc_*Shake128*`, `sha3_128_*`, `shake128_init`).
- **KMAC256 and its Keccak core**: OpenSSL `EVP_MAC_fetch(.., "KMAC-256"|"KMAC256"|OSSL_MAC_NAME_KMAC256)`,
  `EVP_MD_fetch(.., "KECCAK-KMAC-256"|OSSL_DIGEST_NAME_KECCAK_KMAC256|"CSHAKE-KECCAK-256")`; Botan `"KMAC-256(<bits>)"`;
  XKCP `KMAC256*`; wolfSSL `wc_*Kmac256*`; CNG `BCRYPT_KMAC256_*`. No label.
- **TurboSHAKE256 / KT256**: BoringSSL `EVP_turboshake256`, OpenSSL master `"TURBOSHAKE-256"`, `"KT256"`, XKCP
  `TurboSHAKE256_Initialize`, `TurboSHAKE(512, ...)`, `KangarooTwelve(256, ...)`. An unanchored `SHAKE256` regex
  catches `TurboSHAKE256` - anchor it.
- **Ed448 and PQC**: `"ED448"`, `EVP_PKEY_ED448`, Botan `"Ed448ph"` / `"Pure"`, `PSA_ALG_ED448PH`;
  `"SLH-DSA-SHAKE-256s|f"`, `"SLH-DSA-SHAKE-256s-WITH-SHAKE256"` / `NID_SLH_DSA_SHAKE_256s_WITH_SHAKE256` (an anchored
  `^...SHAKE256$` regex does not match it because of the prefix - keep the `^`), `EVP_PKEY_SLH_DSA_SHAKE_256S`,
  `"SphincsPlus-shake-256s-r3.1"`, `"XMSS-SHAKE_10_256"`, `"HSS-LMS(SHAKE-256(192),HW(5,8))"`,
  `"FrodoKEM-1344-SHAKE"`, `"ML-DSA-87"`, `"ML-KEM-1024"`, `OQS_SIG_alg_slh_dsa_pure_shake_256s`; wrappers
  `kyber_shake256_prf`, `kyber_shake256_rkprf`, `prf`, `rkprf`, `dilithium_shake256_stream_init`, `stream256_init`.
- **Generic XOF plumbing** and **not-a-use** cases as for SHAKE128 (`EVP_DigestFinalXOF`, `EVP_DigestSqueeze`, `xoflen`,
  `Keccak_HashSqueeze`, `shake_out`, `psa_xof_output`, `XOF::output`; `EVP_MD_is_a(md, "SHAKE256")`,
  `EVP_MD_get_type(md) == NID_shake256`, `xof.name() == "SHAKE-256"`, `SHAKE256_RATE`, `OQS_SHA3_SHAKE256_RATE`,
  `CryptoPP::SHAKE256::DIGESTSIZE`, `gcry_md_get_algo_dlen`, `gcry_md_algo_name`, build macros).
- **Rejected strings that look right**: OpenSSL `"SHAKE_256"`, `"SHAKE256-512"`, `"SHAKE-256(512)"`; Botan 3 bare
  `"SHAKE-256"` in `HashFunction::create` (nullptr), `"SHAKE256(512)"`; libgcrypt `"SHAKE-256"`.

## Suggested detection rules (LIM terms; suggestion, not a config)

Same machinery as SHAKE128 (function-name matching, identifier references, light constant propagation). All rules:
`"algorithm": "SHAKE256"`, no properties.

- **OpenSSL** (gate any `openssl/*` or `wolfssl/openssl/*` include): `EVP_shake256` (call or bare identifier);
  pattern `(?i)^(C?SHAKE-?256)$` + OID `^(2\.16\.840\.1\.101\.3\.4\.2\.12)$` at arg 1 of `EVP_MD_fetch` /
  `EVP_Q_digest`, arg 0 of `EVP_get_digestbyname`; identifiers `^(?:SN|LN)_(shake256)$` there, `^NID_(shake256)$` at
  arg 0 of `EVP_get_digestbynid`. Never `EVP_turboshake256`, `"KECCAK-KMAC-256"`, `"KMAC-256"`, `"TURBOSHAKE-256"`.
- **Crypto++** (`cryptopp/*`, `crypto++/*`): type `CryptoPP::SHAKE256` / bare `SHAKE256`, `SHAKE_Final<256>`, any
  position; exclude `::DIGESTSIZE`/`::BLOCKSIZE`.
- **Botan** (`botan/*`): `^(SHAKE-256)(?:\(\d+\)|-XOF)?$` at arg 0 of `HashFunction::create[_or_throw]`,
  `XOF::create[_or_throw]`, `StreamCipher::create[_or_throw]`, arg 1 of `botan_hash_init` / `botan_xof_init`, and arg 2
  of `PK_Signer` / `PK_Verifier` (Ed448ph). Accepting bare `"SHAKE-256"` for hashes is right for Botan 2 and harmless
  for Botan 3 (`not_shake256.cpp` marks it NOT detected for 3; either outcome is acceptable). Botan 2 type
  `Botan::SHAKE_256`.
- **PQC fips202 / liboqs**: `^shake256$`, `^shake256_(init|absorb|absorb_once|finalize|squeeze|squeezeblocks|inc_init|
  inc_absorb|inc_finalize|inc_squeeze)$`, `^pqcrystals_\w+_fips202_\w+_shake256(?:_\w+)?$` (gate: include ending in
  `fips202`); `^OQS_SHA3_shake256(?:_x4)?(?:_inc_(init|absorb|finalize|squeeze))?$` (gate `oqs/*`). Never names not
  starting with `shake256` (`kyber_shake256_prf`) or macros (`prf`).
- **XKCP**: `SHAKE256` (SimpleFIPS202); `Keccak_HashInitialize_SHAKE256`, or `Keccak_HashInitialize` with args
  `1088, 512, 0, 0x1F` (KeccakHash); `cSHAKE256`, `cSHAKE256_Initialize` (SP800-185). Never `KMAC256*`, `TurboSHAKE*`,
  `KangarooTwelve`.
- **tiny_sha3** (`sha3` include): `shake256_init`, or `sha3_init` with arg 1 `^32$`, only when the same function calls
  `shake_xof` (the `sha3_init(c, 32)` + `sha3_final` case is SHA3-256's rule).
- **Nettle** (`nettle/sha3`): `sha3_256_shake`, `sha3_256_shake_output` (and `nettle_` prefixed forms) only - NOT
  `sha3_256_init` / `sha3_256_update`.
- **libgcrypt** (`gcrypt`): `^GCRY_MD_C?SHAKE256$` at arg 1 of `gcry_md_open` / `gcry_md_extract`, arg 0 of
  `gcry_md_hash_buffer[s][_ext]`; `gcry_md_map_name` arg 0 with `(?i)^(?:OID\.)?(C?SHAKE256|2\.16\.840\.1\.101\.3\.4\.2\.12)$`.
- **wolfSSL** (`wolfssl/*`): `^wc_(InitShake256|Shake256_(Update|Final|Absorb|SqueezeBlocks)|Shake256Hash(_ex)?|
  InitCshake256|Cshake256(_Update|_Final)?)$`; `WC_HASH_TYPE_SHAKE256` / `WC_SHAKE256` at arg 0 of `wc_Hash` /
  `wc_HashInit`; compat as OpenSSL.
- **Mbed TLS PSA** (`psa/crypto`): `^PSA_ALG_(SHAKE256)(?:_512)?$` at arg 1 of `psa_xof_setup`, arg 0 of
  `psa_hash_compute`, arg 1 of `psa_hash_setup`.
- **Windows CNG** (`bcrypt`): `BCRYPT_SHAKE256_ALGORITHM`, `BCRYPT_CSHAKE256_ALGORITHM`, `L"SHAKE256"`, `L"CSHAKE256"` at
  arg 1 of `BCryptOpenAlgorithmProvider`; `BCRYPT_CSHAKE256_ALG_HANDLE` at arg 0 of `BCryptHash` / `BCryptCreateHash`.
- **Boost.Hash2**: type `boost::hash2::shake_256`.

## Compile checks

| Sample | Checked how |
|---|---|
| `openssl/shake256_evp.cpp`, `openssl/not_shake256.cpp` | `c++ -std=c++20 -fsyntax-only -Wall -Wno-deprecated-declarations` against Homebrew OpenSSL 3.5.2: clean. Accepted/rejected names, `SHAKE256("abc", 32)`, FinalXOF = Squeeze output, EVP_Digest / EVP_Q_digest / DigestFinal_ex without xoflen failing, HMAC / EVP_Q_mac / HKDF / PBKDF2 / RSA, EC and Ed448 DigestSignInit failing, KMAC256 working, CSHAKE256 / TurboSHAKE256 / KT256 names absent - verified by a runtime probe against libcrypto 3.5.2. cSHAKE names checked against master `names.h` (not run) |
| `openssl/shake256_boringssl_awslc.cpp` | same flags against BoringSSL main (f24cd3c) and AWS-LC main (90c8f07) `include/`: clean |
| `cryptopp/*.cpp` | against Crypto++ 8.9.0 headers: clean |
| `botan/shake256_botan3.cpp`, `shake256_botan_ffi.cpp`, `not_shake256.cpp` | against Botan 3.14 headers: clean. Specs checked against master / 3.0.0 / 3.2.0 sources (not run) |
| `botan/shake256_botan2_legacy.cpp` | `-std=c++17` against Botan 2.19.5 headers: clean (only Botan's "will be made internal" pragma warnings) |
| `pqc_fips202/pqclean/*.cpp`, `pqc_fips202/kyber_ref/*.cpp` | against the upstream headers copied next to them: clean |
| `pqc_fips202/liboqs/use_shake256.cpp` | against liboqs 0.15.0 installed headers: clean |
| `standalone/xkcp/*.cpp`, `standalone/tiny_sha3/*.cpp` | against the header copies next to them (tiny_sha3 verbatim; XKCP declaration-only): clean |
| `nettle/*.cpp` | against local Nettle 4.0 headers and the Nettle 3.10 `sha3.h` (with a stub `version.h`): clean |
| `libgcrypt/*.cpp` | against local libgcrypt 1.12.2: clean; map_name spellings, extract / hash_buffer / hash_buffers_ext, HMAC flag, cSHAKE256 verified at runtime |
| `wolfssl/*.cpp` | against wolfSSL master 0829c74 headers with the scratchpad stub `wolfssl/options.h` plus `-DWOLFSSL_SHA3 -DWOLFSSL_SHAKE128 -DWOLFSSL_SHAKE256 -DWOLFSSL_KMAC` (cSHAKE256/KMAC256 branches confirmed active): no errors, only wolfSSL's own config `#warning`s |

Header copies used for checking (other than those inside the sample directories) live only in the session scratchpad;
nothing was installed. No `CMakeLists.txt` files were written (the SHAKE128 tree has none either). Mbed TLS /
TF-PSA-Crypto, Windows CNG and Boost.Hash2 facts were checked against headers/docs only (no samples).

## Sources

- SHAKE128 research: `/Users/avig/work/avig-cpp-tests/crypto/shake128/RESEARCH.md` (family-wide facts, shared header copies)
- OpenSSL: local `/opt/homebrew/opt/openssl@3/include/openssl/{evp,obj_mac,core_names}.h` (3.5.2), runtime probe;
  https://github.com/openssl/openssl/blob/master/providers/implementations/include/prov/names.h
- BoringSSL: https://github.com/google/boringssl/blob/main/include/openssl/digest.h
- AWS-LC: https://github.com/aws/aws-lc/blob/main/include/openssl/digest.h, `.../nid.h`, `.../evp.h`
- Crypto++ 8.9.0: https://github.com/weidai11/cryptopp/blob/CRYPTOPP_8_9_0/shake.h
- Botan: https://github.com/randombit/botan/blob/master/src/lib/hash/hash.cpp, `.../xof/xof.cpp`,
  `.../xof/cshake_xof/cshake_xof.h`, `.../stream/stream_cipher.cpp`, `.../stream/shake_cipher/info.txt`,
  `.../mac/mac.cpp`, `.../pubkey/curve448/ed448/ed448.cpp`, `.../pubkey/pk_options_impl.cpp`,
  `.../pubkey/hss_lms/hss.cpp`, `.../pubkey/xmss/xmss_parameters.cpp`, `.../asn1/static_oids.cpp`, `.../ffi/ffi.h`;
  tags 3.0.0 (`hash.cpp`, `stream_cipher.cpp`), 3.2.0 (`xof.cpp`, `stream_cipher.cpp`), 2.19.5 (`hash.cpp`,
  `stream_cipher.cpp`, `hash/shake/shake.h`)
- PQClean: https://github.com/PQClean/PQClean/blob/master/common/fips202.h
- pq-crystals: https://github.com/pq-crystals/kyber/blob/main/ref/fips202.h, `.../ref/symmetric.h`
- liboqs: https://github.com/open-quantum-safe/liboqs/blob/main/src/common/sha3/sha3.h, `.../sha3x4.h`; 0.15.0 headers
- XKCP: https://github.com/XKCP/XKCP/tree/master/lib/high (`Keccak/FIPS202/{KeccakHash,SimpleFIPS202}.h`,
  `Keccak/SP800-185/SP800-185.h`, `TurboSHAKE/TurboSHAKE.h`, `KangarooTwelve/KangarooTwelve.h`)
- tiny_sha3: https://github.com/mjosaarinen/tiny_sha3/blob/master/sha3.h
- Nettle: local `/opt/homebrew/include/nettle/sha3.h` (4.0); `nettle_3.10_release_20240616/sha3.h`,
  `nettle_3.9.1_release_20230601/sha3.h`; https://github.com/gnutls/nettle/blob/master/NEWS
- libgcrypt: local `/opt/homebrew/include/gcrypt.h` (1.12.2), runtime probe
- wolfSSL: https://github.com/wolfSSL/wolfssl/blob/master/wolfssl/wolfcrypt/sha3.h, `.../hash.h`, `.../types.h`,
  `wolfssl/openssl/evp.h`; tag v5.9.6-stable `sha3.h`
- Mbed TLS: https://github.com/Mbed-TLS/TF-PSA-Crypto (tags v1.0.0, tf-psa-crypto-1.3.0, development:
  `include/psa/crypto_values.h`, `crypto.h`, `crypto_config.h`, `ChangeLog`);
  https://github.com/Mbed-TLS/mbedtls/blob/mbedtls-3.6.5/include/psa/crypto_values.h
- Windows: https://learn.microsoft.com/en-us/windows/win32/seccng/cng-algorithm-identifiers,
  https://learn.microsoft.com/en-us/windows/win32/seccng/cng-algorithm-pseudo-handles
- Boost.Hash2: https://github.com/boostorg/hash2/blob/develop/include/boost/hash2/sha3.hpp
- GitHub code search counts: `gh api search/code` (legacy code search), 2026-12-26.
- LIM parity: `src/Lim.Common/Resources/FrameworkUsagesExtractors/{Go.Go,Java.,Kotlin.,Scala.,Python.,Rust.,Node.}Shake256CryptographyAlgorithm.json`,
  `Rust.SphincsPlusSignature.json`.
