# SHA3-512 from C++ - detection research

## Summary

SHA3-512 (FIPS 202, 2015) is the 512-bit fixed-output member of the SHA-3 family: the Keccak-f[1600] sponge with rate
576 bits (72-byte block), capacity 1024, and the FIPS 202 domain-separation suffix `0x06`; 64-byte digest. In C++ code
it appears as a plain digest (content hashes, ledger/blockchain code that wants a non-SHA-2 hash, file integrity),
HMAC-SHA3-512, HKDF/PBKDF2 over SHA3-512, and as the digest of RSA-PSS/ECDSA signatures. LIM label:
`"algorithm": "SHA3-512"`. No key length / mode / padding; the only property any existing config sets is .NET's
`CryptoFunction` (`digest` in `Dotnet.Sha3512CryptographyAlgorithm.json`, `mac` in
`Dotnet.HmacSha3512CryptographyAlgorithm.json`).

This document follows [`../sha3-256/RESEARCH.md`](../sha3-256/RESEARCH.md) and reuses its section
[SHA-3 family-wide facts](../sha3-256/RESEARCH.md#sha-3-family-wide-facts-shared-with-sha3-384--sha3-512) - read that
first. Only what differs for 512 is restated here; where a fact is family-wide, substitute 512 for 256.

**What differs for SHA3-512** (each detailed below):
1. **Botan bare `"SHA-3"` is SHA3-512** (default size 512), so `"SHA-3"`, `"HMAC(SHA-3)"`, `"HKDF(SHA-3)"`,
   `"PBKDF2(SHA-3)"`, FFI `botan_hash_init(&h, "SHA-3", 0)` and Botan 2 `HashFunction::create("SHA-3")` are positives.
   Its twin, bare `"Keccak-1600"`, is Keccak-512 (negative).
2. **Keccak-512 is the trap**, and its main C++ user is Ethash (`ethash::keccak512`, `ethash_keccak512[_64]`), not
   Ethereum addresses. OpenSSL `"KECCAK-512"` (fetch only), `CryptoPP::Keccak_512`, Qt `Keccak_512` (and `Sha3_512`
   under `QT_SHA3_KECCAK_COMPAT`), Boost.Hash2 `keccak_512`, stbrumme `Keccak(Keccak::Keccak512)`, Botan
   `"Keccak-1600"` / `"Keccak-1600(512)"` / Botan 2 `Keccak_1600` default ctor, SHA3IUF `sha3_Init512` +
   `sha3_SetFlags(.., SHA3_FLAGS_KECCAK)`, XKCP `Keccak_HashInitialize(&h, 576, 1024, 512, 0x01)`. **AWS-LC has no
   `EVP_keccak512`** (only `EVP_keccak256`) and **wolfSSL's Keccak flag does not apply to 512** (see below).
3. **SHA-512 is one character away**: `EVP_sha512` vs `EVP_sha3_512`, `CryptoPP::SHA512` vs `SHA3_512`,
   `QCryptographicHash::Sha512` vs `Sha3_512`, `"SHA512"` / `"SHA2-512"` vs `"SHA3-512"`, `MBEDTLS_MD_SHA512` vs
   `MBEDTLS_MD_SHA3_512`, `GCRY_MD_SHA512` vs `GCRY_MD_SHA3_512`. SHA-512 has its own label `SHA-512`.
4. **SHAKE256 with 64-byte output** has the same output size (Ed448 pre-hash `PSA_ALG_SHAKE256_512`, Botan
   `"SHAKE-256(512)"`, `EVP_shake256` + 64-byte `EVP_DigestFinalXOF`) - still SHAKE256. Unlike SHA3-256, no SHAKE
   init collides with the SHA3-512 init: tiny_sha3 `shake256_init(c)` is `sha3_init(c, 32)`, not 64; XKCP SHAKE256 uses
   rate 1088, not 576; Nettle has no `sha3_512_shake`.
5. **BLAKE2b-512 has the same 64-byte digest** and default-size spellings: `EVP_blake2b512`, `"BLAKE2B-512"`,
   Botan `"BLAKE2b"` (default 512), `CryptoPP::BLAKE2b` (default 64 bytes), Qt `Blake2b_512`. No LIM label.
6. Bitcoin Core's `crypto/sha3.h` has only `SHA3_256` - no SHA3-512 shape (the sha3-256 `bitcoin` sample is dropped).

Parity with existing configs (`{Go.Go,Java.,Kotlin.,Scala.,Node.,Python.,Rust.,Dotnet.}Sha3512CryptographyAlgorithm.json`,
`Dotnet.HmacSha3512CryptographyAlgorithm.json`): every SHA3-512 config is the SHA3-256 config with the size substituted
(diffed with 256/512 normalized: only the OID `2.16.840.1.101.3.4.2.10` replaces `.8`). So the SHA3-256 parity rules
hold verbatim: HMAC-SHA3-512, HKDF-SHA3-512, PBKDF2-HMAC-SHA3-512 are labeled SHA3-512; KDF uses get no
`CryptoFunction`; a hash-only symbol inside a signature/OAEP call counts; combined signature names (`RSA-SHA3-512`,
`NID_RSA_SHA3_512`, `NID_ecdsa_with_SHA3_512`, `NID_dsa_with_SHA3_512`) go to the signature label (Node's
`Node.RsaSignature.json` has `SHA3-(?:224|256|384|512)`); Kotlin/Scala `Picnic.json` own `SHA3-512withPICNIC`. No config
labels Keccak-512, SHAKE256, KMAC or BLAKE2b-512 as SHA3-512.

## Libraries chosen

Same five as SHA3-256 - every one implements SHA3-512. GitHub code-search counts (`"<query>" language:C++`, legacy code
search, 2026-12-26; case-insensitive token search, counts include vendored copies of the libraries themselves):
`SHA3_512 cryptopp` 2648 (`CryptoPP::SHA3_512` 168), `Keccak_512 cryptopp` 784 (`CryptoPP::Keccak_512` 18),
`EVP_sha3_512` 529, `QCryptographicHash::Sha3_512` 459, `ethash_keccak512` 227 (`ethash::keccak512` 15),
`"SHA-3" HashFunction::create` 216 (token search; includes sized specs), `sha3_512_digest` (Nettle) 181,
`hmac_sha3_512 boost` 169, `sha3_Init512` 161, `QCryptographicHash::RealSha3_512` 153, `QCryptographicHash::Keccak_512`
150, `"SHA3-512" EVP_get_digestbyname` 110, `"SHA-3(512)" Botan` 107, `GCRY_MD_SHA3_512` 82, `"SHA3-512" EVP_MD_fetch`
71, `MBEDTLS_MD_SHA3_512` 41, `PSA_ALG_SHA3_512` 29, `Keccak_HashInitialize_SHA3_512` 29, `"SHA3::Bits512"` 80,
`wc_InitSha3_512` 7, `BCRYPT_SHA3_512_ALGORITHM` 5.

| Library | Version checked | Header(s) (as LIM sees them) | Why chosen |
|---|---|---|---|
| Crypto++ | 8.9.0 (`CRYPTOPP_VERSION 890`) | `cryptopp/sha3` (Debian/Ubuntu: `crypto++/sha3`), `cryptopp/keccak` (trap), `cryptopp/shake` (trap), `cryptopp/blake2` (trap), `cryptopp/hmac`, `cryptopp/hkdf`, `cryptopp/pwdbased`, `cryptopp/rsa`, `cryptopp/pssr`, `cryptopp/eccrypto` | Highest count (2648); named by type, heavy template use |
| OpenSSL 3.x (+ BoringSSL / AWS-LC / LibreSSL deltas) | 3.5.2 headers + runtime (Homebrew); BoringSSL main (f24cd3c); AWS-LC main (90c8f07) | `openssl/evp`, `openssl/hmac`, `openssl/kdf`, `openssl/core_names`, `openssl/obj_mac`, `openssl/rsa`, `openssl/x509`; BoringSSL/AWS-LC `openssl/digest`, `openssl/hkdf` | 529 for `EVP_sha3_512` alone; on every distro; EVP-only for SHA-3 |
| Qt 5.9.2+ / 6.x | qtbase v6.10.1 and 5.15 headers | `QCryptographicHash` / `QtCore/QCryptographicHash` / `qcryptographichash`, `QMessageAuthenticationCode`, `QtNetwork/QPasswordDigestor`, `QtNetwork/QSslCertificate` | `Sha3_512` + `RealSha3_512`; the default hashing API of Qt apps, with the `QT_SHA3_KECCAK_COMPAT` trap |
| Standalone vendored implementations | upstream master headers (copied in sha3-256, reused) | `sha3` (SHA3IUF / tiny_sha3 / stbrumme), `SimpleFIPS202` / `KeccakHash` (XKCP); `ethash/keccak` (trap only) | `sha3_Init512` 161, `SHA3::Bits512` 80, `Keccak_HashInitialize_SHA3_512` 29; copying a sha3.c is how much C++ gets SHA-3 |
| Botan 3 (+ Botan 2, FFI) | 3.14 headers, master `hash.cpp`/`mac.cpp`/`kdf.cpp`/`pwdhash.cpp` (009bb54, 2026-12-25), 2.19 headers | `botan/hash`, `botan/mac`, `botan/kdf`, `botan/pwdhash`, `botan/pubkey`, `botan/pk_options`, `botan/ffi`; Botan 2 `botan/sha3`, `botan/hmac`, `botan/keccak` | Next-largest crypto library; string-driven, and the only one where SHA3-512 is the **default** size |

Close runners-up (facts only, no samples) in [Other implementations](#other-implementations): Nettle (`sha3_512_digest`
181, inflated by Nettle copies), Boost.Hash2 (`hmac_sha3_512` 169, mostly Boost copies), Mbed TLS 3.5+ / PSA (~70),
libgcrypt (82), wolfSSL (7), Windows CNG (5). libsodium (its default `crypto_hash` is SHA-512 - a trap, not SHA-3), Apple
CommonCrypto, Poco, Abseil and the C++ standard library have no SHA-3; Bitcoin Core has only SHA3-256.

## SHA-3 family-wide facts

See [the SHA3-256 section](../sha3-256/RESEARCH.md#sha-3-family-wide-facts-shared-with-sha3-384--sha3-512). The 512 row:
rate 72 bytes (576 bits), capacity 1024, digest 64 bytes, OID `2.16.840.1.101.3.4.2.10`, OpenSSL `NID_sha3_512` = 1099
(**AWS-LC 968** - match NID names, never values), Qt `RealSha3_512` = 14 / `Keccak_512` = 10, Crypto++
`SHA3_512` = `SHA3_Final<64>`, libgcrypt `GCRY_MD_SHA3_512` = 315. Per-library deltas from that table for 512:

| Library | SHA3-512 is named by | Keccak-512 | 512-specific notes |
|---|---|---|---|
| OpenSSL 3.x | `EVP_sha3_512()`, `"SHA3-512"` (case-insensitive), `NID_sha3_512`, `SN_/LN_sha3_512`, `OSSL_DIGEST_NAME_SHA3_512`, OID | `"KECCAK-512"` (fetch only) | `EVP_blake2b512` / `"BLAKE2B-512"` same size |
| BoringSSL main | `EVP_sha3_512()` only | - | present (BoringSSL has 256/384/512) |
| AWS-LC | `EVP_sha3_512()`, NIDs, names | **none** (`EVP_keccak256` only) | |
| Crypto++ | `SHA3_512`, `SHA3_Final<64>` | `Keccak_512`, `Keccak_Final<64>` | `BLAKE2b` default 64 bytes |
| Qt | `RealSha3_512`, `Sha3_512` | `Keccak_512`; `Sha3_512` under `QT_SHA3_KECCAK_COMPAT` | `Blake2b_512` |
| Botan | `"SHA-3(512)"` **and bare `"SHA-3"`**; Botan 2 `SHA_3_512`, `SHA_3(512)` | `"Keccak-1600(512)"` **and bare `"Keccak-1600"`**; Botan 2 `Keccak_1600` default ctor | bare `"BLAKE2b"` = BLAKE2b-512 |
| Mbed TLS 3.5+ | `MBEDTLS_SHA3_512`, `MBEDTLS_MD_SHA3_512` (0x13), `"SHA3-512"`, `PSA_ALG_SHA3_512` (0x02000013) | - | **`PSA_ALG_SHAKE256_512`** (0x02000015, Ed448ph pre-hash) |
| Windows CNG | `BCRYPT_SHA3_512_ALGORITHM` = `L"SHA3-512"`, `BCRYPT_SHA3_512_ALG_HANDLE` (0x3D1), `BCRYPT_HMAC_SHA3_512_ALG_HANDLE` (0x401) | - | |
| libgcrypt | `GCRY_MD_SHA3_512` (315), `GCRY_MAC_HMAC_SHA3_512` (118) | - | |
| Nettle 3/4 | `sha3_512_update` + `sha3_512_digest`, `nettle_sha3_512` | - | **no `sha3_512_shake`** (SHAKE is `sha3_128_shake` / `sha3_256_shake`); Nettle 4 `sha3_512_init` is a macro for the shared `sha3_init` |
| wolfSSL | `wc_InitSha3_512`, `wc_Sha3_512_Update/Final`, `wc_Sha3_512Hash`, `WC_SHA3_512`; compat `SHA3_512_Init` | **none: `WC_HASH_SHA3_KECCAK256` only changes the padding when the object is SHA3-256** (`sha3.c`: `if ((p == WC_SHA3_256_COUNT) && (flags & WC_HASH_SHA3_KECCAK256))`) | a SHA3-512 object stays SHA3-512 after `wc_Sha3_SetFlags` |
| SHA3IUF | `sha3_Init512`, `sha3_Init(ctx, 512)`, `sha3_HashBuffer(512, SHA3_FLAGS_NONE, ..)` | same init + `sha3_SetFlags(ctx, SHA3_FLAGS_KECCAK)` (applies to every size) | |
| tiny_sha3 | `sha3_init(ctx, 64)`, `sha3(in, len, md, 64)` (bytes!) | - | no SHAKE macro expands to 64 |
| XKCP | `SHA3_512(out, in, len)`, `Keccak_HashInitialize_SHA3_512(&h)` = `Keccak_HashInitialize(&h, 576, 1024, 512, 0x06)` | raw call with `0x01` | SHAKE256 uses rate 1088 - no collision |
| stbrumme | `SHA3(SHA3::Bits512)` only - **default ctor is `Bits256`** | `Keccak(Keccak::Keccak512)` (default is `Keccak256`) | `SHA3 sha3;` is a SHA3-256 use, not 512 |
| Boost.Hash2 (1.88+) | `boost::hash2::sha3_512`, `hmac_sha3_512` | `keccak_512`, `hmac_keccak_512` | `shake_256` |
| ethash | - | `ethash::keccak512`, `ethash_keccak512`, `ethash_keccak512_64`, `ethash::keccak512_64` | Ethash cache/DAG items; the main C++ Keccak-512 user |
| Bitcoin Core | **none** (class `SHA3_256` only) | - | |

Family-wide detection rules carry over with 512 substituted (anchored regexes; identifier anchoring on known prefixes),
plus two 512-only rules: Botan's default size makes bare `"SHA-3"` a positive (so a Botan regex must accept
`^SHA-3(?:\(512\))?$`), and stbrumme's default makes `SHA3` without an argument a **negative** for 512. The identifier
collision `SHA3_512` (Crypto++ class, XKCP function, wolfSSL `#define SHA3_512 WC_SHA3_512` and compat
`wolfSSL_SHA3_512`) is safe: all mean SHA3-512.

## Per-library detection facts

### Crypto++ 8.9.0

Samples: `cryptopp/sha3_512_cryptopp.cpp`, `cryptopp/not_sha3_512.cpp`.

Same shapes as SHA3-256 with the class `CryptoPP::SHA3_512` (`class SHA3_512 : public SHA3_Final<64> {}` in `sha3.h`,
`StaticAlgorithmName()` = `"SHA3-512"`, `DIGESTSIZE` = 64, `BLOCKSIZE` = 72): local/member/temporary, `SHA3_Final<64>`,
template argument of `HMAC` (mac), `HKDF` / `PKCS5_PBKDF2_HMAC` (KDF), `RSASS<PSS|PKCS1v15, SHA3_512>`,
`ECDSA<ECP, SHA3_512>`, `RSAES<OAEP<SHA3_512>>` (digest), `using` alias, `std::make_unique<SHA3_512>()`. Version trap
as for 256 (5.6.2-5.6.3 `SHA3_512` was Keccak; 5.6.4 added `Keccak_512`). Negatives: `Keccak_512`, `Keccak_Final<64>`,
`HMAC<Keccak_512>`, `SHAKE256 xof(64)`, `SHA3_384`, `SHA3_256`, `SHA512`, `BLAKE2b` (default 64 bytes), `SHA3&`,
`SHA3_512::DIGESTSIZE`.

### OpenSSL 3.x (and BoringSSL / AWS-LC)

Samples: `openssl/sha3_512_evp.cpp`, `openssl/sha3_512_mac_kdf.cpp`, `openssl/sha3_512_boringssl_awslc.cpp`,
`openssl/not_sha3_512.cpp`.

Same positions as SHA3-256 (no low-level API; all through EVP). Symbols (verified in 3.5.2 `obj_mac.h` /
`core_names.h` / `evp.h`): `EVP_sha3_512()`; `NID_sha3_512` 1099, `SN_sha3_512` "SHA3-512", `LN_sha3_512` "sha3-512",
`OSSL_DIGEST_NAME_SHA3_512` "SHA3-512"; `NID_hmac_sha3_512` 1105 (SN "id-hmacWithSHA3-512", LN "hmac-sha3-512") -
comparisons only; signature NIDs `NID_RSA_SHA3_512` 1119 (LN "RSA-SHA3-512"), `NID_ecdsa_with_SHA3_512` 1115,
`NID_dsa_with_SHA3_512` 1111 - signature labels.

Runtime probe against libcrypto 3.5.2 (probe in the session scratchpad):
- `EVP_MD_fetch` / `EVP_get_digestbyname` accept `SHA3-512`, `sha3-512`, `Sha3-512`, OID `2.16.840.1.101.3.4.2.10`.
  Both reject `SHA3_512`, `sha3_512`, `SHA3512`, `SHA-3-512`, `SHA-3(512)`, **`SHA-3`** (Botan's spelling), `SHA3`,
  `id-sha3-512`, `SHA3-512/512`, `SHAKE-512`, `SHAKE512`.
- `KECCAK-512` / `keccak-512` resolve (fetch only) to the separate Keccak-512: `"abc"` -> SHA3-512 `b751850b1a57...`,
  Keccak-512 `18587dc2ea10...`.
- `EVP_get_digestbyname("RSA-SHA3-512")` and `("id-rsassa-pkcs1-v1_5-with-sha3-512")` return SHA3-512 (RSA label);
  `ecdsa_with_SHA3-512`, `dsa_with_SHA3-512`, `hmac-sha3-512`, `id-hmacWithSHA3-512` return NULL.
- `SHA512`, `SHA-512`, `SHA2-512` -> SHA-512; `BLAKE2B-512` / `BLAKE2b512` -> BLAKE2b-512.
- `HMAC(EVP_sha3_512())` = `EVP_Q_mac(.., "SHA3-512", ..)` = `EVP_Q_mac(.., "sha3-512", ..)`; HKDF with `"SHA3-512"`
  and PBKDF2 with `EVP_sha3_512()` derive.

BoringSSL main: `EVP_sha3_512()` in `openssl/digest.h` (no NIDs/names). AWS-LC: `EVP_sha3_512()`, `NID_sha3_512` = 968,
`NID_RSA_SHA3_512` = 1006, **no Keccak-512 getter** (the sample keeps AWS-LC's `EVP_keccak256` as the Keccak negative).
LibreSSL: `EVP_sha3_512()` (guarded by `OPENSSL_NO_SHA3`).

### Qt (QtCore / QtNetwork) 5.9.2+ and 6.x

Samples: `qt/sha3_512_qt.cpp`, `qt/not_sha3_512.cpp`, `qt/not_sha3_512_keccak_compat.cpp`.

Enumerators: `RealSha3_512` (14, always SHA3-512), `Sha3_512` (= `RealSha3_512`, or = `Keccak_512` under
`QT_SHA3_KECCAK_COMPAT`, and Keccak on Qt 5.0-5.9.1), `Keccak_512` (10, always Keccak-512). Positions as SHA3-256
(`QCryptographicHash` ctor arg 0, `::hash` arg 1, `::hashInto` arg 2, `QSslCertificate::digest` arg 0,
`QMessageAuthenticationCode` ctor arg 0 / `::hash` arg 2 (mac), `QPasswordDigestor::deriveKeyPbkdf2` arg 0 (KDF);
`deriveKeyPbkdf1` accepts only Sha1/Md5). Negatives add `Sha512` and `Blake2b_512` (same 64-byte size).

### Standalone vendored implementations

Samples: `standalone/{sha3iuf,tiny_sha3,xkcp,stbrumme}/use_sha3_512.cpp` and `not_sha3_512.cpp`,
`standalone/ethash/not_sha3_512.cpp`. Headers next to them are the same upstream copies as in sha3-256.

| Implementation | Include | SHA3-512 symbols | Traps |
|---|---|---|---|
| SHA3IUF | `sha3` | `sha3_Init512(ctx)`, `sha3_Init(ctx, 512)` (arg 1), `sha3_HashBuffer(512, SHA3_FLAGS_NONE, ..)` (arg 0 = 512 and arg 1 not `SHA3_FLAGS_KECCAK`) | `sha3_SetFlags(ctx, SHA3_FLAGS_KECCAK)` in the same function => Keccak-512; `sha3_Init384`, `sha3_Init(ctx, 256)` |
| tiny_sha3 | `sha3` | `sha3(in, len, md, 64)` (arg 3 = **64 bytes**), `sha3_init(ctx, 64)` + `sha3_final` | `shake256_init` (= `sha3_init(c, 32)`) with 64 bytes of `shake_out` => SHAKE256; `sha3(.., 32)` / `sha3_init(c, 48)`. A rule must match 64, not 512 |
| XKCP | `SimpleFIPS202`, `KeccakHash` | `SHA3_512(out, in, len)`, `Keccak_HashInitialize_SHA3_512(&h)`, raw `Keccak_HashInitialize(&h, 576, 1024, 512, 0x06)` | raw call with `0x01` => Keccak-512; `Keccak_HashInitialize_SHAKE256`, `SHAKE256(..)` (64-byte output), `SHA3_256` |
| stbrumme | `sha3` | `SHA3(SHA3::Bits512)` only (local, temporary, member initializer) | **`SHA3 sha3;` / `SHA3()` = SHA3-256** (default `Bits256`); `Keccak(Keccak::Keccak512)`; `SHA3(SHA3::Bits384)` |
| chfast/ethash | `ethash/keccak`, `ethash/keccak.hpp` | none | `ethash::keccak512`, `ethash_keccak512`, `ethash_keccak512_64`, `ethash::keccak512_64`, user `sha3_512(..)` wrappers (older Ethereum naming) => Keccak-512 |

### Botan 3 (and Botan 2, FFI)

Samples: `botan/sha3_512_botan3.cpp`, `botan/sha3_512_botan2_legacy.cpp`, `botan/sha3_512_botan_ffi.cpp`,
`botan/not_sha3_512.cpp`.

`HashFunction::create` matches `"SHA-3({bits:int=512})"` (master `src/lib/hash/hash.cpp`; Botan 2.19
`arg_as_integer(0, 512)`): **both `"SHA-3(512)"` and bare `"SHA-3"` are SHA3-512**; `"SHA3-512"`, `"sha3-512"`,
`"SHA-3-512"` are rejected. Nested specs reach the same parser: `HMAC({hash})` calls `HashFunction::create(hash)`
(`mac.cpp`), `HKDF({prf})` goes through `kdf_create_mac_or_hash`, `PBKDF2({prf})` builds `HMAC({prf})` (`pwdhash.cpp`),
so `"HMAC(SHA-3)"`, `"HKDF(SHA-3)"`, `"PBKDF2(SHA-3)"` are SHA3-512 too. Positions are those of SHA3-256 (arg 0 of
`HashFunction::create[_or_throw]`, arg 1 of `botan_hash_init` / `botan_mac_init`, arg 0 of `KDF::create[_or_throw]`,
`get_kdf`, `PasswordHashFamily::create[_or_throw]`, `botan_kdf`, `botan_pwdhash`, arg 2 of `PK_Signer` /
`PK_Encryptor_EME` / `PK_Verifier`, `PK_Signature_Options::with_hash`). The ASN.1 OID table maps `.2.10` to
`"SHA-3(512)"`, and the PKCS#1 hash-id table matches only the exact `"SHA-3(512)"` (`pk_pad/hash_id`) - the samples use
bare `"SHA-3"` only in hash/MAC/KDF factories, not in signature paddings, where its acceptance was not verified.

Botan 2: classes `Botan::SHA_3_512`, `Botan::SHA_3(512)` (explicit ctor, no default), `Botan::HMAC(new Botan::SHA_3_512)`.
Negatives: `"Keccak-1600(512)"`, **bare `"Keccak-1600"`** (`"Keccak-1600({bits:int=512})"`), Botan 2 `Keccak_1600`
default ctor (`output_bits = 512`), `"SHA-3(256)"`, `"SHA-3(384)"`, `"SHAKE-256(512)"`, `"SHA-512"`, `"SHA-512-256"`,
`"KMAC-256(512)"`, `"BLAKE2b(512)"`, bare `"BLAKE2b"` (default 512).

### Other implementations

Facts only (verified against the headers named), no samples:

- **Mbed TLS 3.5+ / 3.6 LTS** (3.6.8 `include/mbedtls/{sha3,md}.h`, `library/md.c`, `include/psa/crypto_values.h`):
  `mbedtls_sha3(MBEDTLS_SHA3_512, ..)` (arg 0), `mbedtls_sha3_starts(&ctx, MBEDTLS_SHA3_512)` (arg 1);
  `MBEDTLS_MD_SHA3_512` (0x13) at arg 0 of `mbedtls_md_info_from_type`; `mbedtls_md_info_from_string("SHA3-512")`
  (case-sensitive, with the dash; `md.c` table `{ "SHA3-512", MBEDTLS_MD_SHA3_512 }`); `PSA_ALG_SHA3_512`
  (0x02000013) in `psa_hash_*`, `PSA_ALG_HMAC(..)` (mac), `PSA_ALG_HKDF(..)` / `PSA_ALG_PBKDF2_HMAC(..)` (KDF),
  `PSA_ALG_RSA_PSS(..)`, `PSA_ALG_ECDSA(..)`. Traps: `MBEDTLS_MD_SHA512`, `PSA_ALG_SHA_512`, **`PSA_ALG_SHAKE256_512`**
  (0x02000015, the Ed448 pre-hash for `PSA_ALG_ED448PH`).
- **libgcrypt** (`gcrypt`; 1.12.2 local): `GCRY_MD_SHA3_512` (315) at arg 0 of `gcry_md_hash_buffer[s]`, arg 1 of
  `gcry_md_open`, arg 3 of `gcry_kdf_derive(.., GCRY_KDF_PBKDF2, ..)`; `GCRY_MAC_HMAC_SHA3_512` (118) at arg 1 of
  `gcry_mac_open` (mac). Traps: `GCRY_MD_SHA512`, `GCRY_MD_SHAKE256` (317), `GCRY_MD_CSHAKE256`.
- **Nettle** (`nettle/sha3`, `nettle/nettle-meta`; 4.0 local): `sha3_512_init` (Nettle 4: `#define sha3_512_init
  sha3_init`, shared by all sizes), `sha3_512_update`, `sha3_512_digest`, `struct sha3_512_ctx` (= `sha3_ctx` in 4.0),
  `nettle_sha3_512`. No SHAKE on the 512 functions. Match `sha3_512_update` / `sha3_512_digest` / `nettle_sha3_512`.
- **wolfSSL** (master `wolfssl/wolfcrypt/sha3.h`, `wolfcrypt/src/sha3.c`, `hash.h`): `wc_InitSha3_512`,
  `wc_Sha3_512_Update/Final/Free/Reset`, `wc_Sha3_512Hash[_ex]`, `WC_SHA3_512` (also `#define SHA3_512 WC_SHA3_512`),
  `wc_HmacSetKey(&hmac, WC_SHA3_512, ..)` (mac), `WC_HASH_TYPE_SHA3_512`; compat `SHA3_512_Init/Update/Final`,
  `EVP_sha3_512`. `wc_Sha3_SetFlags(.., WC_HASH_SHA3_KECCAK256)` is **not** a trap for 512 (padding switch is gated on
  the SHA3-256 object). Build macro `WOLFSSL_NOSHA3_512` - not a use.
- **Windows CNG** (`bcrypt`; learn.microsoft.com, mingw-w64 master `bcrypt.h`): `BCRYPT_SHA3_512_ALGORITHM` =
  `L"SHA3-512"` at arg 1 of `BCryptOpenAlgorithmProvider` (HMAC with `BCRYPT_ALG_HANDLE_HMAC_FLAG`),
  `BCRYPT_SHA3_512_ALG_HANDLE` (0x3D1) and `BCRYPT_HMAC_SHA3_512_ALG_HANDLE` (0x401, mac) at arg 0 of `BCryptHash` /
  `BCryptCreateHash`. mingw-w64 has the handles, not the string macro.
- **Boost.Hash2** (`boost/hash2/sha3`; develop): `boost::hash2::sha3_512` (`keccak_base<0x06, 1024, 512>`),
  `hmac_sha3_512` (mac). Traps: `keccak_512`, `hmac_keccak_512`, `shake_256`.
- **libsodium**: no SHA-3. `crypto_hash` / `crypto_hash_sha512` / `crypto_auth_hmacsha512` are SHA-512 (label SHA-512).

## False-positive traps

- **Keccak-512 (pre-FIPS padding 0x01)**: OpenSSL `"KECCAK-512"`, `CryptoPP::Keccak_512` / `Keccak_Final<64>`, Qt
  `Keccak_512` and `Sha3_512` under `QT_SHA3_KECCAK_COMPAT`, Botan `"Keccak-1600(512)"` / bare `"Keccak-1600"` /
  Botan 2 `Keccak_1600` default, Boost.Hash2 `keccak_512`, stbrumme `Keccak(Keccak::Keccak512)`, ethash `keccak512*`,
  SHA3IUF `sha3_SetFlags(.., SHA3_FLAGS_KECCAK)` / `sha3_HashBuffer(512, SHA3_FLAGS_KECCAK, ..)`, XKCP
  `Keccak_HashInitialize(.., 0x01)`. Version traps: Crypto++ 5.6.2-5.6.3 `SHA3_512`, Qt 5.0-5.9.1 `Sha3_512`.
- **SHA-512 (one character away)**: `EVP_sha512`, `"SHA512"`, `"SHA2-512"`, `"SHA-512"`, `CryptoPP::SHA512`,
  `QCryptographicHash::Sha512`, `MBEDTLS_MD_SHA512`, `GCRY_MD_SHA512`, libsodium `crypto_hash_sha512`; plus SHA-512/256
  (`EVP_sha512_256`, `"SHA2-512/256"`, `"SHA-512-256"`). A regex like `[Ss][Hh][Aa]_?3?_?512` is wrong.
- **SHAKE256 with a 512-bit output / cSHAKE / KMAC**: `EVP_shake256` + 64-byte XOF, `"SHAKE-256(512)"`,
  `CryptoPP::SHAKE256(64)`, tiny_sha3 `shake256_init`, XKCP `SHAKE256(out, 64, ..)`, `PSA_ALG_SHAKE256_512`,
  `GCRY_MD_SHAKE256`, `"KMAC-256"`; Ed448 (`EVP_PKEY_ED448`, `"ED448"`) hashes with SHAKE256.
- **Same 64-byte digest**: BLAKE2b-512 (`EVP_blake2b512`, `"BLAKE2B-512"`, Botan `"BLAKE2b"`, Crypto++ `BLAKE2b`, Qt
  `Blake2b_512`), Whirlpool.
- **Other SHA-3 sizes**: `EVP_sha3_384`, `"SHA3-256"`, `Sha3_384`, `"SHA-3(256)"`, stbrumme default `SHA3` (256),
  `sha3(.., 32)`, `sha3_Init384`.
- **Combined names owned by other labels**: `"RSA-SHA3-512"`, `"id-rsassa-pkcs1-v1_5-with-sha3-512"` (resolvable by
  `EVP_get_digestbyname`), `NID_RSA_SHA3_512`, `NID_ecdsa_with_SHA3_512`, `NID_dsa_with_SHA3_512`; `SHA3-512withPICNIC`
  (Picnic); PQC parameter sets (`"ML-DSA-87"`, `"SLH-DSA-SHAKE-256f"`).
- **Not a use**: comparisons (`EVP_MD_is_a(md, "SHA3-512")`, `== NID_sha3_512`, `algorithm() == Sha3_512`), size
  queries (`hashLength(Sha3_512)`, `SHA3_512::DIGESTSIZE`, `WC_SHA3_512_DIGEST_SIZE`), capability checks, build macros
  (`OPENSSL_NO_SHA3`, `MBEDTLS_SHA3_C`, `WOLFSSL_NOSHA3_512`), `NID_hmac_sha3_512` (PRF OID).
- **Rejected strings that look right**: OpenSSL `"SHA3_512"`, `"SHA-3-512"`, `"SHA-3(512)"`, `"SHA-3"`; Botan
  `"SHA3-512"`; Mbed TLS `"SHA3_512"` / `"sha3-512"`.
- **User identifiers**: `"sha3-512"` JSON keys / multihash names, user enums `HashKind::Sha3_512`, user functions
  `sha3_512(..)` wrapping ethash Keccak-512.

## Suggested detection rules (LIM terms; suggestion, not a config)

The SHA3-256 rules with 512 substituted, except where marked **(512)**. All rules: `"algorithm": "SHA3-512"`;
`CryptoFunction` as for SHA3-256 (`mac` inside HMAC, unset inside KDFs, `digest` otherwise).

- **Crypto++**: type reference `CryptoPP::SHA3_512` / bare `SHA3_512` under a `cryptopp/*` or `crypto++/*` include, and
  `SHA3_Final<64>`. Exclude `::DIGESTSIZE` / `::BLOCKSIZE`. Never `Keccak_512`, `Keccak_Final<...>`, `SHAKE256`,
  `SHA3`, `SHA512`, `BLAKE2b`.
- **OpenSSL**: `Methods` `EVP_sha3_512` (also as a bare identifier). String rules with `(?i)^(SHA3)-512$` plus OID
  `^(2\.16\.840\.1\.101\.3\.4\.2\.10)$` at the SHA3-256 positions (arg 1 of `EVP_MD_fetch` / `EVP_Q_digest`, arg 0 of
  `EVP_get_digestbyname`, arg 3 of `EVP_Q_mac`, arg 2 of `EVP_DigestSignInit_ex` / `EVP_DigestVerifyInit_ex`, arg 1 of
  `EVP_PKEY_CTX_set_rsa_oaep_md_name` / `_set_rsa_mgf1_md_name`, arg 1 of `OSSL_PARAM_construct_utf8_string`);
  identifiers `^(?:SN|LN)_(sha3_512)$`, `^OSSL_DIGEST_NAME_(SHA3_512)$`, `^NID_(sha3_512)$` (arg 0 of
  `EVP_get_digestbynid`). Never `"KECCAK-512"`, `EVP_sha512`, `EVP_blake2b512`, `"RSA-SHA3-512"`,
  `NID_RSA_SHA3_512`, `NID_hmac_sha3_512`.
- **Qt**: identifier pattern `^(?:\w+::)*(Sha3_512|RealSha3_512)$` at the SHA3-256 positions; optional suppression of
  `Sha3_512` when the file `#define`s `QT_SHA3_KECCAK_COMPAT`. Never `Keccak_512`, `Sha512`, `Blake2b_512`.
- **Standalone**: `sha3` include: `sha3_Init512`, `sha3_Init` with arg 1 `^512$`, `sha3_HashBuffer` with arg 0 `^512$`
  and arg 1 not `SHA3_FLAGS_KECCAK` (suppress when the function calls `sha3_SetFlags(.., SHA3_FLAGS_KECCAK)`); `sha3`
  with arg 3 `^64$` / `sha3_init` with arg 1 `^64$` **(512: bytes; no SHAKE suppression needed)**; class `SHA3`
  constructed with `SHA3::Bits512` only **(512: the no-argument form is SHA3-256)**, without a Crypto++ include.
  `SimpleFIPS202` include: `SHA3_512`. `KeccakHash` include: macro `Keccak_HashInitialize_SHA3_512`, or
  `Keccak_HashInitialize` with args `576, 1024, 512, 0x06`. Nothing from `ethash/*`.
- **Botan (512)**: string pattern `^(SHA-3)(?:\(512\))?$` (bare `"SHA-3"` included) at arg 0 of
  `HashFunction::create[_or_throw]`, arg 1 of `botan_hash_init`, arg 2 of `PK_Signer` (ECDSA), arg 0 of
  `PK_Signature_Options::with_hash`; nested pattern `^\w+\((SHA-3)(?:\(512\))?[,)]` at the SHA3-256 nested positions
  (`HMAC(...)` mac, `HKDF(...)` / `PBKDF2(...)` KDF, `PSS(...)`, `PKCS1v15(...)`, `EMSA_PKCS1(...)`, `OAEP(...)`).
  Botan 2 types `Botan::SHA_3_512`, and `Botan::SHA_3` with ctor arg `^512$`. Never `Keccak-1600` (any form),
  `Keccak_1600`, `SHAKE-256(512)`, `BLAKE2b`. Import gate `botan/*`.

## Compile checks

| Sample | Checked how |
|---|---|
| `openssl/sha3_512_evp.cpp`, `sha3_512_mac_kdf.cpp`, `not_sha3_512.cpp` | `c++ -std=c++20 -fsyntax-only -Wall -Wno-deprecated-declarations` against Homebrew OpenSSL 3.5.2: clean. Every accepted/rejected name, SHA3-512 vs Keccak-512 digests, HMAC/EVP_Q_mac agreement, HKDF and PBKDF2 verified by a runtime probe against libcrypto 3.5.2 |
| `openssl/sha3_512_boringssl_awslc.cpp` | same flags against BoringSSL main `include/` (f24cd3c) and AWS-LC main `include/` (90c8f07; compiles the `EVP_keccak256` branch): clean |
| `cryptopp/*.cpp` | against Crypto++ 8.9.0 headers: clean |
| `botan/sha3_512_botan3.cpp`, `sha3_512_botan_ffi.cpp`, `not_sha3_512.cpp` | against Botan 3.14 headers: clean. Spec strings (incl. bare `"SHA-3"`, `"Keccak-1600"`, `"BLAKE2b"` defaults) checked against master `hash.cpp`/`mac.cpp`/`kdf.cpp`/`pwdhash.cpp` (not run) |
| `botan/sha3_512_botan2_legacy.cpp` | `-std=c++17` against Botan 2.19 headers: clean (only "header will be made internal" pragma warnings) |
| `qt/*.cpp` | **not compiled against Qt** (no Qt locally); syntax-checked against the same hand-written stub headers as sha3-256 (qtbase v6.10.1 signatures and the real `QT_SHA3_KECCAK_COMPAT` enum block; the `static_assert` in `not_sha3_512_keccak_compat.cpp` passes) |
| `standalone/*/*.cpp` | against the upstream headers copied next to them (SHA3IUF, tiny_sha3, stbrumme, ethash verbatim; XKCP trimmed to declarations): clean |

`CMakeLists.txt` files were not exercised. Mbed TLS, libgcrypt, Nettle, wolfSSL, Windows CNG and Boost.Hash2 facts were
checked against headers/sources only (no samples).

## Sources

- SHA3-256 research and its sources: [`../sha3-256/RESEARCH.md`](../sha3-256/RESEARCH.md#sources).
- OpenSSL: local `/opt/homebrew/opt/openssl@3/include/openssl/{evp,obj_mac,core_names}.h` (3.5.2), runtime probe
  against libcrypto 3.5.2; https://docs.openssl.org/3.5/man7/EVP_MD-SHA3/, https://docs.openssl.org/3.5/man7/EVP_MD-KECCAK/
- BoringSSL / AWS-LC: https://github.com/google/boringssl/blob/main/include/openssl/digest.h,
  https://github.com/aws/aws-lc/blob/main/include/openssl/digest.h, `.../nid.h`
- Crypto++ 8.9.0: https://github.com/weidai11/cryptopp/tree/CRYPTOPP_8_9_0 (`sha3.h`, `keccak.h`, `shake.h`, `blake2.h`)
- Qt: https://github.com/qt/qtbase/blob/v6.10.1/src/corelib/tools/qcryptographichash.h,
  https://doc.qt.io/qt-6/qcryptographichash.html
- Botan: https://github.com/randombit/botan/blob/master/src/lib/hash/hash.cpp, `.../src/lib/mac/mac.cpp`,
  `.../src/lib/kdf/kdf.cpp`, `.../src/lib/pbkdf/pwdhash.cpp`, `.../src/lib/pk_pad/hash_id/hash_id.cpp`,
  `.../src/lib/asn1/static_oids.cpp`, `.../src/lib/hash/keccak/info.txt`; Botan 2.19 `build/include/botan/{sha3,keccak}.h`
- Standalone: https://github.com/brainhub/SHA3IUF/blob/master/sha3.h; https://github.com/mjosaarinen/tiny_sha3/blob/master/sha3.c;
  https://github.com/XKCP/XKCP/blob/master/lib/high/Keccak/FIPS202/KeccakHash.h, `.../SimpleFIPS202.h`;
  https://github.com/stbrumme/hash-library/blob/master/sha3.h, `.../keccak.h`;
  https://github.com/chfast/ethash/blob/master/include/ethash/keccak.hpp
- Mbed TLS 3.6.8: https://github.com/Mbed-TLS/mbedtls/tree/mbedtls-3.6.8 (`include/mbedtls/{sha3,md}.h`, `library/md.c`,
  `include/psa/crypto_values.h`)
- libgcrypt / Nettle: local `/opt/homebrew/include/gcrypt.h` (1.12.2), `/opt/homebrew/include/nettle/{sha3,nettle-meta}.h` (4.0)
- wolfSSL: https://github.com/wolfSSL/wolfssl/blob/master/wolfssl/wolfcrypt/sha3.h, `.../wolfcrypt/src/sha3.c`,
  `.../wolfssl/wolfcrypt/hash.h`
- Windows: https://learn.microsoft.com/en-us/windows/win32/seccng/cng-algorithm-identifiers,
  https://learn.microsoft.com/en-us/windows/win32/seccng/cng-algorithm-pseudo-handles; mingw-w64 master `bcrypt.h`
- Boost.Hash2: https://github.com/boostorg/hash2/blob/develop/include/boost/hash2/sha3.hpp
- GitHub code search counts: `gh api search/code` (legacy code search), 2026-12-26.
- LIM parity: `src/Lim.Common/Resources/FrameworkUsagesExtractors/{Go.Go,Java.,Kotlin.,Scala.,Node.,Python.,Rust.,Dotnet.}Sha3512CryptographyAlgorithm.json`,
  `Dotnet.HmacSha3512CryptographyAlgorithm.json`, `Node.RsaSignature.json`, `Kotlin.Picnic.json`.
