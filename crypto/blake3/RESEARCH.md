# BLAKE3 from C++ - detection research

## Summary

BLAKE3 (O'Connor, Aumasson, Neves, Wilcox-O'Hearn, 2020) is a hash function built from a 7-round BLAKE2s compression
function arranged as a Merkle tree of 1024-byte chunks (64-byte blocks). It has a default 32-byte (256-bit) output, is
an XOF (any output length, seekable), and has three modes on one primitive: **hash**, **keyed_hash** (a 32-byte key, used
as a MAC/PRF) and **derive_key** (a hardcoded context string plus input key material, used as a KDF). It is not a NIST
or ISO standard; it has no OpenSSL NID and no IANA/NIST OID (BouncyCastle's private OID `1.3.6.1.4.1.1722.12.2.3.8`,
used by the Java configs, is not recognised by OpenSSL). In C++ it appears as a fast content hash (build caches such as
ccache and LLVM CAS, deduplication, content-addressed storage, Merkle trees), as a MAC via keyed mode, and as a KDF via
derive_key. LIM label: `"algorithm": "BLAKE3"`.

**The dominant fact for C++: no mainstream crypto library implements BLAKE3.** OpenSSL (3.0-3.6 and master), BoringSSL,
AWS-LC, LibreSSL, Crypto++ (8.9.0 and master), Botan (3.x; BLAKE3 is only in `doc/dev_ref/todo.rst`), wolfSSL,
libsodium, libgcrypt, Nettle, Mbed TLS, Qt, Boost.Hash2, Poco, Abseil, Folly, Monocypher, HACL* and Windows CNG all have
BLAKE2 at most. C++ code gets BLAKE3 from the **official C implementation** (`blake3.h`, packaged as libblake3 or
vendored), from **LLVM's** copy (`llvm::BLAKE3`, `llvm_blake3_*`), or from the small **cryptopp-modern** fork. In all
three the algorithm is named by a symbol, never by a string argument.

Parity with existing configs (`{Java,Kotlin,Scala,Python}.Blake3CryptographyAlgorithm.json`):
- Java/Kotlin/Scala match the import `org.bouncycastle.crypto.digests.Blake3Digest` and `org.apache.commons.codec.digest.Blake3`
  (both cover hash, keyed and derive_key modes - BC selects the mode through `Blake3Parameters.key(...)` /
  `.context(...)`; commons-codec through `Blake3.initHash()` / `initKeyedHash(key)` / `initKeyDerivationFunction(ctx)`),
  plus `MessageDigest.getInstance` / `DigestUtils.getDigest` with `^(BLAKE3)-256$`, `^(blake3)-256$` and the BC OID.
- Python matches import `blake3` and `blake3.blake3(...)` regardless of `key=` / `derive_key_context=`.
- **So every mode is labeled BLAKE3**, with no distinguishing property. No BLAKE3 config sets `CryptoFunction`,
  `KeyLength` or an output length. The samples mark `CryptoFunction=digest` (hash), `mac` (keyed) and unset (derive_key)
  only to stay consistent with the SHA-256 / SHA3-256 C++ research; it is optional.
- No config labels BLAKE2b/BLAKE2s or the original BLAKE as BLAKE3.

Traps: **BLAKE2b / BLAKE2s / BLAKE2X** (everywhere: OpenSSL, Crypto++, Botan, libsodium `crypto_generichash`, Qt,
Boost.Hash2, Folly `Blake2xb`), the **original BLAKE** (SHA-3 finalist; sphlib `sph_blake256` in coin miners), the
`BLAKE3_*` size/version macros, and `blake3`/`BLAKE3` in user identifiers and configuration strings (hash-type options,
LLVM `GlobalTypeHashAlg::BLAKE3`, CAS schema names). See [False-positive traps](#false-positive-traps).

## Libraries chosen

GitHub code-search counts (`"<query>" language:C++`, legacy code search, 2026-12-26; token search, counts include vendored
copies of the libraries themselves): `"blake3.h"` 3784, `blake3_hasher_init` 1246 (C: 1908), `"llvm/Support/BLAKE3.h"`
721, `TruncatedBLAKE3` 539, `llvm::BLAKE3` 363, `llvm_blake3_hasher_init` 147, `blake3_hasher_init_keyed` 137,
`blake3_hasher_init_derive_key` 86, `blake3_hasher_finalize_seek` 64, `blake3_hasher_update_tbb` 16,
`"cryptopp/blake3.h"` 14, `CryptoPP::BLAKE3` 0. For the traps: `BLAKE2b cryptopp` 4416, `sph_blake256_init` 154.

| Library | Version checked | Header(s) (as LIM sees them) | Why chosen |
|---|---|---|---|
| Official BLAKE3 C implementation (libblake3; vendored copies) | 1.8.9 (2026-12-01) `c/blake3.h`, `c/blake3.c`, `c/README.md`, `c/CMakeLists.txt` | `blake3` (`<blake3.h>` / `"blake3.h"`; vendored e.g. `third_party/blake3/blake3`, `blake3/c/blake3`) | The reference API; by far the most used (1246 C++ / 1908 C hits); packaged by Debian/Ubuntu (`libblake3-dev`), Fedora, Homebrew, vcpkg, Conan; vendored by ccache and many others |
| LLVM Support (C++ wrapper + prefixed C API) | LLVM 19.1.7 headers (Homebrew, local) and main / release/23.x (2026-12) | `llvm/Support/BLAKE3`, `llvm-c/blake3`, `llvm/Support/HashBuilder` | 700+ hits; the only C++-native BLAKE3 API in a major project (LLVM, clang, lld, Swift, CAS) |
| cryptopp-modern (Crypto++ fork) | tag 2026.12.0 (BLAKE3 since 2025.11.0) | `cryptopp/blake3` | The only C++ crypto *library* with BLAKE3; same `CryptoPP` namespace and header path as Crypto++, so a `CryptoPP::BLAKE3` match is meaningful. Small (39 stars, 14 hits) - included because fewer than 5 libraries implement BLAKE3 |

No other library qualifies (see [Libraries without BLAKE3](#libraries-without-blake3)). Small C++ reimplementations exist
(e.g. `pysco68/blake3pp`, `itzmeanjan/blake3` SYCL, a C++23 module wrapper of the C API) with a few stars each; they are
not covered. Bindings to the Rust `blake3` crate from C++ (cxx/FFI) are project-specific and also not covered.

## BLAKE3 facts shared by all APIs

| Fact | Value | Where it shows in C++ |
|---|---|---|
| Default output | 32 bytes | `BLAKE3_OUT_LEN`, `LLVM_BLAKE3_OUT_LEN`, `CryptoPP::BLAKE3::DIGESTSIZE` |
| Output length | any (XOF); shorter outputs are prefixes of longer ones | runtime `out_len` of `*_finalize` / `*_finalize_seek`; LLVM template arg `N` of `final<N>` / `hash<N>` / `TruncatedBLAKE3<N>`; Crypto++ ctor `digestSize` (1..1024) |
| Key (keyed_hash) | exactly 32 bytes | `BLAKE3_KEY_LEN`, `LLVM_BLAKE3_KEY_LEN`, `BLAKE3_Info::DEFAULT_KEYLENGTH` |
| Context (derive_key) | hardcoded, globally unique string, recommended `"[application] [commit timestamp] [purpose]"` | C string (`*_init_derive_key`), bytes (`*_init_derive_key_raw`), Crypto++ `const char*` ctor |
| Mode | hash / keyed_hash / derive_key | chosen by **which init function / ctor overload** is called; update and finalize are mode-independent |

Detection rules common to all three:
- The algorithm is always in the symbol (`blake3_*`, `llvm_blake3_*`, `llvm::BLAKE3`, `CryptoPP::BLAKE3`); there are no
  string-named lookups to parse. A string `"BLAKE3"` given to OpenSSL/Botan returns NULL/throws (verified for OpenSSL
  3.5.2: `EVP_MD_fetch`, `EVP_get_digestbyname`, `EVP_MAC_fetch`, `EVP_KDF_fetch` with `BLAKE3`, `blake3`, `BLAKE3-256`,
  the BC OID - all NULL).
- Every `blake3_hasher_*` / `llvm_blake3_hasher_*` function is BLAKE3-only, so **update/finalize/reset alone are valid
  signals** (ccache initializes a member hasher in the constructor and only calls update/finalize elsewhere).
- Mode (if reported) comes from the init symbol: `*_init` -> hash, `*_init_keyed` / `init_keyed` / Crypto++ `(byte*,
  size_t)` ctor / `SetKey` -> keyed, `*_init_derive_key[_raw]` / Crypto++ `(const char*)` ctor -> derive_key.
- Regex anchor: `blake3` / `BLAKE3` exactly. `(?i)blake` or `BLAKE\w*` catches BLAKE2 and original BLAKE.

## Per-library detection facts

### Official BLAKE3 C implementation (libblake3) 1.8.9

Samples: `reference-c/blake3_reference_c.cpp`, `reference-c/content_hash.h`, `reference-c/content_hash.cpp`,
`reference-c/not_blake3.cpp`. `reference-c/blake3.h` is a verbatim copy of the upstream 1.8.9 header.

Include: `blake3` (installed at the include root by CMake 1.4+, pkg-config `libblake3`, CMake package `BLAKE3`, target
`BLAKE3::blake3`; vcpkg/Conan port `blake3`). Vendored copies keep the file name `blake3.h` under any directory, so match
an include whose last path component is `blake3`. All symbols are global `extern "C"` functions (no namespace, no
classes, no templates).

| Symbol | Signature (1.8.9) | Meaning |
|---|---|---|
| `blake3_hasher_init` | `void (blake3_hasher *self)` | hash mode |
| `blake3_hasher_init_keyed` | `void (blake3_hasher *self, const uint8_t key[BLAKE3_KEY_LEN])` | keyed_hash (MAC), 32-byte key |
| `blake3_hasher_init_derive_key` | `void (blake3_hasher *self, const char *context)` | derive_key, C-string context (arg 1) |
| `blake3_hasher_init_derive_key_raw` | `void (blake3_hasher *self, const void *context, size_t context_len)` | derive_key, byte context |
| `blake3_hasher_update` | `void (blake3_hasher *self, const void *input, size_t input_len)` | any mode |
| `blake3_hasher_update_tbb` | same as update; declared only `#if defined(BLAKE3_USE_TBB)` (since 1.7.0) | any mode, oneTBB multithreaded |
| `blake3_hasher_finalize` | `void (const blake3_hasher *self, uint8_t *out, size_t out_len)` | output length = arg 2 (runtime) |
| `blake3_hasher_finalize_seek` | `void (const blake3_hasher *self, uint64_t seek, uint8_t *out, size_t out_len)` | XOF at an offset |
| `blake3_hasher_reset` | `void (blake3_hasher *self)` | restart, keeps mode and key |
| `blake3_version` | `const char *(void)` | **not a use** |
| `blake3_hasher`, `blake3_chunk_state` | typedef'd structs | type only - not a use by itself |
| `BLAKE3_VERSION_STRING` ("1.8.9"), `BLAKE3_KEY_LEN` 32, `BLAKE3_OUT_LEN` 32, `BLAKE3_BLOCK_LEN` 64, `BLAKE3_CHUNK_LEN` 1024, `BLAKE3_MAX_DEPTH` 54 | macros | **not a use**; `BLAKE3_API`, `BLAKE3_DLL`, `BLAKE3_USE_TBB` are build macros |

C++ shapes in the samples: stack `blake3_hasher` + calls; `std::make_unique<blake3_hasher>()` + `.get()`; function pointer
`HasherInit init = &blake3_hasher_init;` then `init(&h)`; a macro `#define B3_START(h) blake3_hasher_init(h)`; the init
inside a function template and inside a lambda; `constexpr const char *kContext` propagated to `_init_derive_key`; a
wrapper class with a `blake3_hasher` member (ccache `src/ccache/hash.cpp` shape: init in the constructor, update and
finalize in other member functions); TBB update under `#if defined(BLAKE3_USE_TBB)`.

Vendored library sources: `blake3.c`, `blake3_dispatch.c`, `blake3_portable.c`, `blake3_{sse2,sse41,avx2,avx512,neon}.c`
and the only C++ file `blake3_tbb.cpp` define these functions and internal helpers (`blake3_compress_in_place`,
`blake3_compress_xof`, `blake3_hash_many`, `blake3_xof_many`, `blake3_compress_subtree_wide`, `blake3_simd_degree`,
`blake3_compress_subtree_wide_join_tbb`). `blake3.c` itself calls `blake3_hasher_init_derive_key_raw` and the update/
finalize functions internally. Matches inside a vendored copy are true (it is a BLAKE3 implementation); if they are
unwanted, skip function *definitions* and files named `blake3*.c` / `blake3_tbb.cpp`.

### LLVM Support (llvm::BLAKE3 and llvm_blake3_*)

Samples: `llvm/blake3_llvm.cpp`, `llvm/blake3_llvm_c_api.cpp`, `llvm/blake3_llvm_keyed.cpp`, `llvm/not_blake3.cpp`.

Includes: `llvm/Support/BLAKE3` (C++; LLVM 15+, added 2022-03), `llvm-c/blake3` (C), often together with
`llvm/Support/HashBuilder`. The C API is the upstream BLAKE3 C API (version string `1.3.1` in LLVM 19, `1.8.2` on main)
with every symbol prefixed: `llvm_blake3_hasher_init`, `_init_keyed`, `_init_derive_key`, `_init_derive_key_raw`,
`_update`, `_finalize`, `_finalize_seek`, `_reset`, `llvm_blake3_version`, type `llvm_blake3_hasher`, macros
`LLVM_BLAKE3_{VERSION_STRING,KEY_LEN,OUT_LEN,BLOCK_LEN,CHUNK_LEN,MAX_DEPTH}`. No TBB variant. Inside LLVM's own tree
`llvm/lib/Support/BLAKE3/llvm_blake3_prefix.h` `#define`s the unprefixed names to the prefixed ones, so vendored LLVM
trees contain both spellings.

C++ wrapper, namespace `llvm` (all inline in the header):

| Symbol | Notes |
|---|---|
| class `llvm::BLAKE3` | ctor calls `init()`; members `init()`, `update(ArrayRef<uint8_t>)`, `update(StringRef)`, `template<size_t N=32> final(BLAKE3Result<N>&)`, `template<size_t N=32> BLAKE3Result<N> final()`, `result<N>()`, `static hash<N>(ArrayRef<uint8_t>)` |
| `llvm::BLAKE3::init_keyed(ArrayRef<uint8_t> Key)` | **LLVM 23+ only** (commit b1036aded3, 2026-03, PR #185939; on release/23.x, not release/22.x). Keyed mode; the key is not length-checked |
| class template `llvm::TruncatedBLAKE3<N>` | derives from `BLAKE3`; fixes output N bytes for `final()`/`result()`. Typical: `HashBuilder<TruncatedBLAKE3<8>, llvm::endianness::little>`, CodeView global type hashes, CAS `"BLAKE3.16"` |
| alias template `llvm::BLAKE3Result<N>` | `std::array<uint8_t, N>`; storage only - **not a use by itself** |

No derive_key in the C++ wrapper (only the C API). Output length lives in the template argument (`hash<8>`,
`TruncatedBLAKE3<16>`) - default 32. Shapes: `llvm::BLAKE3 Hasher;` + `update` + `final`; static `BLAKE3::hash(data)`;
`auto h = llvm::BLAKE3();`; `std::make_unique<llvm::BLAKE3>()`; `using HasherT = BLAKE3;` (LLVM CAS
`BuiltinCASContext.h` does exactly this); `TruncatedBLAKE3<N>` as a `HashBuilder` template argument; a `BLAKE3` data
member; unqualified `BLAKE3` under `using namespace llvm;` (LLVM's own code style).

Method names `update` / `final` / `result` / `init` are shared with `llvm::SHA1`, `llvm::SHA256`, `llvm::MD5` and any
`HashBuilder` hasher: match the **type** (`llvm::BLAKE3` / `llvm::TruncatedBLAKE3`, construction, static `hash`, template
argument, alias target), or methods only when the receiver resolves to those types.

### cryptopp-modern 2026.12.0

Samples: `cryptopp-modern/blake3_cryptopp_modern.cpp`, `cryptopp-modern/not_blake3.cpp`.

Include: `cryptopp/blake3` (install prefix `cryptopp`, configurable via `CRYPTOPP_INCLUDE_PREFIX`; CMake package
`cryptopp-modern`, target `cryptopp::cryptopp`, pkg-config `libcryptopp` and `cryptopp-modern`). **Upstream Crypto++
(weidai11/cryptopp 8.9.0 and master) has no BLAKE3**; only this fork defines `CryptoPP::BLAKE3`.

`class CryptoPP::BLAKE3 : public SimpleKeyingInterfaceImpl<MessageAuthenticationCode, BLAKE3_Info>` (so it is also a
`HashTransformation`); `StaticAlgorithmName()` = `"BLAKE3"`, `AlgorithmName()` = `"BLAKE3-" + bits` (e.g.
`"BLAKE3-256"`); `DIGESTSIZE` 32, `BLOCKSIZE` 64, `CHUNKSIZE` 1024, key length fixed 32. One class, mode by ctor:

| Constructor | Mode | Notes |
|---|---|---|
| `BLAKE3(unsigned int digestSize = 32)` | hash | digestSize 1..1024 bytes; `BLAKE3 h;`, `BLAKE3 h(64);` |
| `BLAKE3(const byte *key, size_t keyLength, unsigned int digestSize = 32)` | keyed_hash | keyLength must be 32 (throws `InvalidKeyLength`); `SecByteBlock` converts to `const byte*` |
| `BLAKE3(const char *context, unsigned int digestSize = 32)` | derive_key | context string literal |
| any instance + `SetKey(key, 32)` | switches to keyed | discards buffered input |

Use positions as for other Crypto++ hashes: local/member/temporary + `CalculateDigest` / `Update` / `Final` /
`TruncatedFinal` / `VerifyDigest`; `HashFilter(h, ...)`, `HashVerificationFilter(mac, ...)`;
`std::make_unique<CryptoPP::BLAKE3>()` as `HashTransformation`; `using FastHash = CryptoPP::BLAKE3;`; template argument
`hex_digest<CryptoPP::BLAKE3>(...)`; bare `BLAKE3` under `using namespace CryptoPP;`. No `HMAC<BLAKE3>`/`HKDF<BLAKE3>`
shapes are meaningful (BLAKE3 is keyed natively). The name-based factory (`ObjectFactoryRegistry<...>::CreateObject("BLAKE3")`)
is registered only in the fork's test suite (`regtest1.cpp`, `regtest2.cpp`), not the library - not worth matching.
Not uses: `BLAKE3::DIGESTSIZE` / `BLOCKSIZE` / `CHUNKSIZE`, `BLAKE3_Info`, `BLAKE3_State`, `BLAKE3_ChunkState`,
`StaticAlgorithmName()` comparisons.

### Libraries without BLAKE3

Checked 2026-12-26 (GitHub repo code search for `blake3` = 0 hits, or directory listings / local headers):
- **OpenSSL** master `providers/implementations/digests/` (blake2b/blake2s only; also checked 3.5.2 runtime), **BoringSSL**
  main, **AWS-LC** main, **LibreSSL** portable: no BLAKE3. OpenSSL has `BLAKE2B-512` / `BLAKE2b512`, `BLAKE2S-256` /
  `BLAKE2s256`, `EVP_blake2b512()`, `EVP_blake2s256()`, MACs `BLAKE2BMAC` / `BLAKE2SMAC` (all traps).
- **Crypto++** upstream: `BLAKE2b`, `BLAKE2s` (`cryptopp/blake2.h`) only. **Botan**: `"BLAKE2b(<bits>)"`, `"BLAKE2s(<bits>)"`,
  `"BLAKE2bMAC(<bits>)"`; BLAKE3 only in `doc/dev_ref/todo.rst`. **wolfSSL**: `wc_InitBlake2b/2s` only.
- **libsodium**: `crypto_generichash*` = BLAKE2b, `crypto_kdf_*` = BLAKE2b-based (both traps). **libgcrypt**: `GCRY_MD_BLAKE2B_*`,
  `GCRY_MD_BLAKE2S_*` only. **Nettle** 4.0: no BLAKE (local headers). **Mbed TLS**: none.
- **Qt** dev `QCryptographicHash`: `Blake2b_160/256/384/512`, `Blake2s_128/160/224/256` only.
- **Boost.Hash2**: `boost/hash2/blake2.hpp` (`blake2b_512`, `blake2s_256`) only. **Folly**: `folly/experimental/crypto/Blake2xb.h`
  (BLAKE2Xb, LtHash) only. **Poco**, **Abseil**, **Monocypher**, **HACL\*** (Blake2b/Blake2s), Windows CNG, Apple
  CommonCrypto: none.

## False-positive traps

- **BLAKE2 family** (the main risk, 4000+ Crypto++ hits alone): OpenSSL `EVP_blake2b512`, `EVP_blake2s256`,
  `"BLAKE2B-512"`, `"BLAKE2BMAC"`; Crypto++ `CryptoPP::BLAKE2b` / `BLAKE2s` (keyed ctors look like BLAKE3 keyed);
  Botan `"BLAKE2b(256)"`; libsodium `crypto_generichash`, `crypto_generichash_blake2b_*`, `crypto_kdf_derive_from_key`;
  Qt `QCryptographicHash::Blake2b_256` / `Blake2s_256`; Boost.Hash2 `blake2b_512`; Folly `Blake2xb`; libb2
  `blake2b(...)`; wolfSSL `wc_Blake2b*`; libgcrypt `GCRY_MD_BLAKE2B_256`. BLAKE3 reuses the BLAKE2s compression and IV,
  so vendored BLAKE3 sources mention BLAKE2s in comments - irrelevant to symbol matching.
- **Original BLAKE** (SHA-3 finalist): sphlib `sph_blake224/256/384/512[_init|_close]`, `sph_blake256_context`,
  `SPH_SIZE_blake256`; Decred/miner `blake256`, `blake256r8`, `blake2b` (Siacoin), `blakecoin`. Never BLAKE3.
- **Constants and version queries**: `BLAKE3_OUT_LEN`, `BLAKE3_KEY_LEN`, `BLAKE3_BLOCK_LEN`, `BLAKE3_CHUNK_LEN`,
  `BLAKE3_MAX_DEPTH`, `BLAKE3_VERSION_STRING`, `blake3_version()`, the `LLVM_`/`llvm_` equivalents, `CryptoPP::BLAKE3::DIGESTSIZE`,
  `sizeof(blake3_hasher)`, `llvm::BLAKE3Result<N>` used as storage.
- **Tags and configuration strings**: LLVM `llvm::codeview::GlobalTypeHashAlg::BLAKE3`, CAS schema names `"BLAKE3"`,
  `"BLAKE3.16"`; hash-type options (`--hash=blake3`, ccache-style `hash_type`), multihash name `"blake3"` (code 0x1e),
  user enums `HashAlgorithm::Blake3`, fields `blake3_digest_hex`, prefixes `"blake3:"`, and user functions named
  `compute_blake3_hex(...)` / `blake3sum`. A user function whose name contains `blake3` is not a library symbol: require
  the exact library function names.
- **Strings passed to libraries that lack BLAKE3**: `EVP_MD_fetch(.., "BLAKE3", ..)`, `EVP_get_digestbyname("blake3")`,
  `Botan::HashFunction::create("BLAKE3")` - NULL/nullptr at runtime. Do not port the Java `^(BLAKE3)-256$` rule to C++.
- **Shared method names**: `update` / `final` / `result` / `init` on `llvm::SHA256`, `llvm::SHA1`, `llvm::MD5`;
  `Update` / `Final` / `CalculateDigest` on every Crypto++ hash. Match the BLAKE3 type, not the method name.

## Suggested detection rules (LIM terms; suggestion, not a config)

All rules: `"algorithm": "BLAKE3"`; no other property needed for parity (optional `CryptoFunction`: `digest` for hash
mode, `mac` for keyed, unset for derive_key).

- **Official C API**: import gate = any include whose last component is `blake3` (`blake3`, `third_party/blake3/blake3`, ...).
  `Methods` (no Class): `blake3_hasher_init`, `blake3_hasher_init_keyed`, `blake3_hasher_init_derive_key`,
  `blake3_hasher_init_derive_key_raw`, `blake3_hasher_update`, `blake3_hasher_update_tbb`, `blake3_hasher_finalize`,
  `blake3_hasher_finalize_seek`, `blake3_hasher_reset` - also as a bare identifier (function pointer `&blake3_hasher_init`)
  and through a macro body. Exclude `blake3_version`. If one hit per function is wanted, the init functions alone
  miss ccache-style wrappers (update/finalize in other members), so keep update/finalize.
  The names are distinctive enough that a name-only match (without the include gate) is safe: `^blake3_hasher_\w+$`.
- **LLVM**: imports `llvm/Support/BLAKE3`, `llvm-c/blake3`. C API: the same list with the `llvm_` prefix
  (`^llvm_blake3_hasher_\w+$`). C++: type references to `llvm::BLAKE3` and `llvm::TruncatedBLAKE3` (declared type,
  construction, `make_unique`/`new` argument, `using` target, template argument such as `HashBuilder<TruncatedBLAKE3<8>, ...>`),
  the static `llvm::BLAKE3::hash`, and `Class: BLAKE3` methods `update` / `final` / `result` / `init` / `init_keyed`
  only when the receiver resolves to `llvm::BLAKE3`/`TruncatedBLAKE3`. Accept unqualified `BLAKE3` when the file has a
  `llvm/Support/BLAKE3` include (LLVM code uses `using namespace llvm`). Exclude `BLAKE3Result`.
- **cryptopp-modern**: import `cryptopp/blake3` (also `crypto++/blake3` for symmetry with Crypto++ distro paths, though
  the fork does not install it there). Type reference `CryptoPP::BLAKE3` / bare `BLAKE3` under `using namespace CryptoPP`
  in the same positions as other Crypto++ hashes (declared type, temporary, `make_unique`, `using` target, template
  argument). Exclude `::DIGESTSIZE` / `::BLOCKSIZE` / `::CHUNKSIZE`, `BLAKE3_Info`, `BLAKE3_State`, `BLAKE3_ChunkState`,
  `StaticAlgorithmName`. Optional mode: ctor arg 0 is a byte pointer/`SecByteBlock` -> keyed; a string literal or
  `const char*` -> derive_key; `SetKey` call -> keyed.
- **Never** match: `BLAKE2\w*`, `blake2\w*`, `sph_blake\w*`, `blake256`, `GCRY_MD_BLAKE2*`, `Blake2b_*`, `Blake2xb`,
  `crypto_generichash*`, and strings `"BLAKE3"` / `"blake3"` in any argument position.

## Compile checks

| Sample | Checked how |
|---|---|
| `reference-c/*.cpp`, `content_hash.h` | `c++ -std=c++20 -fsyntax-only -Wall -Wextra` against the copied upstream 1.8.9 `blake3.h` (in the same dir): clean; `blake3_reference_c.cpp` also with `-DBLAKE3_USE_TBB` (TBB branch): clean |
| `llvm/blake3_llvm.cpp`, `blake3_llvm_c_api.cpp`, `not_blake3.cpp` | against Homebrew LLVM 19.1.7 headers: clean; also against an overlay of LLVM main `llvm/Support/BLAKE3.h`, `llvm-c/blake3.h`, `llvm-c/Visibility.h` over 19.1.7: clean |
| `llvm/blake3_llvm_keyed.cpp` | fails against LLVM 19.1.7 (`no member named 'init_keyed'`, as expected); clean against the LLVM main overlay |
| `cryptopp-modern/*.cpp` | against cryptopp-modern 2026.12.0 `include/` (release tarball, scratchpad only): clean |
| `traps/not_blake3_blake2_openssl.cpp` | against Homebrew OpenSSL 3.5.2: clean. All BLAKE3/BLAKE2 name lookups verified by a runtime probe against libcrypto 3.5.2 |
| `traps/not_blake3_original_blake.cpp` | against the copied sphlib `sph_blake.h` / `sph_types.h` (from tpruvot/cpuminer-multi): clean |

Nothing was linked or run except the OpenSSL probe; no package was installed. Header copies used for checking (other
than `reference-c/blake3.h` and `traps/sph_*.h`) live only in the session scratchpad. The `CMakeLists.txt` files were not
exercised. The BLAKE3 C, LLVM and cryptopp-modern semantics (mode per init/ctor) come from the headers' declarations and
doc comments plus `c/README.md`, not from running them.

## Sources

- BLAKE3 C: https://github.com/BLAKE3-team/BLAKE3/blob/master/c/blake3.h (1.8.9), `.../c/blake3.c`, `.../c/README.md`,
  `.../c/CMakeLists.txt`, `.../c/blake3_tbb.cpp`, `.../c/example.c`; releases list (1.7.0 added `blake3_tbb.cpp`)
- ccache usage: https://github.com/ccache/ccache/blob/master/src/ccache/hash.cpp, `.../hash.hpp`
- LLVM: local `/opt/homebrew/opt/llvm@19/include/llvm/Support/{BLAKE3,HashBuilder}.h`, `.../llvm-c/blake3.h`,
  `.../llvm/DebugInfo/CodeView/TypeHashing.h`; https://github.com/llvm/llvm-project/blob/main/llvm/include/llvm/Support/BLAKE3.h,
  `.../llvm/include/llvm-c/blake3.h`, `.../llvm/lib/Support/BLAKE3/llvm_blake3_prefix.h`,
  `.../llvm/include/llvm/CAS/BuiltinCASContext.h`; commit b1036aded3 (PR #185939); release/22.x and release/23.x headers
- cryptopp-modern: https://github.com/cryptopp-modern/cryptopp-modern (tag 2026.12.0: `include/cryptopp/blake3.h`,
  `README.md`, `CMakeLists.txt`, `cmake/ConfigFiles.cmake`, `src/test/validat5.cpp`, `src/test/regtest{1,2}.cpp`)
- No-BLAKE3 checks: https://github.com/openssl/openssl/tree/master/providers/implementations/digests,
  https://github.com/randombit/botan/tree/master/src/lib/hash (+ `doc/dev_ref/todo.rst`),
  https://github.com/weidai11/cryptopp, https://github.com/wolfSSL/wolfssl/tree/master/wolfssl/wolfcrypt,
  https://github.com/qt/qtbase/blob/dev/src/corelib/tools/qcryptographichash.h,
  https://github.com/jedisct1/libsodium/tree/master/src/libsodium/crypto_generichash,
  https://github.com/gpg/libgcrypt/tree/master/cipher, https://github.com/boostorg/hash2/tree/develop/include/boost/hash2,
  https://github.com/pocoproject/poco/tree/main/Foundation/include/Poco, https://github.com/hacl-star/hacl-star/tree/main/dist/gcc-compatible;
  GitHub code search `blake3 repo:<repo>` for OpenSSL, Crypto++, wolfSSL, qtbase, libsodium, Mbed TLS, libgcrypt,
  BoringSSL, LibreSSL, Abseil, Folly, Monocypher; local OpenSSL 3.5.2, BoringSSL/AWS-LC main, Botan, wolfSSL copies from
  earlier research; runtime probe against libcrypto 3.5.2
- Original BLAKE trap: https://github.com/tpruvot/cpuminer-multi/blob/linux/sha3/sph_blake.h
- GitHub code search counts: `gh api search/code` (legacy code search), 2026-12-26.
- LIM parity: `src/Lim.Common/Resources/FrameworkUsagesExtractors/{Java,Kotlin,Scala,Python}.Blake3CryptographyAlgorithm.json`.
