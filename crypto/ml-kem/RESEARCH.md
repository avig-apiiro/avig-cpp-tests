# ML-KEM in C++ - detection research for LIM `EncryptionAlgorithm` / `"algorithm": "ML-KEM"`

## Summary

ML-KEM (FIPS 203, Aug 2024) is the NIST post-quantum key-encapsulation mechanism standardized from CRYSTALS-Kyber.
It has three parameter sets, ML-KEM-512, ML-KEM-768 and ML-KEM-1024 (NIST categories 1, 3, 5), and three operations:
key generation, encapsulation (public key -> ciphertext + 32-byte shared secret) and decapsulation. The pre-standard
round-3 **Kyber512/768/1024** is not wire-compatible with ML-KEM, but LIM already maps it to the same label. All of it is
`"algorithm": "ML-KEM"`, `"Types": ["EncryptionAlgorithm"]`.

**Parity with the other languages** (`grep -l '"algorithm": "ML-KEM"' FrameworkUsagesExtractors/*.json`: Dotnet, Go(x3),
Java, Kotlin, Node, Python(x4), Rust(x3), Scala):

| Property | How the other languages set it | Do the same in C++ |
|---|---|---|
| `ParameterSet` | Static `AdditionalProperties.ParameterSet` in per-level configs (`Go.MlKem768.json`, `Rust.MlKem768.json`, `Python.CryptographyMlKem768.json`), or a `ParameterSet` enhancer with `RegexpToValue` + `FixedValue` on the string argument (`Java/Kotlin/Scala/Node.MlKemParameterSetEnhancer.json`, `Python.LiboqsParameterSetEnhancer.json`) | The value is always normalized to `ML-KEM-512` / `ML-KEM-768` / `ML-KEM-1024`, **Kyber included** (`^(?:ML-KEM-\|Kyber\|KYBER)768$` -> `ML-KEM-768`). `CryptoStrengthDeriver.MlKemNistEquivalent` reads the first 2-4 digit run, so `768` must be in the value |
| `CryptoFunction` | `keygen` / `encapsulate` / `decapsulate` from `MethodToValue` enhancers (`Go/Rust/Dotnet.MlKemCryptoFunctionEnhancer.json`, `*.KemCryptoFunctionEnhancer.json`) | Same three values |
| Kyber | Java/Kotlin/Scala match `Kyber`/`KYBER` + level; `Python.LiboqsKeyEncapsulation.json` matches `^(Kyber)\d*$` / `^(KYBER)\d*$` | Same: Kyber is ML-KEM |
| Hybrids | `"Hybrid-ML-KEM"` label (`Java/Kotlin/Scala.HybridKeyExchange.json`: `MLKEM768-X25519`, `X-WING`, TLS `X25519MLKEM768`) | Never ML-KEM |

**How C++ names ML-KEM.** Unlike AES or RSA, every library except OpenSSL names ML-KEM **in the symbol**
(`MLKEM768_encap`, `OQS_KEM_ml_kem_768_keypair`, `wc_MlKemKey_*`, `Botan::ML_KEM_PrivateKey`), usually with the level
in the same symbol or in an enum constant (`WC_ML_KEM_768`, `ML_KEM_Mode::ML_KEM_768`, `NID_MLKEM768`,
`BCRYPT_MLKEM_PARAMETER_SET_768`). **OpenSSL is the exception**: it has no ML-KEM-specific function; ML-KEM appears only
as a key-type string (`"ML-KEM-768"`, case-insensitive, with aliases) or a NID/LN/SN macro, and its encapsulate/decapsulate
calls are generic. liboqs's generic API (`OQS_KEM_new("ML-KEM-768")`) and liboqs-cpp (`oqs::KeyEncapsulation("ML-KEM-768")`)
are string-named too.

## Libraries chosen

| Library | Version checked | Headers (as LIM sees them) | Why chosen |
|---|---|---|---|
| OpenSSL 3.5+ (+ AWS-LC) | 3.5.2 local (Homebrew), API unchanged through 4.1.1; AWS-LC main `90c8f07` | `openssl/evp`, `openssl/obj_mac`, `openssl/core_names`, `openssl/ml_kem`, `openssl/decoder`; AWS-LC: `openssl/evp`, `openssl/nid`, `openssl/hpke` | OpenSSL is the default crypto library on every distro; ML-KEM landed in 3.5 LTS (Apr 2025) and is what most new C/C++ PQC code calls. AWS-LC uses the same include paths with a different NID-based KEM API, so it is sampled in the same dir |
| liboqs (+ liboqs-cpp) | liboqs 0.17.0 / main; liboqs-cpp 0.12.0 | `oqs/oqs` (umbrella), `oqs/kem`, `oqs/kem_ml_kem`, `oqs/kem_kyber`; `oqs_cpp` | The reference PQC library (Open Quantum Safe, Linux Foundation PQCA); the only C++ API (`oqs::KeyEncapsulation`) that mirrors the Python binding already covered by `Python.LiboqsKeyEncapsulation.json`; still ships Kyber |
| BoringSSL | main `f24cd3c` (Dec 2026) | `openssl/mlkem`, `openssl/evp`, `openssl/hpke`, legacy `openssl/experimental/kyber` / `openssl/kyber` | Chromium, Android, gRPC, Envoy, Cloudflare; first to ship ML-KEM in production TLS; dedicated `MLKEM768_*` API |
| Botan 3 | 3.14.1 (ML-KEM since 3.6.0) | `botan/ml_kem`, `botan/kyber`, `botan/pk_algs`, `botan/pubkey`, `botan/ffi` | The main native C++ crypto library with ML-KEM; packaged everywhere; Crypto++ has no ML-KEM |
| wolfSSL | 5.9.6-stable (+ 5.8.x, 5.7.6 legacy) | `wolfssl/wolfcrypt/wc_mlkem` (5.9), `wolfssl/wolfcrypt/mlkem` (5.8), `wolfssl/wolfcrypt/kyber` + `wc_kyber` (<= 5.7) | Dominant embedded TLS library after Mbed TLS, FIPS 140-3 validated, and has ML-KEM since 5.8 (Kyber since 5.5) |
| Windows CNG (bonus) | Microsoft Learn, Dec 2026 (Windows 11 24H2+) | `bcrypt` (and `windows`) | First-party Windows API; native Windows C++ code will use it |

Considered, not sampled (identifiers verified against upstream headers unless marked):
- **PQClean** (`crypto_kem/ml-kem-768/clean/api.h`): `PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair` / `_enc` / `_dec`, other
  implementations `_AVX2_`, `_AARCH64_`; `..._CRYPTO_ALGNAME "ML-KEM-768"`. Vendored, so the include path is whatever the
  project uses (`api.h`). Name pattern `^PQCLEAN_MLKEM(512|768|1024)_[A-Z0-9]+_crypto_kem_(keypair|enc|dec)$`.
- **pq-crystals/kyber reference** (`ref/api.h`): `pqcrystals_kyber768_ref_keypair` / `_enc` / `_dec` (also `_avx2_`),
  usually through the `crypto_kem_keypair` / `crypto_kem_enc` / `crypto_kem_dec` macros (generic NIST-API names shared
  by every PQC submission; do NOT match those alone).
- **mlkem-native** (PQCA): `MLK_API_NAMESPACE(keypair)` with a user-configured prefix, so no stable symbol to match.
- **Mbed TLS / TF-PSA-Crypto**: no ML-KEM in 3.6 LTS or TF-PSA-Crypto 1.x (the PSA spec PQC extension is not implemented).
- **Crypto++, libsodium, libgcrypt, Nettle, Qt, Poco**: no ML-KEM.
- **oqs-provider** for OpenSSL 3.x: its pure ML-KEM/Kyber KEMs were dropped once OpenSSL 3.5 shipped ML-KEM; the
  OpenSSL-facing strings are the same `EVP_PKEY_*` name arguments as below (not re-verified).

## Detection facts per library

### OpenSSL 3.5+ (`mlkem_evp_keygen.cpp`, `mlkem_evp_encap_decap.cpp`, `not_mlkem.cpp`)

- **Names.** Key-management/KEM names, from `openssl list -kem-algorithms` on 3.5.2 and a runtime test of
  `EVP_PKEY_Q_keygen` with each name:
  `ML-KEM-512|768|1024`, `MLKEM512|768|1024`, `id-alg-ml-kem-512|768|1024`, OIDs `2.16.840.1.101.3.4.4.1|2|3`.
  Matching is **case-insensitive** (`ml-kem-768` and `mlkem768` work). Bare `ML-KEM` and `Kyber768` **fail** (OpenSSL has
  no Kyber). Macros from `openssl/obj_mac`: `LN_ML_KEM_768` = `"ML-KEM-768"`, `SN_ML_KEM_768` = `"id-alg-ml-kem-768"`,
  `NID_ML_KEM_768` = 1455 (and `_512`, `_1024`). There is no `EVP_PKEY_ML_KEM_*` id macro in OpenSSL (BoringSSL has one).
- **Functions that take the name** (algorithm named only by the argument):
  - `EVP_PKEY_Q_keygen(libctx, propq, "ML-KEM-768")` arg 3 - keygen.
  - `EVP_PKEY_CTX_new_from_name(libctx, "ML-KEM-1024", propq)` arg 2 - then `EVP_PKEY_keygen_init` + `EVP_PKEY_generate`
    (keygen) or `EVP_PKEY_fromdata_init` + `EVP_PKEY_fromdata` (import).
  - `EVP_PKEY_CTX_new_id(NID_ML_KEM_768, NULL)` arg 1 - works for keygen (runtime-verified on 3.5.2).
  - `EVP_PKEY_new_raw_public_key_ex(libctx, "ML-KEM-768", propq, buf, len)` / `EVP_PKEY_new_raw_private_key_ex` arg 2.
  - `OSSL_DECODER_CTX_new_for_pkey(&pkey, "DER", "SubjectPublicKeyInfo", "ML-KEM-768", selection, libctx, propq)` arg 4
    (keytype; 1-based arg 4).
  - `EVP_KEM_fetch(libctx, "ML-KEM-768", propq)` arg 2 (introspection; OpenSSL has no explicit-KEM encapsulate init).
  - `EVP_PKEY_is_a(pkey, "ML-KEM-768")` arg 2 (type guard), `EVP_PKEY_get0_type_name` returns the canonical
    `"ML-KEM-768"` (comparison against it is a weak signal).
- **Generic, do not match alone:** `EVP_PKEY_encapsulate_init` / `EVP_PKEY_encapsulate` /
  `EVP_PKEY_decapsulate_init` / `EVP_PKEY_decapsulate` (also RSA-KEM `"RSASVE"`, EC/X25519 `"DHKEM"`, and the hybrid
  types), `EVP_PKEY_keygen_init` / `EVP_PKEY_generate`, `EVP_PKEY_CTX_new_from_pkey`, `d2i_PUBKEY`, `PEM_read_*`.
- **ML-KEM-only names that carry no operation:** `OSSL_PKEY_PARAM_ML_KEM_SEED` (`"seed"`, settable at keygen),
  `OSSL_PKEY_PARAM_ML_KEM_*` provider options, `openssl/ml_kem` size constants `OSSL_ML_KEM_768_CIPHERTEXT_BYTES`,
  `OSSL_ML_KEM_SHARED_SECRET_BYTES`. Leave them out unless a weak "include implies use" rule is wanted.
- **C++ shapes in the samples:** `constexpr const char* kKemName = "ML-KEM-768"` passed as the argument (needs constant
  resolution), `std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>` around the `new_from_name` call, `auto`,
  a runtime-built name `"ML-KEM-" + std::to_string(level)` (not resolvable; listed as not detected).
- **Encapsulation/decapsulation `CryptoFunction`** cannot be derived at an OpenSSL call site: the key type is fixed
  where the key was generated/imported. Only an adjacent `EVP_PKEY_is_a(.., "ML-KEM-...")` guard (as in the samples)
  ties a generic `EVP_PKEY_encapsulate` to ML-KEM. Recommend: detect the name-taking calls; set `CryptoFunction=keygen`
  on `EVP_PKEY_Q_keygen` only; do not attempt encapsulate/decapsulate for OpenSSL.

### AWS-LC (`openssl/mlkem_awslc.cpp`)

- Same include paths as OpenSSL, different API. A KEM key is `EVP_PKEY_KEM`; the concrete KEM is a NID argument:
  - `EVP_PKEY_CTX_kem_set_params(ctx, NID_MLKEM768)` arg 2 after `EVP_PKEY_CTX_new_id(EVP_PKEY_KEM, NULL)` - keygen.
  - `EVP_PKEY_kem_new_raw_public_key(NID_MLKEM768, in, len)`, `EVP_PKEY_kem_new_raw_secret_key(nid, ..)`,
    `EVP_PKEY_kem_new_raw_key(nid, pub, publen, sec, seclen)` arg 1 - import.
  - NIDs: `NID_MLKEM512` / `NID_MLKEM768` / `NID_MLKEM1024` (SN `"MLKEM512"` ...); legacy `NID_MLKEM512IPD` ...
    (draft FIPS), and in old AWS-LC (v1.40 has them, main does not) `NID_KYBER512_R3` / `NID_KYBER768_R3` /
    `NID_KYBER1024_R3`.
- `EVP_PKEY_encapsulate` / `EVP_PKEY_decapsulate` / `EVP_PKEY_kem_get_type` are generic.
- HPKE: `EVP_hpke_mlkem512()` / `EVP_hpke_mlkem768()` / `EVP_hpke_mlkem1024()` in `openssl/hpke` (see BoringSSL HPKE).
- TLS: `SSL_GROUP_MLKEM512|768|1024` (pure) and `SSL_GROUP_X25519_MLKEM768` etc. (hybrid) - see "TLS groups".

### liboqs (`liboqs/mlkem_liboqs_c.cpp`, `liboqs/not_mlkem.cpp`)

- Include `oqs/oqs` (umbrella; installed flat under `include/oqs/`), sometimes `oqs/kem`, `oqs/kem_ml_kem`.
- **Object API, named by the string argument of `OQS_KEM_new`**:
  `OQS_KEM_new(OQS_KEM_alg_ml_kem_768)` or `OQS_KEM_new("ML-KEM-768")`. Macros (in `oqs/kem`):
  `OQS_KEM_alg_ml_kem_512|768|1024` = `"ML-KEM-512|768|1024"`, `OQS_KEM_alg_kyber_512|768|1024` = `"Kyber512|768|1024"`.
  `OQS_KEM_new` compares with `strcasecmp` (`src/kem/kem.c`), so any case works. Then `OQS_KEM_keypair(kem, pk, sk)`,
  `OQS_KEM_encaps(kem, ct, ss, pk)`, `OQS_KEM_decaps(kem, ss, ct, sk)` (+ `_derand`), `OQS_KEM_free` - all generic.
  `OQS_KEM_alg_is_enabled(name)` is a capability probe.
- **Per-algorithm functions** (level in the symbol): `OQS_KEM_ml_kem_768_keypair`, `_keypair_derand`, `_encaps`,
  `_encaps_derand`, `_decaps`, `_new`; Kyber: `OQS_KEM_kyber_768_keypair` / `_encaps` / `_decaps` (+ `_derand`, `_new`).
  Size macros `OQS_KEM_ml_kem_768_length_public_key` / `_secret_key` / `_ciphertext` / `_shared_secret` are sizes only.
- Kyber is still built by default in liboqs 0.17.0 (`OQS_ENABLE_KEM_KYBER` ON).
- Negatives: `OQS_KEM_alg_frodokem_*`, `_hqc_*`, `_bike_*`, `_classic_mceliece_*`, `_ntruprime_sntrup761`, `_ntru_*`;
  `OQS_SIG_new(OQS_SIG_alg_ml_dsa_65)` (ML-DSA).

### liboqs-cpp (`liboqs/mlkem_liboqs_cpp.cpp`)

- Include `oqs_cpp` (`#include "oqs_cpp.hpp"`). Header-only; wraps the C API in namespace `oqs::C`.
- `oqs::KeyEncapsulation(const std::string& alg_name, oqs::bytes secret_key = {})` - **the only signal is ctor arg 1**,
  same names as `OQS_KEM_new`. Methods `generate_keypair()` (keygen), `encap_secret(pk)` -> `std::pair<bytes, bytes>`
  (encapsulate), `decap_secret(ct)` (decapsulate), `export_secret_key()`, `get_details()`.
  `oqs::KEMs::is_KEM_enabled(name)` / `is_KEM_supported(name)` probes; `oqs::KEMs::get_enabled_KEMs()` gives runtime
  names (not resolvable).
- Shapes in the sample: brace-init `oqs::KeyEncapsulation client{"ML-KEM-768"}`, 2-arg ctor with a stored secret key,
  `std::make_unique<oqs::KeyEncapsulation>("ML-KEM-512")`, a namespace-scope `const std::string kDefaultKem`,
  structured bindings `auto [ct, ss] = server.encap_secret(pk)`.
- This is the C++ twin of `Python.LiboqsKeyEncapsulation.json` + `Python.LiboqsParameterSetEnhancer.json`: same
  patterns, same `RegexpToValue` table. `CryptoFunction` needs the method calls to be tied to the variable built from an
  ML-KEM name; if the extractor cannot do that, set ParameterSet on the constructor only.
- Trap for the samples: including `<oqs/oqs.h>` before `oqs_cpp.hpp` breaks the build (the include guard leaves
  `oqs::C` empty). Real code includes only `oqs_cpp.hpp`.

### BoringSSL (`boringssl/mlkem_boringssl.cpp`, `mlkem_boringssl_hpke.cpp`, `mlkem_boringssl_kyber_legacy.cpp`, `not_mlkem.cpp`)

- **No ML-KEM-512** in BoringSSL.
- `openssl/mlkem` (since 2024): `MLKEM768_generate_key(pub_bytes, optional_seed, &priv)`,
  `MLKEM768_private_key_from_seed(&priv, seed, len)`, `MLKEM768_public_from_private(&pub, &priv)`,
  `MLKEM768_encap(ct, ss, &pub)`, `MLKEM768_decap(ss, ct, ct_len, &priv)`, `MLKEM768_marshal_public_key(CBB*, &pub)`,
  `MLKEM768_parse_public_key(&pub, CBS*)`; the same with `MLKEM1024_`. Structs `MLKEM768_public_key`,
  `MLKEM768_private_key`; sizes `MLKEM768_PUBLIC_KEY_BYTES`, `MLKEM768_CIPHERTEXT_BYTES`, `MLKEM_SEED_BYTES`,
  `MLKEM_SHARED_SECRET_BYTES`. Name pattern `^MLKEM(768|1024)_(generate_key|private_key_from_seed|public_from_private|encap|decap|marshal_public_key|parse_public_key)$`.
- `openssl/evp` (2025+): key algorithms `EVP_pkey_ml_kem_768()` / `EVP_pkey_ml_kem_1024()` used as the argument of the
  generic `EVP_PKEY_generate_from_alg(alg)` (keygen), `EVP_PKEY_from_raw_public_key(alg, ..)`,
  `EVP_PKEY_from_private_seed(alg, ..)`, `EVP_parse_public_key` alg lists; KEM objects `EVP_kem_ml_kem_768()` /
  `EVP_kem_ml_kem_1024()` passed to `EVP_KEM_encap(kem, ..., peer)` / `EVP_KEM_decap(kem, ..., key)`; key ids
  `EVP_PKEY_ML_KEM_768` / `EVP_PKEY_ML_KEM_1024` (`= NID_ML_KEM_768/1024`). The getter is often passed without being
  called (`const EVP_PKEY_ALG* (*)() = EVP_pkey_ml_kem_768`) - the sample covers it.
- `openssl/hpke`: `EVP_hpke_mlkem768()` / `EVP_hpke_mlkem1024()` (pure ML-KEM HPKE KEMs, ids `EVP_HPKE_MLKEM768` =
  0x0041, `EVP_HPKE_MLKEM1024` = 0x0042) as arg of `EVP_HPKE_KEY_generate`, `EVP_HPKE_KEY_init`,
  `EVP_HPKE_CTX_setup_sender`. AWS-LC has these plus `EVP_hpke_mlkem512()`.
- Legacy Kyber768 round 3: `KYBER_generate_key`, `KYBER_public_from_private`, `KYBER_encap`, `KYBER_decap`,
  `KYBER_marshal_public_key`, `KYBER_parse_public_key`, `KYBER_marshal_private_key`, `KYBER_parse_private_key`, structs
  `KYBER_public_key` / `KYBER_private_key`. Header `openssl/kyber` (2023-02..2024-02), then `openssl/experimental/kyber`
  behind `OPENSSL_UNSTABLE_EXPERIMENTAL_KYBER`, removed 2025-08. Always 768 -> `ParameterSet=ML-KEM-768`.
- `bssl::UniquePtr<EVP_PKEY>` is the usual wrapper.
- Negatives: `EVP_pkey_xwing`, `EVP_kem_xwing`, `EVP_PKEY_XWING`, `EVP_hpke_xwing` (X-Wing hybrid);
  `SSL_GROUP_X25519_MLKEM768`; `MLDSA65_*`, `EVP_pkey_ml_dsa_*`; `EVP_kem_dhkem_*` (classic DHKEM).

### Botan 3 (`botan/mlkem_botan.cpp`, `mlkem_botan_ffi.cpp`, `not_mlkem.cpp`)

- In every released 3.x (3.6.0-3.14.1) the classes are `Botan::Kyber_PrivateKey`, `Botan::Kyber_PublicKey`,
  `Botan::KyberMode` (header `botan/kyber`), and `botan/ml_kem` adds aliases
  `using ML_KEM_Mode = KyberMode; using ML_KEM_PublicKey = Kyber_PublicKey; using ML_KEM_PrivateKey = Kyber_PrivateKey;`.
  On master (future 4.x) it is the reverse (`ML_KEM_*` real, `Kyber*` deprecated typedefs). Match both spellings.
- **Level as an enum constant** `Botan::KyberMode::Mode`: `ML_KEM_512`, `ML_KEM_768`, `ML_KEM_1024`; deprecated
  `Kyber512_R3` / `Kyber768_R3` / `Kyber1024_R3` (aliases `Kyber512` / `Kyber768` / `Kyber1024`); deprecated Kyber-90s
  `Kyber512_90s` / `Kyber768_90s` / `Kyber1024_90s`. Written as `Botan::ML_KEM_Mode::ML_KEM_768` or
  `Botan::KyberMode::ML_KEM_768` (same thing).
- **Level as a string**: `Botan::ML_KEM_Mode("ML-KEM-768")` / `KyberMode(std::string_view)`. Exact, **case-sensitive**
  strings (`kyber.cpp`): `"ML-KEM-512|768|1024"`, `"Kyber-512|768|1024-r3"`, `"Kyber-512|768|1024-90s-r3"`.
- Constructors: `ML_KEM_PrivateKey(rng, mode)` (keygen), `ML_KEM_PrivateKey(std::span sk_or_seed, mode)`,
  `ML_KEM_PublicKey(std::span pk, mode)`, and `(AlgorithmIdentifier, bits)` for PKCS#8/X.509 loading.
- Generic factory `Botan::create_private_key(algo, rng, params)` (`botan/pk_algs`): algo `"ML-KEM"` (default params
  `ML-KEM-768`) or `"Kyber"` (default `Kyber-1024-r3`), params as above.
- Encapsulation is generic: `Botan::PK_KEM_Encryptor(pub, "Raw")` + `.encrypt(rng)` -> `KEM_Encapsulation`
  (`encapsulated_shared_key()`, `shared_key()`); `Botan::PK_KEM_Decryptor(priv, rng, "Raw")` + `.decrypt(ct, len)`.
  Same classes serve FrodoKEM, Classic McEliece and RSA-KEM.
- FFI (`botan/ffi`): `botan_privkey_create(&k, "ML-KEM", "ML-KEM-768", rng)` (args 2 and 3),
  `botan_privkey_load_ml_kem(&k, buf, len, "ML-KEM-1024")` / `botan_pubkey_load_ml_kem` (3.6+, arg 4),
  deprecated `botan_privkey_load_kyber` / `botan_pubkey_load_kyber` (3.1+, level from key length, no ParameterSet),
  `botan_privkey_view_kyber_raw_key` / `botan_pubkey_view_kyber_raw_key`; ops `botan_pk_op_kem_encrypt_*` /
  `botan_pk_op_kem_decrypt_*` are generic.
- Negatives: `Botan::ML_DSA_*` / `Dilithium_*` / `ML_DSA_Mode::ML_DSA_6x5`, `"ML-DSA"`; `FrodoKEM_*`, `"FrodoKEM"`;
  TLS `Group_Params::HYBRID_*_ML_KEM_*`.

### wolfSSL (`wolfssl/mlkem_wolfcrypt.cpp`, `mlkem_wolfcrypt_kyber_legacy.cpp`, `not_mlkem.cpp`)

- Header by version: `wolfssl/wolfcrypt/wc_mlkem` (5.9.x), `wolfssl/wolfcrypt/mlkem` (5.8.0-5.8.4, same API),
  `wolfssl/wolfcrypt/kyber` + `wolfssl/wolfcrypt/wc_kyber` (<= 5.7.x). Always after `wolfssl/options` or `user_settings`.
- Every function names ML-KEM: `wc_MlKemKey_Init(key, type, heap, devId)`, `wc_MlKemKey_New(type, heap, devId)` (5.8.4+),
  `wc_MlKemKey_MakeKey` / `_MakeKeyWithRandom` (keygen), `wc_MlKemKey_Encapsulate` / `_EncapsulateWithRandom`,
  `wc_MlKemKey_Decapsulate`, `wc_MlKemKey_DecodePublicKey` / `_DecodePrivateKey` / `_EncodePublicKey` /
  `_EncodePrivateKey`, `wc_MlKemKey_PublicKeyToDer` / `_PrivateKeyToDer` / `_PublicKeyDecode` / `_PrivateKeyDecode`
  (5.9), `wc_MlKemKey_Free` / `_Delete`, `_CipherTextSize`, `_SharedSecretSize`. Type `MlKemKey` (`KyberKey` macro alias).
- **Level = the int `type` argument** of `wc_MlKemKey_Init` (arg 2) / `wc_MlKemKey_New` (arg 1): `WC_ML_KEM_512` /
  `WC_ML_KEM_768` / `WC_ML_KEM_1024` (FIPS 203) or `KYBER512` / `KYBER768` / `KYBER1024` = `KYBER_LEVEL1/3/5`
  (round-3 Kyber, flag `MLKEM_KYBER`). Other calls on the same key do not repeat the level.
- Kyber names: in 5.8+ `wc_KyberKey_*` are macros to `wc_MlKemKey_*`; in <= 5.7 they are real functions. **Argument order
  differs**: `wc_KyberKey_Init(type, key, heap, devId)` (type is arg 1) vs `wc_MlKemKey_Init(key, type, ...)` (arg 2).
  5.7.x also accepts `WC_ML_KEM_*` in `wc_KyberKey_Init`.
- Negatives: `wc_MlDsaKey_*` / `wc_dilithium_*` (ML-DSA); TLS `WOLFSSL_ML_KEM_768`, `WOLFSSL_X25519MLKEM768`,
  `WOLFSSL_KYBER_LEVEL*` used with `wolfSSL_UseKeyShare` / `wolfSSL_CTX_set_groups`; group-name strings
  (`"ML_KEM_768"`, `"MLKEM768"`, `"X25519MLKEM768"`, `src/ssl.c`) with `wolfSSL_CTX_set1_groups_list` (OPENSSL_EXTRA).

### Windows CNG (`windows/mlkem_cng.cpp`, `windows/not_mlkem.cpp`)

- `BCRYPT_MLKEM_ALGORITHM` (`L"ML-KEM"`) for `BCryptOpenAlgorithmProvider` arg 2, or pseudo-handle
  `BCRYPT_MLKEM_ALG_HANDLE` for `BCryptGenerateKeyPair` / `BCryptImportKeyPair` arg 1.
- **Parameter set is a separate property**: `BCryptSetProperty(key, BCRYPT_PARAMETER_SET_NAME,
  (PUCHAR)BCRYPT_MLKEM_PARAMETER_SET_768, sizeof(...), 0)` then `BCryptFinalizeKeyPair`. Values
  `BCRYPT_MLKEM_PARAMETER_SET_512|768|1024` = `L"512"|L"768"|L"1024"` (digits only, so match the macro identifier, not
  the literal). Imported keys carry the set inside a `BCRYPT_MLKEM_KEY_BLOB` (`dwMagic = BCRYPT_MLKEM_PUBLIC_MAGIC`).
- Blob types: `BCRYPT_MLKEM_ENCAPSULATION_BLOB` (used in Microsoft's example), `BCRYPT_MLKEM_PUBLIC_BLOB`,
  `BCRYPT_MLKEM_PRIVATE_BLOB`, `BCRYPT_MLKEM_PRIVATE_SEED_BLOB` (the BCryptExportKey page lists the last three; the
  docs are inconsistent about the encapsulation-blob name, so match `BCRYPT_MLKEM_\w+_BLOB`).
- `BCryptEncapsulate(key, ss, cbss, &cbss, ct, cbct, &cbct, 0)` / `BCryptDecapsulate(key, ct, cbct, ss, cbss, &cbss, 0)`
  are generic KEM functions; `BCRYPT_KEM_SHARED_SECRET_LENGTH` / `BCRYPT_KEM_CIPHERTEXT_LENGTH` generic properties.
- Negatives: `BCRYPT_COMPOSITE_MLKEM_ALGORITHM` (`L"Composite-ML-KEM"`) + `BCRYPT_COMPOSITE_MLKEM_PARAMETER_SET_768_P256`
  / `_768_X25519` / `_1024_P384` (hybrid); `BCRYPT_MLDSA_ALGORITHM` + `BCRYPT_MLDSA_PARAMETER_SET_44|65|87`.
- NCrypt (`NCryptCreatePersistedKey`) ML-KEM names were not verified.

## False-positive traps (all libraries)

1. **Hybrids contain the ML-KEM name as a substring.** `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`,
   `X448MLKEM1024` (OpenSSL key types and TLS groups, also valid `EVP_PKEY_Q_keygen` / `EVP_KEM_fetch` names - verified),
   `MLKEM768-X25519`/X-Wing (`EVP_*_xwing`), `SSL_GROUP_X25519_MLKEM768`, `WOLFSSL_X25519MLKEM768`,
   `Group_Params::HYBRID_X25519_ML_KEM_768`, `Composite-ML-KEM`. These are `"Hybrid-ML-KEM"`. **Anchor every string
   regex** (`^...$`) and never use `contains`/`MLKEM\d+` without anchors.
2. **ML-DSA** shares the `ML-`/`ML_`/`Ml` prefix: `"ML-DSA-65"`, `MLDSA65_*`, `ML_DSA_PrivateKey`, `wc_MlDsaKey_*`,
   `OQS_SIG_alg_ml_dsa_*`, `BCRYPT_MLDSA_*`. Regexes must require `KEM`.
3. **Other KEMs through the same generic API**: FrodoKEM, HQC, BIKE, Classic McEliece, sntrup761 (`OQS_KEM_new`,
   `Botan::PK_KEM_*`), RSA-KEM (`EVP_PKEY_CTX_set_kem_op(ctx, "RSASVE")`), DHKEM (`"DHKEM"`, `EVP_kem_dhkem_*`).
   Generic encapsulate/decapsulate calls are never enough.
4. **Size constants and param names** (`OSSL_ML_KEM_768_CIPHERTEXT_BYTES`, `MLKEM768_PUBLIC_KEY_BYTES`,
   `OQS_KEM_ml_kem_768_length_*`, `WC_ML_KEM_768_CIPHER_TEXT_SIZE`, `OSSL_PKEY_PARAM_ML_KEM_*`) name ML-KEM but are not
   calls. If the C++ extractor matches identifiers rather than calls, exclude `_BYTES$|_SIZE$|_length_|_SZ$`.
5. **Strings that only mention ML-KEM** (log tags, comments) must not match: only arguments of the listed functions.
6. **Bare `"ML-KEM"`** is invalid in OpenSSL (runtime failure) but valid in Botan `create_private_key` and Java. A
   pattern that also accepts it for OpenSSL is tolerable (it still states intent); the OpenSSL sample lists it under
   not-detected so either outcome is visible.
7. **Kyber-90s** (Botan `Kyber*_90s`, `"Kyber-768-90s-r3"`): the AES/SHA-2 variant of round-3 Kyber, deprecated. No
   other language has it. I list it as ML-KEM with the level (it is still Kyber); dropping it is also defensible.

### TLS groups (owner decision)

Pure ML-KEM TLS group names exist in every TLS library: OpenSSL `"MLKEM512|768|1024"` in `SSL_CTX_set1_groups_list`,
BoringSSL `SSL_GROUP_MLKEM1024` / `"MLKEM1024"`, AWS-LC `SSL_GROUP_MLKEM512|768|1024`, Botan
`Group_Params::ML_KEM_512|768|1024`, wolfSSL `WOLFSSL_ML_KEM_512|768|1024` / `"ML_KEM_768"` / `"MLKEM768"`.

Rule: a pure ML-KEM name is **not** the ML-KEM label only when there is proof it configures TLS; otherwise it is ML-KEM.
Proof of TLS is either:
- the string or constant is a direct argument of a TLS group setter: `SSL_CTX_set1_groups_list`, `SSL_set1_groups_list`,
  `SSL_CTX_set1_groups`, `SSL_set1_groups`, `SSL_CONF_cmd(cctx, "Groups", ...)`, `wolfSSL_CTX_set1_groups_list`,
  `wolfSSL_set1_groups_list`, `wolfSSL_CTX_set_groups`, `wolfSSL_set_groups`, `wolfSSL_UseKeyShare`; or
- the symbol itself is TLS-only: BoringSSL/AWS-LC `SSL_GROUP_MLKEM*`, wolfSSL `WOLFSSL_ML_KEM_*`, Botan
  `TLS::Group_Params::ML_KEM_*`.

Anything else that is an exact ML-KEM name (anchored regex, so `"ML-KEM-768 handshake"` still does not match) is ML-KEM
with its `ParameterSet`, e.g. a `"MLKEM768"` constant whose consumer is not visible at the literal. A string stored in a
variable and passed to a TLS setter later has no proof at the literal; TLS is preferred if the engine resolves the
variable in the same function, ML-KEM is tolerable. TLS-proven groups stay with the TLS configs (`TlsGroups`).
Hybrid groups keep the existing Java/Kotlin/Scala precedent (`Hybrid-ML-KEM`, see `hybrid-ml-kem/`).

## Suggested detection rules (sketch, not a config)

Use per-library configs with `Language: "CPlusPlus"`, `Types: ["EncryptionAlgorithm"]`, `AdditionalProperties.algorithm:
"ML-KEM"`; a static `ParameterSet` where the symbol carries the level (per-level configs, like Go/Rust/Python), and a
`ParameterSet` enhancer (`RegexpToValue` -> `ML-KEM-512|768|1024`) where it is an argument; `CryptoFunction` via
`MethodToValue` enhancers (`keygen` / `encapsulate` / `decapsulate`). Check first how the C++ extractor passes macro and
enum arguments (identifier text such as `OQS_KEM_alg_ml_kem_768`, `NID_MLKEM768`, `Botan::ML_KEM_Mode::ML_KEM_768`, vs
expanded strings) and whether `Regexp` group 1 must equal an `Arguments` entry exactly (it does in Java), which forbids
case-insensitive capture - hence one entry per spelling below.

| Library | Imports | Methods / MethodsWithArguments | ParameterSet source |
|---|---|---|---|
| OpenSSL | `openssl/evp` | `EVP_PKEY_Q_keygen` arg 3, `EVP_PKEY_CTX_new_from_name` arg 2, `EVP_PKEY_new_raw_public_key_ex` / `EVP_PKEY_new_raw_private_key_ex` arg 2, `EVP_KEM_fetch` arg 2, `EVP_PKEY_is_a` arg 2, `OSSL_DECODER_CTX_new_for_pkey` arg 4: Regexp, one entry per spelling: `^(ML-KEM)-(?:512\|768\|1024)$`, `^(ml-kem)-...`, `^(MLKEM)(?:512\|768\|1024)$`, `^(mlkem)...`, `^(id-alg-ml-kem)-(?:512\|768\|1024)$`, `^(2\.16\.840\.1\.101\.3\.4\.4)\.[123]$`; identifier args `^(LN_ML_KEM\|SN_ML_KEM)_(?:512\|768\|1024)$`; `EVP_PKEY_CTX_new_id` arg 1 `^(NID_ML_KEM)_(?:512\|768\|1024)$` | Enhancer on the same arg: digits -> `ML-KEM-<n>`; OID `.1/.2/.3` -> 512/768/1024 |
| AWS-LC | `openssl/evp` | `EVP_PKEY_CTX_kem_set_params` arg 2, `EVP_PKEY_kem_new_raw_public_key` / `_secret_key` / `_raw_key` arg 1: `^(NID_MLKEM)(?:512\|768\|1024)(?:IPD)?$`, `^(NID_KYBER)(?:512\|768\|1024)_R3$`; HPKE `EVP_hpke_mlkem512\|768\|1024` (Methods) | Enhancer: digits |
| liboqs C | `oqs/oqs`, `oqs/kem` | `OQS_KEM_new` / `OQS_KEM_alg_is_enabled` arg 1: `^(OQS_KEM_alg_ml_kem)_(?:512\|768\|1024)$`, `^(OQS_KEM_alg_kyber)_(?:512\|768\|1024)$`, literals as `Python.LiboqsKeyEncapsulation.json` (`^(ML-KEM)-\d+$`, `^(Kyber)\d*$`, `^(KYBER)\d*$`); Methods `OQS_KEM_ml_kem_{512,768,1024}_{keypair,keypair_derand,encaps,encaps_derand,decaps,new}` and `OQS_KEM_kyber_*` | Per-level configs for direct functions; enhancer for `OQS_KEM_new` |
| liboqs-cpp | `oqs_cpp` | `oqs::KeyEncapsulation` ctor arg 1 (Class `KeyEncapsulation`, Name `KeyEncapsulation`), same regexes as Python; optional `oqs::KEMs::is_KEM_enabled` arg 1 | Copy `Python.LiboqsParameterSetEnhancer.json` |
| BoringSSL | `openssl/mlkem` (+ `openssl/evp`, `openssl/hpke`) | Methods `MLKEM768_*` / `MLKEM1024_*` (7 names each), `EVP_pkey_ml_kem_768\|1024`, `EVP_kem_ml_kem_768\|1024`, `EVP_hpke_mlkem768\|1024`; legacy `KYBER_*` (8 names) under `openssl/kyber`, `openssl/experimental/kyber` | Per-level configs (symbol); KYBER_* -> ML-KEM-768 |
| Botan | `botan/ml_kem`, `botan/kyber` | Class ctors `ML_KEM_PrivateKey`, `ML_KEM_PublicKey`, `Kyber_PrivateKey`, `Kyber_PublicKey`, `ML_KEM_Mode`, `KyberMode`; `Botan::create_private_key` (`botan/pk_algs`) arg 1 `^(ML-KEM)$` / `^(Kyber)$`; FFI `botan_privkey_create` arg 2 same, `botan_privkey_load_ml_kem` / `botan_pubkey_load_ml_kem`, `botan_*_load_kyber` (`botan/ffi`) | Enhancer: enum arg `(?:ML_KEM_Mode\|KyberMode)::(?:ML_KEM_\|Kyber)(512\|768\|1024)` -> `ML-KEM-<n>`; string arg `^(?:ML-KEM-\|Kyber-)(512\|768\|1024)(?:-r3\|-90s-r3)?$`; `create_private_key` with no params -> ML-KEM-768 (ML-KEM) / ML-KEM-1024 (Kyber) |
| wolfSSL | `wolfssl/wolfcrypt/wc_mlkem`, `wolfssl/wolfcrypt/mlkem`, `wolfssl/wolfcrypt/kyber` | Methods `wc_MlKemKey_*` and `wc_KyberKey_*` (all; listed above) | Enhancer: `wc_MlKemKey_Init` arg 2 / `wc_MlKemKey_New` arg 1 / `wc_KyberKey_Init` arg 1: `^(?:WC_ML_KEM_\|KYBER)(512\|768\|1024)$`, `^KYBER_LEVEL1$`->512, `3`->768, `5`->1024 |
| Windows CNG | `bcrypt` | `BCryptOpenAlgorithmProvider` arg 2 `^(BCRYPT_MLKEM_ALGORITHM)$` / `^(ML-KEM)$` (as `L"ML-KEM"`); `BCryptGenerateKeyPair` / `BCryptImportKeyPair` arg 1 `^(BCRYPT_MLKEM_ALG_HANDLE)$` | Enhancer: `BCryptSetProperty` arg 3 `BCRYPT_MLKEM_PARAMETER_SET_(512\|768\|1024)` (strip a `(PUCHAR)` cast); absent -> no ParameterSet |

## Compile-check status

All samples were syntax-checked with `c++ -std=c++20 -fsyntax-only -Wall` (Apple clang):
- **OpenSSL** `mlkem_evp_keygen.cpp`, `mlkem_evp_encap_decap.cpp`, `not_mlkem.cpp`: against local Homebrew OpenSSL 3.5.2.
  The name table was also verified at runtime (`EVP_PKEY_Q_keygen` per name, `EVP_PKEY_CTX_new_id(NID_ML_KEM_768)`,
  `EVP_KEM_fetch` for ML-KEM and hybrid names).
- **AWS-LC** `mlkem_awslc.cpp`: against an AWS-LC main header checkout; `NID_KYBER768_R3` does not exist in current
  AWS-LC (it is in v1.40), so the check passed with that one NID defined on the command line.
- **BoringSSL** `mlkem_boringssl.cpp`, `mlkem_boringssl_hpke.cpp`, `not_mlkem.cpp`: against a BoringSSL main header
  checkout. HPKE was also checked against AWS-LC (with `EVP_hpke_mlkem512`). `mlkem_boringssl_kyber_legacy.cpp`: against
  the last BoringSSL `experimental/kyber.h` before removal plus current headers.
- **liboqs** `mlkem_liboqs_c.cpp`, `not_mlkem.cpp`, **liboqs-cpp** `mlkem_liboqs_cpp.cpp`: against liboqs main headers
  (flattened to `oqs/`) with a hand-written `oqsconfig.h` stub, and liboqs-cpp 0.12.0 headers.
- **Botan** `mlkem_botan.cpp`, `mlkem_botan_ffi.cpp`, `not_mlkem.cpp`: against Botan 3.14.1 public headers with a
  hand-written `build.h` stub (deprecation warnings for Kyber R3 / 90s / `botan_pubkey_load_kyber` are expected).
- **wolfSSL** `mlkem_wolfcrypt.cpp`, `not_mlkem.cpp`: against 5.9.6-stable headers with a stub `options.h`;
  `mlkem_wolfcrypt_kyber_legacy.cpp` against 5.7.6-stable headers.
- **Windows CNG** `mlkem_cng.cpp`, `not_mlkem.cpp`: **not compiled** (no Windows SDK; mingw-w64 has no ML-KEM).
  Checked only against Microsoft Learn pages.

Nothing was linked or run except the OpenSSL name probe.

## Sources

- FIPS 203: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf
- OpenSSL 3.5.2 local headers and man pages `EVP_PKEY-ML-KEM(7)`, `EVP_KEM-ML-KEM(7)`; `openssl list -kem-algorithms`;
  OpenSSL 4.1.1 `include/openssl/evp.h`, `hpke.h`: https://github.com/openssl/openssl/tree/openssl-4.1.1/include/openssl
- AWS-LC `include/openssl/evp.h`, `nid.h`, `hpke.h`, `ssl.h`: https://github.com/aws/aws-lc/tree/main/include/openssl ;
  v1.40.0 `nid.h` (Kyber NIDs)
- liboqs `src/kem/kem.h`, `src/kem/kem.c`, `src/kem/ml_kem/kem_ml_kem.h`, `src/kem/kyber/kem_kyber.h`,
  `.CMake/alg_support.cmake`, `RELEASE.md`: https://github.com/open-quantum-safe/liboqs
- liboqs-cpp `include/oqs_cpp.hpp`: https://github.com/open-quantum-safe/liboqs-cpp
- BoringSSL `include/openssl/mlkem.h`, `evp.h`, `hpke.h`, `ssl.h`, `mldsa.h`; history of `include/openssl/kyber.h` and
  `include/openssl/experimental/kyber.h`: https://github.com/google/boringssl
- Botan 3.14.1 `src/lib/pubkey/kyber/kyber_common/kyber.h`, `kyber.cpp`, `kyber/ml_kem/ml_kem.h`, `pk_algs.cpp`,
  `pubkey.h`, `ffi/ffi.h`, `tls/tls_algos.h`; master `ml_kem/ml_kem.h`, `ml_kem/kyber.h`: https://github.com/randombit/botan
- wolfSSL `wolfssl/wolfcrypt/wc_mlkem.h` (master, v5.9.6), `mlkem.h` (v5.8.0-v5.8.4), `kyber.h` (v5.7.6), `ssl.h`,
  `src/ssl.c`, `wc_mldsa.h`, `dilithium.h`: https://github.com/wolfSSL/wolfssl
- Microsoft CNG: https://learn.microsoft.com/en-us/windows/win32/seccng/cng-mlkem-examples ,
  https://learn.microsoft.com/en-us/windows/win32/seccng/cng-algorithm-identifiers ,
  https://learn.microsoft.com/en-us/windows/win32/seccng/cng-property-identifiers ,
  https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptexportkey ,
  https://learn.microsoft.com/en-us/windows/win32/seccng/bcrypt/nf-bcrypt-bcryptencapsulate
- PQClean `crypto_kem/ml-kem-768/clean/api.h`: https://github.com/PQClean/PQClean ; pq-crystals `ref/api.h`:
  https://github.com/pq-crystals/kyber ; mlkem-native `mlkem/mlkem_native.h`: https://github.com/pq-code-package/mlkem-native
- LIM configs: `src/Lim.Common/Resources/FrameworkUsagesExtractors/*MlKem*.json`, `Python.LiboqsKeyEncapsulation.json`,
  `Java/Kotlin/Scala.HybridKeyExchange.json`; enhancers `*MlKemParameterSetEnhancer.json`,
  `Python.LiboqsParameterSetEnhancer.json`, `*MlKemCryptoFunctionEnhancer.json`, `Go.TlsGroupsEnhancer.json`;
  `src/Lim.Common.DotNET/Utils/Frameworks/Crypto/CryptoStrengthDeriver.cs`, `.../Tls/OpenSslTlsNames.cs`
