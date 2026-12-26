# Hybrid ML-KEM in C++ - detection research for LIM `EncryptionAlgorithm` / `"algorithm": "Hybrid-ML-KEM"`

## Summary and scope

A hybrid post-quantum key exchange runs ML-KEM (FIPS 203) and a classical ECDH/XDH exchange together and combines the
two secrets. The secret stays safe if either part breaks. The named schemes are the IETF TLS groups X25519MLKEM768
(0x11EC), SecP256r1MLKEM768 (0x11EB) and SecP384r1MLKEM1024 (0x11ED), the X448 variant (OpenSSL `X448MLKEM1024`,
wolfSSL and OpenSSL master `MLKEM1024X448`), the pre-standard X25519Kyber768Draft00 (0x6399) and SecP256r1Kyber768Draft00
(0x639A), and the X-Wing KEM (ML-KEM-768 + X25519 with a SHA3-256 combiner). All of them map to one LIM label,
**`Hybrid-ML-KEM`**. Its configs are `Java/Kotlin/Scala.HybridKeyExchange.json` (framework "Hybrid Key Exchange
Java/Kotlin/Scala"). There is no Python, Go, Rust, Node or .NET hybrid config yet.

**Scope, from the Java config, which C++ should match:**

| Java shape | Counts as Hybrid-ML-KEM | C++ equivalent |
|---|---|---|
| `KEM/KeyPairGenerator/KeyFactory.getInstance("MLKEM768-X25519-SHA3-256")`, any `^MLKEM\d+-` composite | yes | OpenSSL `EVP_PKEY_CTX_new_from_name(.., "X25519MLKEM768", ..)`, `EVP_KEM_fetch`, oqs-provider names |
| `KEM.getInstance("X-WING")` | yes | BoringSSL `XWING_*`, `EVP_hpke_xwing()` |
| **TLS group configuration**: `SSLParameters.setNamedGroups({"X25519MLKEM768"})`, `System.setProperty("jdk.tls.namedGroups", "X25519MLKEM768,x25519")` | **yes**: a TLS group-list string that names a hybrid group counts | `SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519")`, `SSL_CTX_set1_group_ids(.. SSL_GROUP_X25519_MLKEM768 ..)`, `wolfSSL_UseKeyShare(ssl, WOLFSSL_X25519MLKEM768)`, Botan `Group_Params::HYBRID_X25519_ML_KEM_768`, curl `CURLOPT_SSL_EC_CURVES` |
| Java only lists X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 (the JDK has no others) | - | C++ libraries also have X448 and ML-KEM-512 hybrids, oqs-provider and Kyber-draft hybrids. These are the same algorithm family, so include them |

Other languages record TLS groups as a TLS property (`TlsProperties.Groups`, normalized by
`Lim.Common.DotNET/Utils/Frameworks/Tls/OpenSslTlsNames`, e.g. `?X25519MLKEM768:*x25519/...` ->
`X25519MLKEM768,x25519`). Java emits **both** that TLS row and a Hybrid-ML-KEM `EncryptionAlgorithm` row for the same
call. Do the same in C++: a later C++ TLS config does not replace this one.

**Properties, for parity with `Java.HybridParameterSetEnhancer.json`, `Java.KemCryptoFunctionEnhancer.json` and
`KeyExchangeFrameworksTest`:**
- `ParameterSet` = the ML-KEM part: `ML-KEM-512`, `ML-KEM-768` or `ML-KEM-1024`. X-Wing is `ML-KEM-768`. Kyber
  round-3 sizes map the same way, as Java's ML-KEM enhancer maps `Kyber768` -> `ML-KEM-768`. Every C++ name carries the
  size, in the string or in the symbol.
- `CryptoFunction` = `keygen` / `encapsulate` / `decapsulate`, only for KEM-primitive shapes (OpenSSL EVP, BoringSSL
  X-Wing/HPKE). TLS group configuration has none, as in Java.
- `AlgorithmType=Asymmetric`, `QuantumResistance=Safe` and `NISTEquivalent` (L3 for 768, L5 for 1024) come from the
  crypto strength deriver, from the label and ParameterSet. They are not set in configs.
- No `Curve` / `KeyLength`. Java does not set them for hybrids.

**How C++ names the algorithm:**
1. **By a string**, almost always. OpenSSL and oqs-provider have no NID, constant or getter for a hybrid. The group or
   KEM name is a string argument to a group-list setter or an EVP name lookup. This is the main shape for OpenSSL,
   libcurl, s2n and Botan's text policies.
2. **By a constant**: BoringSSL/AWS-LC `SSL_GROUP_*MLKEM*` / `NID_*MLKEM*`, wolfSSL `WOLFSSL_*MLKEM*` /
   `WOLFSSL_*_KYBER_LEVEL*`, Botan `Group_Params::HYBRID_*`. These usually sit in an array initializer passed to a
   generic setter, so matching needs **identifier references**, not only calls.
3. **By the symbol**: BoringSSL X-Wing functions `XWING_*` and `EVP_hpke_xwing()`.

**Not detectable**: OpenSSL 3.5+, BoringSSL, AWS-LC, Botan 3.8+ and s2n-tls ("default") offer X25519MLKEM768 **by
default**. Most C++ code that uses hybrid key exchange today names nothing. Only explicit configuration can be
detected, which is the same limit as Java.

## Libraries chosen

| Library | Version checked | Headers (as LIM sees them) | Why chosen |
|---|---|---|---|
| OpenSSL 3.5+ (+ oqs-provider) | 3.5.2 local (Homebrew), checked at run time; names also checked on 3.6, 4.0 and master; oqs-provider 0.12.0 / main | `openssl/ssl`, `openssl/evp`, `openssl/provider` | The default TLS/crypto library on every Linux distro. 3.5 (LTS, 2025-04) added the hybrid KEMs and TLS groups. oqs-provider is how OpenSSL 3.0-3.4 users get hybrids, through the same APIs |
| BoringSSL | main `f24cd3c` (2026-12) | `openssl/ssl`, `openssl/nid`, `openssl/xwing`, `openssl/hpke` | Chromium, Android, gRPC, Envoy, Cloudflare. The only library here with **X-Wing**. Group constants differ from OpenSSL |
| AWS-LC (+ s2n-tls) | main `90c8f07`; s2n-tls main | `openssl/ssl`, `openssl/nid`; `s2n` | AWS SDK for C++, s2n-tls and the Rust aws-lc-rs base. Has all three IETF hybrids as constants and NIDs, plus the Kyber drafts until 2026-01 |
| wolfSSL | v5.9.6-stable / master `0829c74` | `wolfssl/ssl`, `wolfssl/options`, `wolfssl/openssl/ssl` (compat) | The main embedded/IoT TLS library. Has the largest set of hybrid group constants (IETF, OQS, Kyber r3) and its own spelling `MLKEM1024X448` |
| Botan 3 | 3.14.1 / main `009bb54` (+ 3.6.0 legacy) | `botan/tls_policy`, `botan/tls_algos` | The main modern C++ TLS library. Hybrids are typed C++ enums in a `Policy` subclass, a shape unlike the C libraries |
| libcurl (extra) | 8.7.1 (macOS SDK) | `curl/curl` | Not a crypto library, but `CURLOPT_SSL_EC_CURVES` is the usual way C++ HTTP clients set TLS groups, with the same group strings |

Considered, not sampled (identifiers checked against upstream headers):
- **liboqs** (`oqs/oqs`): has **no** hybrid KEMs. `OQS_KEM_alg_ml_kem_768` and `OQS_KEM_new("ML-KEM-768")` are pure
  ML-KEM, so they are a trap for this label. Its hybrids live in oqs-provider, which is covered under OpenSSL.
- **GnuTLS** (master): hybrids through priority strings, `gnutls_priority_init(&p, "NORMAL:+GROUP-X25519-MLKEM768",
  nullptr)`, `gnutls_priority_set_direct`, `gnutls_set_default_priority_append(session, "+GROUP-SECP256R1-MLKEM768",
  ..)`. Group tokens: `GROUP-X25519-MLKEM768`, `GROUP-SECP256R1-MLKEM768`, `GROUP-SECP384R1-MLKEM1024`,
  `GROUP-X25519-KYBER768`. Enum `GNUTLS_GROUP_EXP_X25519_MLKEM768` / `_SECP256R1_MLKEM768` / `_SECP384R1_MLKEM1024` /
  `_X25519_KYBER768` (in `gnutls/gnutls`; "EXP" = experimental). Mostly C, rare in C++. A rule would be arg-2 regex
  `(?i)GROUP-(X25519|SECP256R1|SECP384R1)-(MLKEM\d+|KYBER768)` on those three functions.
- Crypto++, libsodium, Mbed TLS: no hybrid ML-KEM. Mbed TLS / TF-PSA-Crypto has no ML-KEM at all as of 3.6 / 1.x.

## Detection facts per library

### OpenSSL 3.5+ (`openssl/ssl`, `openssl/evp`)

**TLS group list (string).** Functions, all taking the list as the **last** argument:
- `SSL_CTX_set1_groups_list(ctx, list)`, `SSL_set1_groups_list(ssl, list)`, and the aliases
  `SSL_CTX_set1_curves_list` / `SSL_set1_curves_list`. All four are **macros** over
  `SSL_CTX_ctrl(ctx, SSL_CTRL_SET_GROUPS_LIST, 0, list)` / `SSL_ctrl(..)`. Tree-sitter sees the macro name as the call,
  so match the macro names. The raw `SSL_CTX_ctrl` form with `SSL_CTRL_SET_GROUPS_LIST` / `SSL_CTRL_SET_CURVES_LIST`
  is rare and optional.
- `SSL_CONF_cmd(cctx, "Groups" | "-groups" | "Curves" | "-curves", list)`: the list is arg 3. The command name is
  case-insensitive in file mode.
- `SSL_CTX_set1_groups(ctx, int* nids, n)` **cannot** express a hybrid in OpenSSL, because hybrids have no NIDs.
- Hybrid names: `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` (3.5+); `curveSM2MLKEM768` (4.0+);
  `MLKEM1024X448`, `MLKEM512X25519`, `SecP256r1MLKEM512` (master, after 4.0). **`X448MLKEM1024` is an EVP KEM but not a
  TLS group in 3.5-4.0**: `SSL_CTX_set1_groups_list(ctx, "X448MLKEM1024")` returns 0 on 3.5.2. It is still an attempt
  to use the hybrid, so a rule may match it.
- Name matching is **case-insensitive** (`OPENSSL_strcasecmp` in `tls1_group_name2id`). On 3.5.2,
  `"x25519mlkem768"` works.
- List syntax (from `SSL_CTX_set1_curves.pod` and `ssl/t1_lib.c`): `:` separates groups and `/` separates tuples.
  Prefix `?` ignores an unknown group, `*` asks for a key share, and **`-` removes** the group. `DEFAULT` is the
  built-in list, which itself starts with `?*X25519MLKEM768:?SecP256r1MLKEM768:?curveSM2MLKEM768`.
  - `"DEFAULT:-X25519MLKEM768"` must **not** produce a match for X25519MLKEM768.
  - `"DEFAULT"` alone is hybrid in practice, but undetectable.
- oqs-provider adds lower-case TLS group names: `x25519_mlkem512`, `p256_mlkem512` (older name), `p384_mlkem768`,
  `x448_mlkem768`, `p521_mlkem1024`, `bp256_mlkem512`, `bp384_mlkem768`, `bp512_mlkem1024`, plus the IETF names and
  `SecP256r1MLKEM512`. 0.6.0 also had `p256_kyber512`, `x25519_kyber512`, `p384_kyber768`, `x448_kyber768`,
  `x25519_kyber768`, `p256_kyber768`, `p521_kyber1024`, `p384_mlkem1024`, `x25519_mlkem768`, `p256_mlkem768`.
  Traps: oqs-provider also has `p256_frodo640aes`, `x25519_hqc1`, `p256_bikel1` and similar, which are hybrids with
  FrodoKEM, HQC or BIKE, not ML-KEM.

**EVP KEM / key (string).** The default provider registers keymgmt + KEM `X25519MLKEM768`, `X448MLKEM1024`,
`SecP256r1MLKEM768`, `SecP384r1MLKEM1024`. Master adds alias `MLKEM1024X448`, `MLKEM512X25519`, `SecP256r1MLKEM512` and
4.0 adds `curveSM2MLKEM768`. Name lookup is case-insensitive. Verified on 3.5.2 with `EVP_PKEY_Q_keygen` and
`EVP_KEM_fetch`, including lower case. These names have no OID, so there is no `OSSL_DECODER`/SPKI shape.
- `EVP_PKEY_CTX_new_from_name(libctx, NAME, propq)` (arg 2). This is the main shape. It is followed by
  `EVP_PKEY_keygen_init`/`EVP_PKEY_generate`/`EVP_PKEY_keygen` (keygen). OpenSSL's own TLS code also uses
  `EVP_PKEY_paramgen` + `EVP_PKEY_set1_encoded_public_key` to import a peer key, then `EVP_PKEY_encapsulate_init` /
  `EVP_PKEY_encapsulate`.
- `EVP_PKEY_Q_keygen(libctx, propq, NAME)` (arg 3).
- `EVP_KEM_fetch(libctx, NAME, propq)` and `EVP_KEYMGMT_fetch(libctx, NAME, propq)` (arg 2).
- `EVP_PKEY_encapsulate[_init]` / `EVP_PKEY_decapsulate[_init]` are generic. They are a hybrid use only when the same
  function names the hybrid, so they feed `CryptoFunction`, not detection.

C++ shapes in the samples: `#define` and `constexpr const char*` list constants, `std::string` built and passed as
`.c_str()` (needs local string tracking, otherwise accept a miss), and `std::unique_ptr<SSL_CTX,
decltype(&SSL_CTX_free)>` / `std::unique_ptr<EVP_PKEY_CTX, ...>` with `.get()`.

### BoringSSL (`openssl/ssl`, `openssl/nid`, `openssl/xwing`, `openssl/hpke`)

- **Group ids (constant):** `SSL_GROUP_X25519_MLKEM768` (0x11ec). The legacy `SSL_GROUP_X25519_KYBER768_DRAFT00`
  (0x6399) and alias `SSL_CURVE_X25519_KYBER768_DRAFT00` were removed 2026-07-21 (commit `188ce3c13a`). Pinned
  forks still have them, often behind `#if defined(SSL_GROUP_X25519_KYBER768_DRAFT00)`. Setters:
  `SSL_CTX_set1_group_ids(ctx, const uint16_t*, size_t)`, `SSL_set1_group_ids`,
  `SSL_CTX_set1_group_ids_with_flags(ctx, ids, flags, n)`, `SSL_set1_group_ids_with_flags`.
- **NIDs (constant):** `NID_X25519MLKEM768` (965), legacy `NID_X25519Kyber768Draft00` (964). Setters
  `SSL_CTX_set1_groups(ctx, const int*, size_t)` / `SSL_set1_groups`.
- **Names (string):** `SSL_CTX_set1_groups_list` / `SSL_set1_groups_list` with `"X25519MLKEM768"`, legacy
  `"X25519Kyber768Draft00"`. Matching is **case-sensitive** (`strncmp` in `ssl/ssl_key_share.cc`). BoringSSL main has
  no `*_curves_list`.
- **X-Wing (the symbol names the algorithm), `openssl/xwing`:** `XWING_generate_key(pub, struct XWING_private_key*)`,
  `XWING_public_from_private`, `XWING_encap(ct, ss, pub)`, `XWING_encap_external_entropy(ct, ss, pub, eseed)`,
  `XWING_decap(ss, ct, priv)`, `XWING_marshal_private_key(CBB*, priv)`, `XWING_parse_private_key(priv, CBS*)`. Type
  `struct XWING_private_key`. Macros `XWING_PUBLIC_KEY_BYTES` (1216), `XWING_PRIVATE_KEY_BYTES` (32),
  `XWING_CIPHERTEXT_BYTES` (1120), `XWING_SHARED_SECRET_BYTES` (32). Added 2025-04-29.
- **HPKE X-Wing, `openssl/hpke`:** `EVP_hpke_xwing()` (KEM getter), id `EVP_HPKE_XWING` (0x647a). It is passed to
  `EVP_HPKE_KEY_generate`, `EVP_HPKE_KEY_init`, `EVP_HPKE_CTX_setup_sender`, `EVP_HPKE_CTX_setup_recipient` and the
  other setup functions.
- C++: `bssl::UniquePtr<SSL_CTX|SSL|EVP_HPKE_KEY>`, `bssl::ScopedEVP_HPKE_CTX`, `bssl::ScopedCBB`, `std::array<uint16_t,
  N>` id lists, a class holding an `XWING_private_key` member.
- Traps: `SSL_GROUP_MLKEM1024` / `"MLKEM1024"` / `NID_ML_KEM_1024` (pure ML-KEM group), `MLKEM768_*`/`MLKEM1024_*`
  (`openssl/mlkem`, pure), `EVP_hpke_mlkem768()` / `EVP_hpke_mlkem1024()` (pure ML-KEM HPKE), `X25519*` and
  `EVP_hpke_x25519_hkdf_sha256` (EC). The default group list already starts with X25519MLKEM768.

### AWS-LC (`openssl/ssl`, `openssl/nid`) and s2n-tls (`s2n`)

- **Group ids:** `SSL_GROUP_SECP256R1_MLKEM768` (0x11EB), `SSL_GROUP_X25519_MLKEM768` (0x11EC),
  `SSL_GROUP_SECP384R1_MLKEM1024` (0x11ED). Legacy `SSL_GROUP_SECP256R1_KYBER768_DRAFT00` (0x639A) and
  `SSL_GROUP_X25519_KYBER768_DRAFT00` (0x6399) were there from 2023-11 until PR #2941 (2026-01). Setters are the same as
  BoringSSL: `SSL_CTX_set1_group_ids`, `SSL_set1_group_ids`.
- **NIDs:** `NID_X25519MLKEM768` (991), `NID_SecP256r1MLKEM768` (992), `NID_SecP384r1MLKEM1024` (998). Legacy
  `NID_X25519Kyber768Draft00`, `NID_SecP256r1Kyber768Draft00`. Setters `SSL_CTX_set1_groups` / `SSL_set1_groups`.
- **Names (case-sensitive):** `"X25519MLKEM768"`, `"SecP256r1MLKEM768"`, `"SecP384r1MLKEM1024"`, legacy
  `"X25519Kyber768Draft00"`, `"SecP256r1Kyber768Draft00"`. They go to `SSL_CTX_set1_groups_list`,
  `SSL_set1_groups_list`, `SSL_CTX_set1_curves_list` and `SSL_set1_curves_list`. AWS-LC has the curves aliases as
  real functions.
- AWS-LC has no hybrid EVP KEM. `EVP_PKEY_CTX_new_id(EVP_PKEY_KEM)` + `EVP_PKEY_CTX_kem_set_params(ctx,
  NID_MLKEM768)` is pure ML-KEM, so it is a trap. The pure group traps are `SSL_GROUP_MLKEM512/768/1024` and the names
  `"MLKEM768"` / `"ML-KEM-768"`.
- **s2n-tls** has no group API. Key exchange comes from a policy name:
  `s2n_config_set_cipher_preferences(config, "<policy>")` /
  `s2n_connection_set_cipher_preferences(conn, "<policy>")`.
  - The only policy names that say "PQ" are `"default_pq"` (= 20251014: all three hybrids), `"20230317_pq"`,
    `"20241001_pq_mixed"` (x25519+mlkem768, secp256r1+mlkem768) and the ELB `...-PQ-...` names.
  - `"default"` and the date names (`"20250512"`, `"20251014"`) also enable hybrids, but nothing in the name says so.
  - `"cnsa_2"` is pure ML-KEM-1024.
  - Optional rule, low value.

### wolfSSL (`wolfssl/ssl`; compat `wolfssl/openssl/ssl`)

- **Constants (enum in `wolfssl/ssl.h`).**
  - IETF hybrids, behind `WOLFSSL_PQC_HYBRIDS`, which is on by default: `WOLFSSL_SECP256R1MLKEM768` (4587),
    `WOLFSSL_X25519MLKEM768` (4588), `WOLFSSL_SECP384R1MLKEM1024` (4589), `WOLFSSL_MLKEM1024X448` (4591).
  - OQS-codepoint hybrids, behind `WOLFSSL_EXTRA_PQC_HYBRIDS`: `WOLFSSL_SECP256R1MLKEM512`,
    `WOLFSSL_SECP384R1MLKEM768`, `WOLFSSL_SECP521R1MLKEM1024`, `WOLFSSL_X25519MLKEM512`, `WOLFSSL_X448MLKEM768`, and
    `WOLFSSL_P256_ML_KEM_512_OLD` / `_P384_ML_KEM_768_OLD` / `_P521_ML_KEM_1024_OLD` behind
    `WOLFSSL_ML_KEM_USE_OLD_IDS`.
  - Kyber r3 hybrids: `WOLFSSL_P256_KYBER_LEVEL1`, `WOLFSSL_P384_KYBER_LEVEL3`, `WOLFSSL_P521_KYBER_LEVEL5`,
    `WOLFSSL_X25519_KYBER_LEVEL1`, `WOLFSSL_X448_KYBER_LEVEL3`, `WOLFSSL_X25519_KYBER_LEVEL3`,
    `WOLFSSL_P256_KYBER_LEVEL3`. LEVEL1/3/5 = 512/768/1024.
- **Setters:** `wolfSSL_UseKeyShare(ssl, word16 group)`, `wolfSSL_CTX_UseSupportedCurve(ctx, group)`,
  `wolfSSL_UseSupportedCurve(ssl, group)`, `wolfSSL_CTX_set_groups(ctx, int* groups, count)`,
  `wolfSSL_set_groups`, `wolfSSL_CTX_set1_groups` / `wolfSSL_set1_groups` (OPENSSL_EXTRA).
- **Names (`wolfSSL_CTX_set1_groups_list`, `wolfSSL_set1_groups_list`, `wolfSSL_CTX_set1_curves_list`,
  `wolfSSL_set1_curves_list`):** matched **case-insensitively** (`XSTRNCASECMP`).
  - Hybrid names: `"SecP256r1MLKEM768"`, `"SecP384r1MLKEM1024"`, `"X25519MLKEM768"`, **`"MLKEM1024X448"`** (not
    X448MLKEM1024); extra `"SecP256r1MLKEM512"`, `"SecP384r1MLKEM768"`, `"SecP521r1MLKEM1024"`, `"X25519MLKEM512"`,
    `"X448MLKEM768"`; Kyber `"P256_KYBER_LEVEL1"`, `"P384_KYBER_LEVEL3"`, `"P256_KYBER_LEVEL3"`,
    `"P521_KYBER_LEVEL5"`, `"X25519_KYBER_LEVEL1"`, `"X25519_KYBER_LEVEL3"`, `"X448_KYBER_LEVEL3"`.
- The compat layer `#define`s `SSL_CTX_set1_groups_list` -> `wolfSSL_CTX_set1_groups_list` and so on, so OpenSSL-style
  code under `wolfssl/openssl/ssl` looks the same as OpenSSL code.
- Traps: `WOLFSSL_ML_KEM_512/768/1024` and `"ML_KEM_768"` / `"MLKEM768"` (pure), `WOLFSSL_KYBER_LEVEL1/3/5` and
  `"KYBER_LEVEL3"` (pure Kyber). These are substrings of the hybrid constants: anchor on the full identifier.

### Botan 3 (`botan/tls_policy`, `botan/tls_algos`)

- Hybrids exist **only as TLS groups**. Botan has no stand-alone hybrid KEM or X-Wing; `hybrid_kem` is an internal
  module, and `HPKE::KEM_Code` (3.14) is DHKEM only.
- **Enum constants:** `Botan::TLS::Group_Params_Code::HYBRID_X25519_ML_KEM_768` (0x11EC),
  `HYBRID_SECP256R1_ML_KEM_768` (0x11EB), `HYBRID_SECP384R1_ML_KEM_1024` (0x11ED, added in 3.8).
  - `class Group_Params` has `using enum Group_Params_Code`, so `Botan::TLS::Group_Params::HYBRID_X25519_ML_KEM_768`
    names the same value. User code may also write `using enum Botan::TLS::Group_Params_Code;` and then the bare
    `HYBRID_SECP256R1_ML_KEM_768`.
  - Kyber r3 hybrids (3.0-3.7, removed in 3.8): `HYBRID_X25519_KYBER_512_R3_CLOUDFLARE`,
    `HYBRID_X25519_KYBER_512_R3_OQS`, `HYBRID_X25519_KYBER_768_R3_OQS`, `HYBRID_X448_KYBER_768_R3_OQS`,
    `HYBRID_SECP256R1_KYBER_512_R3_OQS`, `HYBRID_SECP256R1_KYBER_768_R3_OQS`, `HYBRID_SECP384R1_KYBER_768_R3_OQS`,
    `HYBRID_SECP521R1_KYBER_1024_R3_OQS`.
- **Where they appear:** the return value of an override of `virtual std::vector<Group_Params>
  Botan::TLS::Policy::key_exchange_groups() const` or `key_exchange_groups_to_offer() const` in a user subclass.
- **Strings (exact, case-sensitive `==` in `Group_Params::from_string`):** `"x25519/ML-KEM-768"`,
  `"secp256r1/ML-KEM-768"`, `"secp384r1/ML-KEM-1024"`. 3.0-3.7 also had `"x25519/Kyber-512-r3/cloudflare"`,
  `"x25519/Kyber-512-r3"`, `"x25519/Kyber-768-r3"`, `"x448/Kyber-768-r3"`, `"secp256r1/Kyber-512-r3"`,
  `"secp256r1/Kyber-768-r3"`, `"secp384r1/Kyber-768-r3"`, `"secp521r1/Kyber-1024-r3"`. Shapes:
  - `Botan::TLS::Group_Params::from_string(name)`;
  - `Botan::TLS::Text_Policy(std::string_view)` with a `key_exchange_groups = ...` or
    `key_exchange_groups_to_offer = ...` line (space-separated);
  - `Text_Policy::set("key_exchange_groups", "...")`.
- The default `Botan::TLS::Policy::key_exchange_groups()` lists the three hybrids first, so the default is hybrid and
  undetectable.
- Traps: `Group_Params::ML_KEM_512/768/1024` and `"ML-KEM-768"` (pure); `HYBRID_*_eFRODOKEM_*_OQS` and
  `"x25519/eFrodoKEM-640-AES"` (FrodoKEM hybrids); `Group_Params::is_pqc_hybrid[_ml_kem]()` (inspection);
  `Botan::create_private_key("ML-KEM", ..)` (pure).

### libcurl (`curl/curl`)

`curl_easy_setopt(handle, CURLOPT_SSL_EC_CURVES, "X25519MLKEM768:X25519")` (7.73+). The backend gets the string
unchanged, so the names and case rules are the backend's (OpenSSL: case-insensitive; BoringSSL/AWS-LC: case-sensitive).
Gate on arg 2 = `CURLOPT_SSL_EC_CURVES`. A hybrid name inside another option, such as a URL, is not a use.

## False-positive traps (all libraries)

- **Pure ML-KEM is a separate label**, researched in `../ml-kem/`: `MLKEM768`, `ML-KEM-768`, `SSL_GROUP_MLKEM1024`,
  `WOLFSSL_ML_KEM_768`, `Group_Params::ML_KEM_768`, `EVP_hpke_mlkem768`, `MLKEM768_generate_key`,
  `OQS_KEM_alg_ml_kem_768`.
  - Every hybrid name **contains** a pure name as a substring (`X25519`**`MLKEM768`**, `x25519_`**`mlkem512`**,
    `WOLFSSL_X25519`**`MLKEM768`**). The ML-KEM rules must be anchored (`^...$` on strings, full identifiers on
    symbols) so they do not also fire on hybrids, and the hybrid rules must not fire on pure names.
  - In a mixed list like `"X25519MLKEM768:MLKEM1024"` both labels are correct.
- **Plain X25519/X448/P-256 (EC label):** `"X25519"`, `SSL_GROUP_X25519`, `WOLFSSL_ECC_X25519`,
  `Group_Params::X25519`, `X25519_keypair`. These sit next to the hybrid in almost every group list; each label gets its
  own row.
- **`-` prefix in OpenSSL group lists** removes the group: `"DEFAULT:-X25519MLKEM768"`.
- **Other PQ hybrids that are not ML-KEM:** oqs-provider `p256_frodo640aes`, `x25519_efrodo640shake`, `x25519_hqc1`,
  `p256_bikel1`; Botan `HYBRID_X25519_eFRODOKEM_640_AES_OQS`.
- **Inspection, not use:** `EVP_PKEY_is_a(pkey, "X25519MLKEM768")`, `SSL_get0_group_name`, `SSL_group_to_name`,
  `SSL_get_negotiated_group`, BoringSSL `SSL_get_group_id`/`SSL_get_group_name`, `wolfSSL_get_curve_name`, Botan
  `is_pqc_hybrid()`, and string compares or log lines that contain the name.
- **Provider loading** `OSSL_PROVIDER_load(ctx, "oqsprovider")` says nothing about the algorithm.
- `SSL_GROUP_FLAG_EQUAL_PREFERENCE_WITH_NEXT` and `SSL_CTRL_SET_GROUPS_LIST` are flags/ctrl codes, not algorithms.

## Suggested detection rules (sketch, not a config)

Framework name: **"Hybrid Key Exchange C++"**. This mirrors Java so the enhancers can target it. No `Cpp.*.json` uses
`Methods`/`MethodsWithArguments` yet, so C++ first needs call and argument matching, as for the other crypto labels.
Gate on any include under the library directory (`openssl/*`, `wolfssl/*`, `botan/*`, `curl/*`, `s2n`), not on the
declaring header. `ArgumentIndex` below is 0-based.

Shared regexes:
- `GROUP_TOKEN` (one hybrid name inside a list; the lookbehind rejects the `-` remove prefix and longer identifiers):
  ```
  (?i)(?<![\w-])(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|X448MLKEM1024|MLKEM1024X448|MLKEM512X25519|SecP256r1MLKEM512|SecP384r1MLKEM768|SecP521r1MLKEM1024|X25519MLKEM512|X448MLKEM768|curveSM2MLKEM768|X25519Kyber768Draft00|SecP256r1Kyber768Draft00|(?:p256|p384|p521|x25519|x448|bp256|bp384|bp512)_(?:mlkem|kyber)\d+|(?:P256|P384|P521|X25519|X448)_KYBER_LEVEL[135])(?![\w])
  ```
  Java uses one config entry per group name with an unanchored `(X25519MLKEM768)`. Either form works. The single
  alternation is easier to keep in step with the enhancer.
- `KEM_NAME` (a whole string): `(?i)^(X25519MLKEM768|X448MLKEM1024|MLKEM1024X448|MLKEM512X25519|SecP256r1MLKEM768|SecP256r1MLKEM512|SecP384r1MLKEM1024|curveSM2MLKEM768|(?:p256|p384|p521|x25519|x448|bp256|bp384|bp512)_(?:mlkem|kyber)\d+)$`

Rules:
- **OpenSSL / BoringSSL / AWS-LC / wolfSSL compat** (`openssl/*`, `wolfssl/openssl/*`), `MethodsWithArguments` Regexp:
  - `GROUP_TOKEN` on arg 1 of `SSL_CTX_set1_groups_list`, `SSL_set1_groups_list`, `SSL_CTX_set1_curves_list`,
    `SSL_set1_curves_list`;
  - `GROUP_TOKEN` on arg 2 of `SSL_CONF_cmd`. Optionally also require arg 1 to match `(?i)^-?(groups|curves)$`, if the
    engine can test two arguments. If it cannot, the hybrid names are distinctive enough without it;
  - `KEM_NAME` on arg 1 of `EVP_PKEY_CTX_new_from_name`, `EVP_KEM_fetch`, `EVP_KEYMGMT_fetch`, and arg 2 of
    `EVP_PKEY_Q_keygen`.
- **wolfSSL native** (`wolfssl/*`): `GROUP_TOKEN` on arg 1 of `wolfSSL_CTX_set1_groups_list`,
  `wolfSSL_set1_groups_list`, `wolfSSL_CTX_set1_curves_list`, `wolfSSL_set1_curves_list`.
- **libcurl** (`curl/*`): `GROUP_TOKEN` on arg 2 of `curl_easy_setopt`, only when arg 1 is `CURLOPT_SSL_EC_CURVES`.
- **Symbol rules: identifier references** (a constant in an array initializer, a return list or a call argument).
  This needs C++ identifier matching. Without it, the fallback is a regex on the full text of the call arguments of the
  setter (works only for inline initializers):
  - BoringSSL/AWS-LC: `SSL_GROUP_X25519_MLKEM768`, `SSL_GROUP_SECP256R1_MLKEM768`, `SSL_GROUP_SECP384R1_MLKEM1024`,
    `SSL_GROUP_X25519_KYBER768_DRAFT00`, `SSL_GROUP_SECP256R1_KYBER768_DRAFT00`, `SSL_CURVE_X25519_KYBER768_DRAFT00`,
    `NID_X25519MLKEM768`, `NID_SecP256r1MLKEM768`, `NID_SecP384r1MLKEM1024`, `NID_X25519Kyber768Draft00`,
    `NID_SecP256r1Kyber768Draft00`.
  - wolfSSL: `^WOLFSSL_(SECP(256|384|521)R1MLKEM\d+|X25519MLKEM\d+|X448MLKEM\d+|MLKEM1024X448|P(256|384|521)_ML_KEM_\d+_OLD|(P256|P384|P521|X25519|X448)_KYBER_LEVEL[135])$`.
  - Botan (`botan/*`): `^HYBRID_(X25519|X448|SECP256R1|SECP384R1|SECP521R1)_(ML_KEM_\d+|KYBER_\d+_R3_(OQS|CLOUDFLARE))$`,
    qualified by `Botan::TLS::Group_Params::` or `Group_Params_Code::`, or bare after `using enum`.
- **BoringSSL X-Wing** (`openssl/xwing`, `openssl/hpke`), `Methods` with no argument check: `XWING_generate_key`,
  `XWING_public_from_private`, `XWING_encap`, `XWING_encap_external_entropy`, `XWING_decap`,
  `XWING_marshal_private_key`, `XWING_parse_private_key`, `EVP_hpke_xwing`. An `Imports` entry `openssl/xwing` alone
  would also be a sound signal, because the header has nothing else.
- **Botan strings** (`botan/*`):
  - `^(x25519|x448|secp256r1|secp384r1|secp521r1)/(ML-KEM-\d+|Kyber-\d+-r3)(/cloudflare)?$` on arg 0 of
    `Botan::TLS::Group_Params::from_string`;
  - `(?:^|\s)(?:x25519|x448|secp256r1|secp384r1|secp521r1)/(?:ML-KEM-\d+|Kyber-\d+-r3)` on arg 0 of the
    `Botan::TLS::Text_Policy` constructor (incl. `std::make_shared<Botan::TLS::Text_Policy>`) and arg 1 of
    `Text_Policy::set`.
- **s2n (optional):** `(?i)^(default_pq|\d{8}_pq(_mixed)?)$|-PQ-` on arg 1 of `s2n_config_set_cipher_preferences` /
  `s2n_connection_set_cipher_preferences`.

Enhancers (per function, like `Java.HybridParameterSetEnhancer.json`):
- `ParameterSet`, `RegexpToValue` + `FixedValue` on the same arguments and identifiers:
  - `ML-KEM-512`: `(?i)(MLKEM512X25519|SecP256r1MLKEM512|X25519MLKEM512|_(mlkem|kyber)512|KYBER_LEVEL1|_ML_KEM_512|Kyber-512)`
  - `ML-KEM-768`: `(?i)(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM768|X448MLKEM768|curveSM2MLKEM768|Kyber768Draft00|KYBER768_DRAFT00|_(mlkem|kyber)768|KYBER_LEVEL3|_ML_KEM_768|ML-KEM-768|Kyber-768|XWING|xwing)`
  - `ML-KEM-1024`: `(?i)(SecP384r1MLKEM1024|SecP521r1MLKEM1024|X448MLKEM1024|MLKEM1024X448|_(mlkem|kyber)1024|KYBER_LEVEL5|_ML_KEM_1024|ML-KEM-1024|Kyber-1024)`

  A list can name hybrids of different sizes (`"SecP384r1MLKEM1024:X25519MLKEM768"`). Java has not met this case:
  take the first match, i.e. the first-preferred group, and the samples' headers assume that.
- `CryptoFunction`, `MethodMatch`, accumulating, as in `Java.KemCryptoFunctionEnhancer.json`:
  - `EVP_PKEY_keygen`, `EVP_PKEY_generate`, `EVP_PKEY_Q_keygen`, `XWING_generate_key`, `XWING_public_from_private`,
    `EVP_HPKE_KEY_generate` -> `keygen`;
  - `EVP_PKEY_encapsulate`, `EVP_PKEY_encapsulate_init`, `XWING_encap`, `XWING_encap_external_entropy`,
    `EVP_HPKE_CTX_setup_sender` -> `encapsulate`;
  - `EVP_PKEY_decapsulate`, `EVP_PKEY_decapsulate_init`, `XWING_decap`, `EVP_HPKE_CTX_setup_recipient` ->
    `decapsulate`.
- Add "Hybrid Key Exchange C++" to the crypto strength deriver's hybrid case (QuantumResistance=Safe), as was done for
  Java.

## Samples and compile-check status

| Dir | Files | Checked |
|---|---|---|
| `openssl/` | `hybrid_tls_groups.cpp`, `hybrid_evp_kem.cpp`, `hybrid_oqsprovider.cpp`, `not_hybrid_ml_kem.cpp`, `CMakeLists.txt` | `c++ -std=c++20 -fsyntax-only` against local OpenSSL 3.5.2 (Homebrew). The names were also **run** on 3.5.2 in a scratch program: all four KEMs keygen + fetch, lower case works, `"X448MLKEM1024"` is rejected as a TLS group, `"DEFAULT:-X25519MLKEM768"` is accepted, paramgen on `X25519MLKEM768` works. oqs-provider names were checked only against its README/ALGORITHMS.md |
| `boringssl/` | `hybrid_tls_groups_boringssl.cpp`, `hybrid_xwing_boringssl.cpp`, `not_hybrid_ml_kem.cpp` | `-fsyntax-only` against BoringSSL main `f24cd3c` headers (sparse clone in scratch). The legacy Kyber branch is `#if`-guarded; its identifiers were checked against the removal commit `188ce3c13a` |
| `aws-lc/` | `hybrid_tls_groups_awslc.cpp`, `s2n_policy.cpp`, `not_hybrid_ml_kem.cpp`, `CMakeLists.txt` | `-fsyntax-only` against AWS-LC main `90c8f07` headers and s2n-tls `api/s2n.h` (main). The legacy Kyber identifiers were checked against PR #2941 |
| `wolfssl/` | `hybrid_tls_groups_wolfssl.cpp`, `hybrid_openssl_compat_wolfssl.cpp`, `not_hybrid_ml_kem.cpp`, `CMakeLists.txt` | `-fsyntax-only` against wolfSSL master `0829c74` headers, with a hand-written stub `wolfssl/options.h` (TLS13, ECC, 25519/448, MLKEM, PQC hybrids, extra hybrids, Kyber, OPENSSL_EXTRA). This was not a configured build |
| `botan/` | `hybrid_tls_policy_botan.cpp`, `hybrid_tls_policy_botan_legacy.cpp`, `not_hybrid_ml_kem.cpp`, `CMakeLists.txt` | `-fsyntax-only` against Botan main `009bb54` public headers (flattened, with a stub `botan/build.h`). The legacy file was checked the same way against Botan 3.6.0. Not checked against an installed Botan |
| `libcurl/` | `hybrid_curl_groups.cpp`, `CMakeLists.txt` | `-fsyntax-only` against macOS SDK curl 8.7.1 |

## Sources

- LIM: `src/Lim.Common/Resources/FrameworkUsagesExtractors/{Java,Kotlin,Scala}.HybridKeyExchange.json`,
  `FrameworkUsagesEnhancers/Java.HybridParameterSetEnhancer.json`, `Java.KemCryptoFunctionEnhancer.json`,
  `Java.MlKemParameterSetEnhancer.json`, `src/Lim.FeaturesExtractor.Java/.../KeyExchangeFrameworksTest.java`,
  `tests/UnitTests/Lim.Common.DotNET.Tests/Utils/Frameworks/Tls/OpenSslTlsNamesTests.cs`.
- OpenSSL: https://github.com/openssl/openssl/blob/master/providers/implementations/include/prov/names.h (also on
  branches openssl-3.5, -3.6, -4.0), `providers/common/capabilities.c`, `ssl/t1_lib.c` (TLS_DEFAULT_GROUP_LIST, prefix
  handling, `OPENSSL_strcasecmp`), `ssl/ssl_conf.c`, `doc/man3/SSL_CTX_set1_curves.pod`; local
  `/opt/homebrew/opt/openssl@3/include/openssl/ssl.h` (3.5.2), `openssl list -kem-algorithms -tls-groups`.
- oqs-provider: https://github.com/open-quantum-safe/oqs-provider/blob/main/README.md, `ALGORITHMS.md`, README at tag
  0.6.0. liboqs: https://github.com/open-quantum-safe/liboqs/blob/main/src/kem/kem.h.
- BoringSSL: https://github.com/google/boringssl/blob/main/include/openssl/ssl.h, `include/openssl/xwing.h`,
  `include/openssl/hpke.h`, `include/openssl/nid.h`, `ssl/ssl_key_share.cc`; commit 188ce3c13a ("Remove old Kyber
  hybrid from the TLS stack").
- AWS-LC: https://github.com/aws/aws-lc/blob/main/include/openssl/ssl.h, `include/openssl/nid.h`,
  `include/openssl/evp.h`, `ssl/ssl_key_share.cc`; PR #2941 ("Remove Kyber completely").
- s2n-tls: https://github.com/aws/s2n-tls/blob/main/docs/usage-guide/topics/ch16-post-quantum.md, `ch06-security-policies.md`,
  `tls/s2n_security_policies.c`, `tls/s2n_kem_preferences.c`, `api/s2n.h`.
- wolfSSL: https://github.com/wolfSSL/wolfssl/blob/master/wolfssl/ssl.h, `wolfssl/openssl/ssl.h`, `src/ssl.c`
  (curve-name table, `set_curves_list`), `configure.ac`.
- Botan: https://github.com/randombit/botan/blob/master/src/lib/tls/tls_algos.h, `tls_algos.cpp`, `tls_policy.h`,
  `tls_policy.cpp`, `tls_text_policy.cpp`, `src/lib/pubkey/hpke/hpke.h`, `src/lib/pubkey/hybrid_kem/info.txt`; the same
  files at tags 3.6.0, 3.8.0.
- GnuTLS: https://github.com/gnutls/gnutls/blob/master/lib/includes/gnutls/gnutls.h.in, `lib/algorithms/groups.c`,
  `tests/pqc-hybrid-kx.sh`.
- libcurl: macOS SDK `curl/curl.h` (8.7.1), `CURLOPT_SSL_EC_CURVES`.
- X-Wing: draft-connolly-cfrg-xwing-kem. TLS hybrids: draft-ietf-tls-ecdhe-mlkem; X448: draft-preussmattsson-tls-mlkem1024-x448.
