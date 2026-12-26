# Diffie-Hellman in C++ - detection research for LIM `EncryptionAlgorithm` / `"algorithm": "DH"`

## Summary

Finite-field Diffie-Hellman (PKCS #3 DH, ANSI X9.42 DH, and the authenticated MQV family over GF(p)) is a key-agreement
scheme over a prime modulus p with generator g. Code uses it in four steps: domain-parameter generation (or picking a
named group: RFC 7919 `ffdhe2048..8192`, RFC 3526 / 2409 MODP `modp_1536..8192`, RFC 5114 `1024_160` / `2048_224` /
`2048_256`), key generation, import/export of keys and parameters, and computing the shared secret. All of these map
to the single LIM label `"algorithm": "DH"`.

LIM scope (read from the existing configs, kept for parity):
- `"DH"` = finite-field DH only. `Java/Kotlin/Scala.DiffieHellmanKeyExchange.json` match JCA `KeyAgreement`,
  `KeyPairGenerator`, `KeyFactory`, `AlgorithmParameterGenerator`, `AlgorithmParameters` `getInstance("DH" |
  "DiffieHellman")`, `KeyAgreement.getInstance("MQV")`, and BouncyCastle `DHAgreement`, `DHBasicAgreement`,
  `DHStandardGroups`, `DHUnifiedAgreement`, `MQVBasicAgreement`, `DHDomainParameterSpec`, `DHUParameterSpec`.
  `Python.CryptographyDiffieHellman.json` matches the `cryptography...asymmetric.dh` import and `generate_parameters`.
  `Node.DiffieHellmanKeyExchange.json` matches `createDiffieHellman`, `getDiffieHellman`, `createDiffieHellmanGroup`
  and `generateKeyPair[Sync]("dh")`. `Dotnet.DiffieHellmanKeyExchange.json` matches BouncyCastle `DH*` classes.
- ECDH, X25519 and X448 are NOT `"DH"`: `*.EcdhKeyExchange.json` and `*.XdhKeyExchange.json` (Java, Kotlin, Scala,
  Node, Rust) set `"algorithm": "EC"`. The EC label is researched in `../ec/`.
- TLS settings that enable or parameterise DHE are NOT `"DH"`: `Python.TLS.json` (`Types: ["Tls"]`) holds
  `set_ecdh_curve` / `set_tmp_ecdh`, and `FrameworkUsageProperties.TlsProperties` has `TlsCipherList` / `TlsGroups` /
  `TlsCipherSuites`; `OpenSslTlsNames.cs` already decodes `DHE-*` / `DH-*` cipher names. No language tags a TLS DH
  setting with `"algorithm": "DH"`.

Properties:
- `KeyLength` = modulus bits. No existing DH config captures it, but `CryptoStrengthDeriver` has
  `Family.FiniteFieldDiffieHellman` (`"dh"`) and turns `KeyLength` into `ClassicalStrength` / `NISTEquivalent` with the
  RSA table, so C++ should capture it wherever the code states it: a prime-length argument, a group name/NID/macro
  whose number is the size (`ffdhe2048` -> 2048, `modp_3072` -> 3072, `dh_2048_256` -> 2048), or a key-size argument.
- No `Curve` / `Mode` / `Padding`. There is no "Group" property; encode the group only through `KeyLength`.
- `CryptoFunction`: the samples annotate `keygen` / `keyagree` for information only. CBOM maps `"dh"` to primitive
  `key-agree` regardless, and `CycloneDxCbomGenerator.FunctionByCapturedFunction` has no `keyagree` entry (it would be
  emitted as `other` plus a stray property). Parity with the other DH configs: set no `CryptoFunction`.

How C++ names DH (differs per library): by function name (OpenSSL `DH_*`, `EVP_PKEY_CTX_set_dh_*`, mbedTLS
`mbedtls_dhm_*`, Botan FFI `botan_privkey_create_dh`), by type (Crypto++ `CryptoPP::DH`, Botan `Botan::DH_PrivateKey`),
by a key-type constant (`EVP_PKEY_DH`, `EVP_PKEY_DHX`, `PSA_KEY_TYPE_DH_KEY_PAIR`, `PSA_ALG_FFDH`, `CALG_DH_EPHEM`,
`BCRYPT_DH_ALG_HANDLE`), or by a string argument to a generic function (`EVP_PKEY_CTX_new_from_name(.., "DH", ..)`,
`Botan::create_private_key("DH", ..)`, `BCryptOpenAlgorithmProvider(.., L"DH", ..)`). Unlike EC, every DH key is a
key-agreement key, so a DH key creation/load site can be reported on its own; no derive-call gate is needed.

## Libraries chosen

| Library | Version checked | Headers (as LIM sees them) | Why chosen |
|---|---|---|---|
| OpenSSL (+ BoringSSL / LibreSSL) | 3.5.2 local; 4.1.1 upstream `dh.h` diffed (only `DH_get0_engine` removed); BoringSSL main | `openssl/dh`, `openssl/evp`, `openssl/core_names`, `openssl/bn`, `openssl/pem`, `openssl/decoder`, `openssl/obj_mac` | The default crypto library on every Linux distro and the most-used C/C++ crypto dependency on GitHub; BoringSSL ships in Chromium/gRPC/Envoy/Android |
| Crypto++ | 8.9.0 | `cryptopp/dh`, `cryptopp/dh2`, `cryptopp/mqv`, `cryptopp/hmqv`, `cryptopp/fhmqv` (Debian also `crypto++/...`) | Most-used native C++ crypto class library; packaged in Debian/Fedora/Homebrew/vcpkg/conan |
| Botan | 3.14.1 (current), 2.19.5 (legacy, EOL) | `botan/dh`, `botan/dl_group`, `botan/pk_algs`, `botan/pubkey`, `botan/ffi` | Second modern C++ crypto library, packaged everywhere; string-driven API |
| Mbed TLS (+ TF-PSA-Crypto) | 3.6.8 LTS; 4.x / TF-PSA-Crypto 1.3.0 checked upstream | `mbedtls/dhm` (3.6 only), `psa/crypto` | Dominant crypto/TLS library in embedded C/C++ (ESP-IDF, Zephyr, Arm) |
| Windows CNG + CryptoAPI | mingw-w64 master headers (match the Windows SDK names) | `bcrypt`, `ncrypt`, `wincrypt` (with `windows`) | The native crypto API for Windows C++ code; DH is a first-class CNG algorithm |

Considered, not sampled (identifiers verified against headers, for a later pass):
- wolfSSL native API, `wolfssl/wolfcrypt/dh`: type `DhKey`; `wc_InitDhKey`, `wc_InitDhKey_ex`, `wc_FreeDhKey`,
  `wc_DhSetKey`, `wc_DhSetKey_ex`, `wc_DhSetNamedKey(key, WC_FFDHE_2048..WC_FFDHE_8192)`, `wc_DhGenerateParams(rng,
  modSz, key)`, `wc_DhGenerateKeyPair`, `wc_DhAgree`, `wc_DhAgree_ct`, `wc_DhKeyDecode`, `wc_DhParamsLoad`,
  `wc_DhImportKeyPair`, `wc_DhExportKeyPair`, `wc_DhCheckPubKey*`, `wc_Dh_ffdhe2048_Get..wc_Dh_ffdhe8192_Get`. Every
  symbol names DH (`wc_Dh*`, `WC_FFDHE_<bits>` -> KeyLength). wolfSSL's OpenSSL-compat layer reuses the OpenSSL names.
- GnuTLS (`gnutls/gnutls`): `gnutls_dh_params_*` (`_init`, `_generate2(params, bits)`, `_import_pkcs3`,
  `_import_raw*`), `gnutls_certificate_set_dh_params`, `gnutls_ffdhe_<N>_group_prime`. These configure DHE for TLS only
  (TLS config, not DH). `GNUTLS_PK_DH` exists as an enum value.
- Not implementing FFDH at all: libsodium (X25519 only -> EC), libgcrypt (no DH public-key algorithm; DH is
  hand-written with `gcry_mpi_powm`), Nettle (no DH module), Apple CommonCrypto (no public DH header; `CommonDH.h` is SPI).

## Detection facts per library

### OpenSSL (and BoringSSL / LibreSSL)

Include paths: `openssl/dh` (all `DH_*` and `EVP_PKEY_CTX_set_dh_*` / `EVP_PKEY_CTX_set_dhx_*` declarations),
`openssl/evp` (`EVP_PKEY_DH`, `EVP_PKEY_DHX`, generic EVP), `openssl/core_names` (`OSSL_PKEY_PARAM_*`), `openssl/bn`
(`BN_get_rfc3526_prime_*`), `openssl/pem` (`PEM_read_bio_DHparams`), `openssl/obj_mac` (NIDs), `openssl/ssl` (TLS - not DH).

1. **EVP, key type by constant** (OpenSSL 1.1+/3.x, not deprecated). `EVP_PKEY_CTX_new_id(EVP_PKEY_DH | EVP_PKEY_DHX,
   NULL)`. `EVP_PKEY_DH` = `NID_dhKeyAgreement` (PKCS #3), `EVP_PKEY_DHX` = `NID_dhpublicnumber` (X9.42, has q).
2. **EVP, key type by string** (OpenSSL 3.x). `EVP_PKEY_CTX_new_from_name(libctx, NAME, propq)` arg 2, also
   `EVP_KEYEXCH_fetch(libctx, NAME, propq)`, `EVP_KEYMGMT_fetch`, `OSSL_DECODER_CTX_new_for_pkey(.., keytype=NAME, ..)`
   arg 4, `EVP_PKEY_is_a(pkey, NAME)`. Accepted names (provider `names.h`, compared
   case-insensitively): `DH`, `dhKeyAgreement`, `1.2.840.113549.1.3.1` and `DHX`, `X9.42 DH`, `dhpublicnumber`,
   `1.2.840.10046.2.1`. `EVP_KEYEXCH_fetch` accepts only the DH names (`providers/defltprov.c` registers the exchange
   under `PROV_NAMES_DH`; DHX keys use it too).
3. **DH-only EVP setters** (name contains `_dh_` / `_dhx_`, all in `openssl/dh`):
   `EVP_PKEY_CTX_set_dh_paramgen_prime_len(ctx, bits)` -> KeyLength = arg 2;
   `EVP_PKEY_CTX_set_dh_paramgen_subprime_len`, `_set_dh_paramgen_generator`, `_set_dh_paramgen_type`
   (`DH_PARAMGEN_TYPE_GENERATOR|FIPS_186_2|FIPS_186_4|GROUP`), `_set_dh_paramgen_gindex`, `_set_dh_paramgen_seed`;
   `EVP_PKEY_CTX_set_dh_nid(ctx, NID_ffdhe2048..NID_ffdhe8192 | NID_modp_1536..NID_modp_8192)` -> KeyLength from the NID
   name; `EVP_PKEY_CTX_set_dh_rfc5114(ctx, 1|2|3)` and `EVP_PKEY_CTX_set_dhx_rfc5114(ctx, 1|2|3)` -> 1 = 1024, 2 / 3 =
   2048; derive-side `EVP_PKEY_CTX_set_dh_pad`, `EVP_PKEY_CTX_set_dh_kdf_type(ctx, EVP_PKEY_DH_KDF_X9_42)`,
   `_set_dh_kdf_md`, `_set_dh_kdf_outlen`, `_set0_dh_kdf_oid`, `_set0_dh_kdf_ukm` and their `_get_` forms.
4. **Group by string** (OpenSSL 3.x; SHARED with EC, the value decides): `EVP_PKEY_CTX_set_group_name(ctx, NAME)` arg 2
   and `OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME /* "group" */, NAME, 0)`. DH group names
   (`crypto/ffc/ffc_dh.c`, `OPENSSL_strcasecmp`, so case-insensitive): `ffdhe2048`, `ffdhe3072`, `ffdhe4096`,
   `ffdhe6144`, `ffdhe8192`, `modp_1536`, `modp_2048`, `modp_3072`, `modp_4096`, `modp_6144`, `modp_8192`,
   `dh_1024_160`, `dh_2048_224`, `dh_2048_256`. Regex: `(?i)^(ffdhe(2048|3072|4096|6144|8192)|modp_(1536|2048|3072|
   4096|6144|8192)|dh_(1024)_160|dh_(2048)_(224|256))$`, KeyLength = the first number. Any other value (`P-256`,
   `prime256v1`, `secp384r1`, `X25519`) is EC.
5. **ctrl strings**: `EVP_PKEY_CTX_ctrl_str(ctx, TYPE, VALUE)`: `"dh_paramgen_prime_len"` (VALUE "2048" -> KeyLength),
   `"dh_paramgen_subprime_len"`, `"dh_paramgen_generator"`, `"dh_paramgen_type"`, `"dh_param"` (VALUE is a group name),
   `"dh_rfc5114"`, `"dh_pad"` (`crypto/evp/ctrl_params_translate.c`).
6. **OSSL_PARAM sizes**: `OSSL_PKEY_PARAM_FFC_PBITS` (`"pbits"`, size_t) -> KeyLength, `OSSL_PKEY_PARAM_FFC_QBITS`,
   `OSSL_PKEY_PARAM_DH_GENERATOR` (`"safeprime-generator"`), `OSSL_PKEY_PARAM_DH_PRIV_LEN`. FFC_* are shared with DSA:
   they are DH only when the ctx in the same function is DH.
7. **Low-level API** (`openssl/dh`, `OSSL_DEPRECATEDIN_3_0` but present in 3.x and 4.x; the only DH API in OpenSSL
   1.1.1 / LibreSSL / BoringSSL, so the most common shape in existing code). Every function is `DH_*`:
   `DH_new`, `DH_new_method`, `DH_free`, `DH_up_ref`, `DH_generate_parameters_ex(dh, prime_len, generator, cb)` ->
   KeyLength = arg 2, `DH_generate_parameters(prime_len, generator, cb, arg)` (deprecated since 0.9.8) -> KeyLength =
   arg 1, `DH_generate_key`, `DH_compute_key`, `DH_compute_key_padded`, `DH_check`, `DH_check_ex`, `DH_check_params`,
   `DH_check_pub_key`, `DH_set0_pqg`, `DH_set0_key`, `DH_get0_pqg`, `DH_get0_key`, `DH_get0_p/q/g/pub_key/priv_key`,
   `DH_size`, `DH_bits`, `DH_security_bits`, `DH_set_length`, `DH_get_1024_160` (1024), `DH_get_2048_224` (2048),
   `DH_get_2048_256` (2048), `DH_new_by_nid(NID_ffdhe*/NID_modp_*)` (KeyLength from NID), `DH_get_nid`,
   `DH_KDF_X9_42`, `DH_meth_*`, `DH_OpenSSL`. Also `PEM_read_bio_DHparams`, `PEM_read_DHparams`,
   `PEM_write_bio_DHparams`, `d2i_DHparams`, `i2d_DHparams`, `d2i_DHxparams`, `i2d_DHxparams`, `DHparams_dup`,
   `DHparams_print*`, `EVP_PKEY_set1_DH`, `EVP_PKEY_get0_DH`, `EVP_PKEY_get1_DH`, `EVP_PKEY_assign_DH` (macro). Type
   name `DH` (struct `dh_st`), e.g. `std::unique_ptr<DH, decltype(&DH_free)>`.
8. **RFC 3526 / 2409 primes** (`openssl/bn`, not deprecated): `BN_get_rfc3526_prime_1536/2048/3072/4096/6144/8192`,
   `BN_get_rfc2409_prime_768/1024` (+ unprefixed `get_rfc3526_prime_*` macros). These primes exist only as DH (IKE MODP)
   groups -> DH with KeyLength = the suffix.
9. **BoringSSL** keeps the low-level API (same names) minus `DH_new_by_nid` / `DH_get_*_2xx`; adds
   `DH_get_rfc7919_2048()` (KeyLength 2048), `DH_compute_key_hashed`, `DH_parse_parameters`, `DH_marshal_parameters`.
   BoringSSL has `EVP_PKEY_DH`, `EVP_PKEY_*_DH` and `EVP_PKEY_CTX_set_dh_pad`, but no paramgen setters, OSSL_PARAM,
   or `new_from_name`. LibreSSL: OpenSSL 1.1 low-level API.

C++ shapes covered: `std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>` and `std::unique_ptr<DH, ..>`, `auto`,
`using` aliases, `constexpr const char*` and `#define` names/sizes, brace-init.

### Crypto++ 8.9

- `cryptopp/dh`: `CryptoPP::DH` is `typedef DH_Domain<DL_GroupParameters_GFP_DefaultSafePrime> DH;` (the `struct DH` in
  the header is Doxygen-only). Constructors (templated through `DH_Domain`): `DH()`, `DH(rng, modulusBits)` ->
  KeyLength = arg 2, `DH(p, g)`, `DH(p, q, g)`, `DH(BufferedTransformation&)`, `DH(const GroupParameters&)`; later
  init through `dh.AccessGroupParameters().Initialize(rng, bits)` or `.GenerateRandomWithKeySize(rng, bits)` -> KeyLength
  = arg 2. Note: `DH dh(rng, 2048)` with a non-const `AutoSeededRandomPool` lvalue does not
  compile (the `const T1&, const T2&` overload wins); real code passes `RandomNumberGenerator&` or uses
  `GenerateRandomWithKeySize`.
- `CryptoPP::DH_Domain<GROUP_PARAMETERS, COFACTOR_OPTION>`: DH only when `GROUP_PARAMETERS` is `DL_GroupParameters_GFP*`
  (`DL_GroupParameters_GFP`, `DL_GroupParameters_GFP_DefaultSafePrime`); with `DL_GroupParameters_EC<..>` it is ECDH.
- `cryptopp/dh2`: `CryptoPP::DH2(domain)` / `DH2(staticDomain, ephemeralDomain)` - unified DH wrapper; its algorithm is
  the wrapped domain's (DH if the domain is `CryptoPP::DH`, EC if `ECDH<..>::Domain`).
- `cryptopp/mqv`, `cryptopp/hmqv`, `cryptopp/fhmqv`: `CryptoPP::MQV`, `CryptoPP::HMQV`, `CryptoPP::FHMQV` (typedefs over
  `DL_GroupParameters_GFP_DefaultSafePrime`), templates `MQV_Domain<..>`, `HMQV_Domain<.., HASH>`,
  `FHMQV_Domain<.., HASH>`. Java maps `KeyAgreement.getInstance("MQV")` to DH, so finite-field MQV/HMQV/FHMQV -> DH.
- Methods `GenerateKeyPair`, `GeneratePrivateKey`, `GeneratePublicKey`, `Agree`, `AgreedValueLength`,
  `PrivateKeyLength`, `PublicKeyLength`, `GenerateStatic*`, `GenerateEphemeral*` come from
  `SimpleKeyAgreementDomain` / `AuthenticatedKeyAgreementDomain` (shared with ECDH, ECMQV, `x25519`): not a DH signal.
- The algorithm is named only by the type, so detection is a type reference (declaration, temporary, template argument
  to `std::make_unique` / `std::unique_ptr`, `using` alias), like the existing Crypto++ cipher research.

### Botan 3.x (and 2.19)

- `botan/dh`: `Botan::DH_PrivateKey(rng, group)`, `DH_PrivateKey(group, x)`, `DH_PrivateKey(alg_id, key_bits)`,
  `Botan::DH_PublicKey(group, y)`, `DH_PublicKey(alg_id, key_bits)`. Algorithm name `"DH"`.
- `botan/pk_algs`: `Botan::create_private_key("DH", rng, params = "", provider = "")`: arg 1 must be exactly `"DH"`
  (case-sensitive `==`); arg 3 is the group name; empty -> `"modp/ietf/2048"`.
- `botan/dl_group`: `Botan::DL_Group::from_name(name)` (Botan 3), `DL_Group(name)` (Botan 2, deprecated in 3),
  `DL_Group(rng, PrimeType, pbits[, qbits])` -> KeyLength = pbits, `DL_Group(p, g)`, `DL_Group(p, q, g)`,
  `DL_Group::from_PEM`. Group names (exact, case-sensitive, `dl_named.cpp`): `ffdhe/ietf/{2048,3072,4096,6144,8192}`,
  `modp/ietf/{1024,1536,2048,3072,4096,6144,8192}`, `modp/srp/{1024,...,8192}`, `dsa/jce/1024`, `dsa/botan/{2048,3072}`.
  Regex for KeyLength: `^(?:ffdhe/ietf|modp/(?:ietf|srp))/(\d+)$`. `DL_Group` also backs DSA and ElGamal, so a group name
  is DH only when it feeds `DH_PrivateKey` / `DH_PublicKey` / `create_private_key("DH", ..)`.
- `botan/ffi`: `botan_privkey_create_dh(&key, rng, group)` (deprecated in Botan 3 FFI: "Use botan_privkey_create"; arg 3
  group -> KeyLength), `botan_privkey_create(&key,
  "DH", group, rng)` (arg 2 `"DH"`), `botan_privkey_load_dh`, `botan_pubkey_load_dh`.
- Generic, not DH: `Botan::PK_Key_Agreement(key, rng, kdf)`, `derive_key`, `botan_pk_op_key_agreement*`.

### Mbed TLS 3.6 LTS and 4.x / TF-PSA-Crypto

- `mbedtls/dhm` (3.6 only; removed from 4.x / TF-PSA-Crypto 1.x): type `mbedtls_dhm_context`; `mbedtls_dhm_init`,
  `mbedtls_dhm_free`, `mbedtls_dhm_set_group`, `mbedtls_dhm_make_params`, `mbedtls_dhm_read_params`,
  `mbedtls_dhm_make_public`, `mbedtls_dhm_read_public`, `mbedtls_dhm_calc_secret`, `mbedtls_dhm_parse_dhm`,
  `mbedtls_dhm_parse_dhmfile`, `mbedtls_dhm_get_len`, `mbedtls_dhm_get_bitlen`, `mbedtls_dhm_get_value`,
  `mbedtls_dhm_self_test`. Group macros (byte-array initialisers): `MBEDTLS_DHM_RFC3526_MODP_{2048,3072,4096}_{P,G}_BIN`,
  `MBEDTLS_DHM_RFC7919_FFDHE{2048,3072,4096,6144,8192}_{P,G}_BIN` -> KeyLength = the number.
- PSA (`psa/crypto`, 3.6 and 4.x): key types `PSA_KEY_TYPE_DH_KEY_PAIR(PSA_DH_FAMILY_RFC7919)`,
  `PSA_KEY_TYPE_DH_PUBLIC_KEY(PSA_DH_FAMILY_RFC7919)` (the only family), algorithm `PSA_ALG_FFDH`, possibly wrapped in
  `PSA_ALG_KEY_AGREEMENT(PSA_ALG_FFDH, kdf)`. KeyLength = `psa_set_key_bits` arg 2 in the same function. Generic: 
  `psa_generate_key`, `psa_import_key`, `psa_raw_key_agreement`, `psa_key_derivation_key_agreement`,
  `psa_key_agreement` (TF-PSA-Crypto only). Build-config macros `PSA_WANT_ALG_FFDH`, `PSA_WANT_KEY_TYPE_DH_*`,
  `PSA_WANT_DH_RFC7919_*` are config, not usage.
- TLS (not DH): `mbedtls_ssl_conf_dh_param_bin`, `mbedtls_ssl_conf_dh_param_ctx`, `mbedtls_ssl_conf_dhm_min_bitlen`,
  `MBEDTLS_TLS_DHE_*` suites, `MBEDTLS_SSL_IANA_TLS_GROUP_FFDHE*`.

### Windows CNG and CryptoAPI

- CNG `bcrypt`: `BCRYPT_DH_ALGORITHM` (`L"DH"`) as arg 2 of `BCryptOpenAlgorithmProvider`; pseudo-handle
  `BCRYPT_DH_ALG_HANDLE` (Windows 10+); KeyLength = `BCryptGenerateKeyPair(hAlg, &hKey, dwLength, 0)` arg 3 (bits,
  512..4096) in the same function. DH-only names: `BCRYPT_DH_PARAMETERS` (`L"DHParameters"`, `BCryptSetProperty` arg 2),
  `BCRYPT_DH_PARAMETER_HEADER`, `BCRYPT_DH_PARAMETERS_MAGIC`, `BCRYPT_DH_PUBLIC_BLOB` (`L"DHPUBLICBLOB"`),
  `BCRYPT_DH_PRIVATE_BLOB`, `LEGACY_DH_PUBLIC_BLOB`, `LEGACY_DH_PRIVATE_BLOB`, `BCRYPT_DH_KEY_BLOB`,
  `BCRYPT_DH_PUBLIC_MAGIC`, `BCRYPT_DH_PRIVATE_MAGIC`. Generic: `BCryptSecretAgreement`, `BCryptDeriveKey`.
- CNG `ncrypt`: `NCRYPT_DH_ALGORITHM` (= `BCRYPT_DH_ALGORITHM`), `NCRYPT_DH_ALGORITHM_GROUP`, as arg 3 of
  `NCryptCreatePersistedKey`; KeyLength via `NCryptSetProperty(key, NCRYPT_LENGTH_PROPERTY, &bits, ..)`.
- CryptoAPI `wincrypt`: `CALG_DH_EPHEM`, `CALG_DH_SF` as arg 2 of `CryptGenKey`; KeyLength = upper 16 bits of arg 3
  (`(2048 << 16) | flags`). Providers `PROV_DSS_DH`, `PROV_DH_SCHANNEL`, `MS_DEF_DSS_DH_PROV`, `MS_ENH_DSS_DH_PROV`,
  `MS_DEF_DH_SCHANNEL_PROV` also do DSS/Schannel - weak signal only.

## Telling DH from ECDH at a generic derive call

`EVP_PKEY_derive_init` / `EVP_PKEY_derive_set_peer` / `EVP_PKEY_derive` (OpenSSL), `Botan::PK_Key_Agreement`,
`psa_raw_key_agreement` / `psa_key_derivation_key_agreement`, `BCryptSecretAgreement` / `BCryptDeriveKey`, and Crypto++
`Agree` are the same call for DH, ECDH, X25519 and X448: the algorithm belongs to the key, fixed where the key was
generated or loaded. Recommendation: do not report the generic derive call. Report the DH key/parameter creation site
(which is enough for DH, since a DH key can only do key agreement). At a derive call, only these are DH:
- DH-only setters on the derive ctx: `EVP_PKEY_CTX_set_dh_pad`, `EVP_PKEY_CTX_set_dh_kdf_*`, ctrl string `"dh_pad"`
  (vs ECDH-only `EVP_PKEY_CTX_set_ecdh_cofactor_mode`, `EVP_PKEY_CTX_set_ecdh_kdf_*`);
- the algorithm argument: `PSA_ALG_FFDH` vs `PSA_ALG_ECDH`; `EVP_KEYEXCH_fetch(.., "DH", ..)` vs `"ECDH"` / `"X25519"`;
- a type guard in the same function: `EVP_PKEY_is_a(pkey, "DH")`, `EVP_PKEY_get_base_id(pkey) == EVP_PKEY_DH`;
- the key's declared C++ type (`Botan::DH_PrivateKey`, `CryptoPP::DH`) when the key is a parameter.
If the EC detector gates derive calls on "the same function has an EC signal" (see `../ec/RESEARCH.md`), its
DH-side counter-signals are exactly the list above plus `EVP_PKEY_DH` / `EVP_PKEY_DHX` / `"DH"` / `"DHX"` / a DH group name.

## False-positive traps (all libraries)

- **ECDH / XDH substrings**: `ECDH`, `ecdh`, `ECDHE`, `X25519`, `BCRYPT_ECDH_P256_ALGORITHM` (`L"ECDH_P256"`),
  `mbedtls_ecdh_*`, `ECDH_compute_key`, `EVP_PKEY_CTX_set_ecdh_*`, `Botan::ECDH_PrivateKey`, `CryptoPP::ECDH`,
  `ECMQV`/`ECHMQV`/`ECFHMQV`, `create_private_key("ECDH")`, `PSA_ALG_ECDH`. Match whole identifiers / whole strings;
  never a `DH` substring. These are the EC label.
- **HPKE DHKEM**: `OSSL_HPKE_KEM_ID_*` "DHKEM(P-256/X25519/..)" is EC-based HPKE, not DH.
- **TLS** (to a future C++ TLS config, `Types: ["Tls"]`, not DH): OpenSSL `SSL_CTX_set_tmp_dh`, `SSL_set_tmp_dh`
  (macros, deprecated 3.0), `SSL_CTX_set_tmp_dh_callback`, `SSL_CTX_set_dh_auto`, `SSL_set_dh_auto`,
  `SSL_CTX_set0_tmp_dh_pkey`, `SSL_set0_tmp_dh_pkey`; cipher strings `"DHE-RSA-AES256-GCM-SHA384"`, `"kDHE"`, `"EDH"`,
  `"DHE"`, `"ADH"`, `"DH"` passed to `SSL_CTX_set_cipher_list` (TlsCipherList; `ECDHE-*` contains `DHE`); groups
  `"ffdhe2048"` in `SSL_CTX_set1_groups_list` (TlsGroups; the same string is a DH group in `EVP_PKEY_CTX_set_group_name`,
  so the callee decides); Botan `TLS::Group_Params_Code::FFDHE_*` and TLS policy text `"ffdhe/ietf/2048"`; mbedTLS
  `mbedtls_ssl_conf_dh_param_*`; GnuTLS `gnutls_dh_params_*`; Schannel `CALG_DH_EPHEM` in `palgSupportedAlgs`.
  Choice: the DH parameter object passed to a TLS setter is often created with a DH API (`DH_get_2048_256()`,
  `PEM_read_bio_DHparams`, `MBEDTLS_DHM_RFC7919_FFDHE2048_P_BIN`); that creation call IS reported as DH, the setter is
  not. (Samples: `openssl/not_dh.cpp` takes the DH objects as parameters, so it has no DH usage; `mbedtls/not_dh.cpp`
  `tls_dh_params` uses the FFDHE2048 macros, which a macro-based rule would report as DH KeyLength=2048 - accept that.)
- **Shared FFC / DL group types**: DSA and ElGamal use the same p/q/g machinery: OpenSSL `OSSL_PKEY_PARAM_FFC_*`,
  `EVP_PKEY_DSA`; Crypto++ `DL_GroupParameters_GFP*`, `ElGamal`, `PrimeAndGenerator`; Botan `DL_Group` (incl. MODP groups
  used for ElGamal, `dsa/*` groups); Windows `PROV_DSS_DH`. Only DH-specific symbols or DH ctx/key types count.
- **KDFs and OIDs**: `EVP_KDF_fetch(.., "X942KDF-ASN1" / "X942KDF-CONCAT", ..)`, `DH_KDF_X9_42` is DH-only but the
  X942 KDFs alone are a KDF; `NID_id_GostR3410_2001DH` / `_94DH`, `id-alg-dh-pop`, `dhSinglePass-stdDH-sha*kdf-scheme`
  (ECDH CMS schemes) are OIDs, not usage.
- **Plain strings**: `"DH"`, `"DHE"` in log messages or comments; only arguments to the APIs listed above count.
- **Accessors/free**: `DH_free`, `DH_size`, `DH_get0_*`, `mbedtls_dhm_free`, `mbedtls_dhm_get_len` name DH but always sit
  next to a detected creation call; matching them is harmless but adds duplicate usages (samples do not expect them).

## Suggested detection rules (sketch, not a config)

| Library | Imports | Methods (Import + Class + Name) | Arguments / properties |
|---|---|---|---|
| OpenSSL low-level | `openssl/dh` (parity with Python's import rule; optional - EVP users include it too) | Import `openssl/dh`: `DH_new`, `DH_new_method`, `DH_generate_parameters_ex`, `DH_generate_parameters`, `DH_generate_key`, `DH_compute_key`, `DH_compute_key_padded`, `DH_check`, `DH_set0_pqg`, `DH_get_1024_160`, `DH_get_2048_224`, `DH_get_2048_256`, `DH_new_by_nid`, `d2i_DHparams`, `d2i_DHxparams`, BoringSSL `DH_get_rfc7919_2048`, `DH_compute_key_hashed`, `DH_parse_parameters`; Import `openssl/pem`: `PEM_read_bio_DHparams`, `PEM_read_DHparams`; Import `openssl/evp`: `EVP_PKEY_set1_DH`, `EVP_PKEY_get1_DH`, `EVP_PKEY_assign_DH`; Import `openssl/bn`: `BN_get_rfc3526_prime_*`, `BN_get_rfc2409_prime_*` | KeyLength: `DH_generate_parameters_ex` arg 2, `DH_generate_parameters` arg 1; from name `DH_get_(\d+)_\d+`, `BN_get_rfc\d+_prime_(\d+)`, `DH_get_rfc7919_(\d+)`; `DH_new_by_nid` arg 1 `NID_(?:ffdhe\|modp_)(\d+)` |
| OpenSSL EVP | - | Import `openssl/dh`: `EVP_PKEY_CTX_set_dh_paramgen_prime_len` (KeyLength arg 2), `EVP_PKEY_CTX_set_dh_nid` (arg 2 NID), `EVP_PKEY_CTX_set_dh_rfc5114` / `EVP_PKEY_CTX_set_dhx_rfc5114` (arg 2: 1 -> 1024, 2/3 -> 2048), `EVP_PKEY_CTX_set_dh_paramgen_type`, `_generator`, `_subprime_len`, `EVP_PKEY_CTX_set_dh_pad`, `EVP_PKEY_CTX_set_dh_kdf_type` | MethodsWithArguments, Import `openssl/evp`: `EVP_PKEY_CTX_new_id` arg 1 `^EVP_PKEY_DHX?$`; `EVP_PKEY_CTX_new_from_name` arg 2, `EVP_KEYEXCH_fetch` arg 2, `EVP_KEYMGMT_fetch` arg 2 regex `(?i)^(DH\|DHX\|dhKeyAgreement\|dhpublicnumber\|X9\.42 DH\|1\.2\.840\.113549\.1\.3\.1\|1\.2\.840\.10046\.2\.1)$`; `EVP_PKEY_CTX_set_group_name` arg 2 and `OSSL_PARAM_construct_utf8_string` with arg 1 `OSSL_PKEY_PARAM_GROUP_NAME` / `"group"`: the DH group regex above (KeyLength = capture); `EVP_PKEY_CTX_ctrl_str` arg 2 `^dh_(paramgen_prime_len\|param\|rfc5114\|pad\|paramgen_\w+)$` (KeyLength from arg 3 for `prime_len`/`param`); Import `openssl/decoder`: `OSSL_DECODER_CTX_new_for_pkey` arg 4 same name regex |
| Crypto++ | `cryptopp/dh`, `cryptopp/dh2`, `cryptopp/mqv`, `cryptopp/hmqv`, `cryptopp/fhmqv` (+ `crypto++/...`) | Class/type references `CryptoPP::DH`, `CryptoPP::MQV`, `CryptoPP::HMQV`, `CryptoPP::FHMQV`, `CryptoPP::MQV_Domain`, `CryptoPP::HMQV_Domain`, `CryptoPP::FHMQV_Domain`, `CryptoPP::DH_Domain` only with a `DL_GroupParameters_GFP*` template argument; `CryptoPP::DH2` only when its ctor argument is a DH object | KeyLength: ctor arg 2 when arg 1 is an RNG; `Initialize(rng, bits)` / `GenerateRandomWithKeySize(rng, bits)` arg 2 on a DH object |
| Botan | `botan/dh` | `Botan::DH_PrivateKey`, `Botan::DH_PublicKey` (type references / ctors); Import `botan/ffi`: `botan_privkey_create_dh`, `botan_privkey_load_dh`, `botan_pubkey_load_dh` | MethodsWithArguments: `Botan::create_private_key` arg 1 `^DH$`, `botan_privkey_create` arg 2 `^DH$`; KeyLength from group string `^(?:ffdhe/ietf\|modp/(?:ietf\|srp))/(\d+)$` (create_private_key arg 3, botan_privkey_create arg 3, botan_privkey_create_dh arg 3, `DL_Group::from_name` / `DL_Group(name)` arg 1 when feeding a DH key in the same function) |
| Mbed TLS | `mbedtls/dhm` | Import `mbedtls/dhm`: `mbedtls_dhm_init`, `mbedtls_dhm_set_group`, `mbedtls_dhm_make_params`, `mbedtls_dhm_read_params`, `mbedtls_dhm_make_public`, `mbedtls_dhm_read_public`, `mbedtls_dhm_calc_secret`, `mbedtls_dhm_parse_dhm`, `mbedtls_dhm_parse_dhmfile` | KeyLength from macro name `MBEDTLS_DHM_RFC(?:3526_MODP_\|7919_FFDHE)(\d+)_P_BIN`; PSA (Import `psa/crypto`): macro references `PSA_KEY_TYPE_DH_KEY_PAIR`, `PSA_KEY_TYPE_DH_PUBLIC_KEY`, `PSA_ALG_FFDH` (KeyLength = `psa_set_key_bits` arg 2 in the same function) |
| Windows | - | Import `ncrypt`/`bcrypt` constants: `BCRYPT_DH_ALG_HANDLE`, `BCRYPT_DH_PARAMETERS`, `BCRYPT_DH_PUBLIC_BLOB`, `BCRYPT_DH_PRIVATE_BLOB` | MethodsWithArguments: `BCryptOpenAlgorithmProvider` arg 2 `^(BCRYPT_DH_ALGORITHM\|L?"DH")$`; `NCryptCreatePersistedKey` arg 3 `^(NCRYPT_DH_ALGORITHM\|BCRYPT_DH_ALGORITHM\|L?"DH")$`; `CryptGenKey` arg 2 `^CALG_DH_(EPHEM\|SF)$` (KeyLength = `(\d+)\s*<<\s*16` in arg 3); KeyLength for CNG = `BCryptGenerateKeyPair` arg 3 in the same function |

The macro-argument rows (`#define APP_KEX_ALG "DH"`, `constexpr const char* kDhKeyType = "dh"`, `constexpr size_t
kPrimeBits = 4096`) need the C++ extractor's constant/macro resolution, as in the other C++ crypto research.

## Compile-check status

All sample `.cpp` files pass `-fsyntax-only` (`-std=c++20`, Botan 2 with `-std=c++17`):

| Directory | Checked against |
|---|---|
| `openssl/` (except `dh_boringssl.cpp`) | Homebrew OpenSSL 3.5.2 headers (`/opt/homebrew/opt/openssl@3/include`), with `-Werror=deprecated-declarations` (deprecated files define `OPENSSL_SUPPRESS_DEPRECATED`) |
| `openssl/dh_boringssl.cpp` | BoringSSL main `include/` (sparse clone into the session scratchpad) |
| `cryptopp/` | Crypto++ `CRYPTOPP_8_9_0` source tree headers (clone into the scratchpad) |
| `botan/` | Botan 3.14.1 / 2.19.5 `src/lib` headers flattened into `botan/` with a hand-written `build.h` stub (scratchpad); not against an installed Botan |
| `mbedtls/` | Mbed TLS 3.6.8 `include/` (sparse clone). `dh_mbedtls_psa.cpp` NOT compiled against TF-PSA-Crypto 1.x; its PSA names were checked in TF-PSA-Crypto `crypto_values.h` / `crypto.h` only |
| `windows/` | mingw-w64 master headers with `clang++ -target x86_64-w64-windows-gnu`; `dh_cng.cpp` with stub `<vector>`/`<algorithm>` (libc++ for that target is not available) |

Nothing was installed; no sample was linked or run. The libraries considered but not sampled (wolfSSL, GnuTLS) were
checked against upstream / Homebrew headers only.

## Sources

- OpenSSL: local `/opt/homebrew/opt/openssl@3/include/openssl/{dh,evp,bn,ssl,core_names,obj_mac}.h` (3.5.2);
  https://github.com/openssl/openssl/blob/openssl-4.1.1/include/openssl/dh.h;
  https://github.com/openssl/openssl/blob/master/providers/implementations/include/prov/names.h (`PROV_NAMES_DH`,
  `PROV_NAMES_DHX`); https://github.com/openssl/openssl/blob/master/crypto/ffc/ffc_dh.c (group names,
  `OPENSSL_strcasecmp`); https://github.com/openssl/openssl/blob/master/crypto/evp/ctrl_params_translate.c (ctrl
  strings); https://github.com/openssl/openssl/blob/master/providers/defltprov.c
- BoringSSL: https://github.com/google/boringssl/blob/main/include/openssl/dh.h, `.../include/openssl/evp.h`
- Crypto++: https://github.com/weidai11/cryptopp/blob/CRYPTOPP_8_9_0/{dh.h,dh2.h,mqv.h,hmqv.h,fhmqv.h,eccrypto.h,xed25519.h,nbtheory.h,cryptlib.h}
- Botan: https://github.com/randombit/botan/blob/3.14.1/src/lib/pubkey/dh/dh.h, `.../dl_group/dl_group.h`,
  `.../dl_group/dl_named.cpp`, `.../pk_algs.cpp`, `.../pk_algs.h`, `.../pubkey.h`, `src/lib/ffi/ffi.h`,
  `src/lib/tls/tls_algos.h`; Botan 2.19.5 `dh.h` / `dl_group.h`
- Mbed TLS: https://github.com/Mbed-TLS/mbedtls/blob/mbedtls-3.6/include/mbedtls/dhm.h, `include/mbedtls/ssl.h`,
  `include/psa/crypto_values.h`, `include/psa/crypto.h`; https://github.com/Mbed-TLS/TF-PSA-Crypto (v1.3.0:
  no `dhm.h`; `include/psa/crypto_values.h`, `crypto.h`, `crypto_config.h`)
- Windows: https://github.com/mingw-w64/mingw-w64/tree/master/mingw-w64-headers/include ({bcrypt,ncrypt,wincrypt}.h).
  The 512..4096 CNG DH key-size range and the `(bits << 16)` CryptGenKey convention are from Microsoft documentation as
  remembered, not re-fetched in this session.
- wolfSSL: https://github.com/wolfSSL/wolfssl/blob/master/wolfssl/wolfcrypt/dh.h; GnuTLS: Homebrew `gnutls/gnutls.h`
- LIM: `src/Lim.Common/Resources/FrameworkUsagesExtractors/{Java,Kotlin,Scala}.DiffieHellmanKeyExchange.json`,
  `Python.CryptographyDiffieHellman.json`, `Node.DiffieHellmanKeyExchange.json`, `Dotnet.DiffieHellmanKeyExchange.json`,
  `*.EcdhKeyExchange.json`, `*.XdhKeyExchange.json`, `Python.TLS.json`;
  `src/Lim.Common.DotNET/Utils/Frameworks/Crypto/CryptoStrengthDeriver.cs`,
  `src/Lim.Common.DotNET/Utils/Sbom/CycloneDxCbomGenerator.cs`, `src/Lim.Common.DotNET/Entities/FrameworkUsageProperties.cs`
