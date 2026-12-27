# EC in C++ - detection research for LIM `EncryptionAlgorithm` / `"algorithm": "EC"`

## Summary and scope

In LIM, `"algorithm": "EC"` with `"Types": ["EncryptionAlgorithm"]` marks elliptic-curve public-key cryptography.

**Decision (owner): C++ follows the Go and .NET scope**, not the narrower scope of the newer Java/Kotlin/Scala/Node/
Python/Rust configs. Go (`Go.GoEcCryptographyAlgorithm.json`) and .NET (`Dotnet.EcCryptographyAlgorithm.json`,
`Dotnet.X25519KeyExchange.json`, `Dotnet.X448KeyExchange.json`) put all of these under EC:

| Use | C++ label | Go / .NET evidence |
|---|---|---|
| ECDSA key generation, signing and verification | **EC** | `crypto/ecdsa` `GenerateKey`/`Sign`/`Verify`/`SignASN1`/`VerifyASN1`; `ECDsa.Create`; BouncyCastle `ECDsaSigner` |
| ECDH over NIST/SEC/Brainpool curves (incl. cofactor ECDH, ECMQV, RFC 9180 DHKEM) | **EC** | `crypto/ecdh` `P256`/`P384`/`P521`; `ECDiffieHellman.Create` |
| Bare EC key-pair generation (the key's later use is not visible) | **EC** | BouncyCastle `ECKeyPairGenerator`; Go `ecdsa.GenerateKey` |
| X25519 / X448 key agreement | **EC**, static `Curve` = `X25519`/`X448` | `crypto/ecdh` `X25519`; `X25519Agreement`/`X448Agreement`, `X25519/X448KeyPairGenerator` |
| ECIES and other EC hybrid encryption (HPKE DHKEM, libsodium sealed box) | **EC** | not in Go/.NET; kept from the newer configs (`Java/Kotlin/Scala/Node.EcCryptographyAlgorithm.json`, `Node.ECIES.json`, `Python.PyNaClKeyAgreement.json`) |
| EdDSA (Ed25519/Ed448) | **not EC**: DigitalSignature `"Edwards-curve"` | `Go.EdDsaSignature.json`, `Dotnet.EdDsa.json` |
| EC signatures other than ECDSA (ECNR, ECGDSA, ECKCDSA), SM2 | **not EC** for now: no LIM config in any language names them; decide explicitly later | - |
| ECDHE in TLS cipher suites / groups | TLS configs (`TlsCipherList`, `TlsGroups`) | `*.TLS.json`, `OpenSslTlsNames.cs` |
| X25519MLKEM768, SecP256r1MLKEM768, X-Wing | `Hybrid-ML-KEM` | separate label in the crypto queue |

What changes against the earlier draft of this research: ECDSA calls and bare EC key generation are now EC
positives, and EC key-type markers (`EVP_PKEY_EC`, `"EC"`, `EVP_EC_gen`, `EC_KEY_new_by_curve_name(NID_...)`,
`ECDSA_sign`, `Botan::ECDSA_PrivateKey`, `CryptoPP::ECDSA<...>`, `mbedtls_ecdsa_*`, `PSA_ALG_ECDSA`,
`PSA_KEY_TYPE_ECC_KEY_PAIR(<non-Edwards family>)`) are usages on their own. The ECDSA and bare-keygen cases moved out
of every `not_ec.cpp` into `ecdsa_*.cpp` samples.

**EC only, or EC plus DigitalSignature for ECDSA?** The newer languages label ECDSA only as DigitalSignature
`"Elliptic Curve"` (`Java/Kotlin/Scala.Ecdsa.json`, `Node.ECDSA.json`, `Python.EcdsaSignature.json`,
`Rust.*EllipticCurveDigitalSignature.json`). Go and .NET emit **both**: `Go.EcdsaSignature.json` and
`Dotnet.Ecdsa.json` (DigitalSignature, `"Elliptic Curve"`) list the same `crypto/ecdsa` methods, `ECDsa.Create` and
`ECDsaSigner` as the EC configs, and their enhancers (`Go.EcCurveEnhancer.json`, `Go.EcCryptoFunctionEnhancer.json`)
match both frameworks. So the reference languages give a reason to emit both, and every language emits the
DigitalSignature usage for ECDSA. Recommendation: **the C++ EC work emits only EC** (that is this label's scope and
what the samples' `Expected EncryptionAlgorithm usages` headers list); add a separate C++ DigitalSignature
`"Elliptic Curve"` config for the ECDSA-specific symbols only (`ECDSA_*`, `"ECDSA*"` strings, ECDSA classes,
`PSA_ALG_*ECDSA*`, `mbedtls_ecdsa_*`), not for bare EC keygen, as a follow-up with the other C++ signature work, so
that C++ matches Go/.NET. Without it, C++ would be the only language with no signature usage for ECDSA.

**Properties.** Capture `Curve` as written in the code. `CryptoStrengthDeriver.ResolveKeyBits` derives the key length
from the curve when `KeyLength` is absent, and `CanonicalizeCurve` normalizes it through
`CryptoStrength.CanonicalCurve` (`secp256r1`/`prime256v1`/`p-256`/`P256` -> `P-256`, `x25519` -> `X25519`, etc.).
`KeyLength` is almost never written in C++ EC code; the exception is PSA (`psa_set_key_bits`). Gaps in
`CanonicalCurve`/`CurveToBits` that C++ will hit: Botan's `brainpool256r1` (no `P`), Mbed TLS enum tails `SECP256R1`
(works, lowercased) but `BP256R1` and `CURVE25519` (not canonical; `curve25519` gives 256 bits but no canonical name),
PSA family+bits pairs (`SECP_R1`+`256`), and SEC binary curves (`sect283k1`). Map these with `RegexpToValue` +
`FixedValue`, as `Rust.RingAgreementCurveEnhancer.json` does. Go and .NET also set `CryptoFunction`
(`keygen`/`sign`/`verify`/`keyagree`, `Go.EcCryptoFunctionEnhancer.json`, `Dotnet.KeyAgreementCryptoFunctionEnhancer.json`);
the samples list the values a C++ `CryptoFunction` enhancer would give.

**How C++ names the algorithm.** C++ names EC in three ways:
1. **By the symbol.** The scheme or key type is in the name: OpenSSL `ECDH_compute_key`, `ECDSA_sign`, `ECDSA_do_sign`,
   `EC_KEY_new_by_curve_name`, `EC_KEY_generate_key`, `EVP_EC_gen`, `EVP_PKEY_CTX_set_ecdh_*`, `OSSL_HPKE_KEM_ID_X25519`;
   BoringSSL `X25519()`, `EVP_pkey_ec_p256()`, `EVP_hpke_x25519_hkdf_sha256`; libsodium `crypto_box_*`, `crypto_kx_*`,
   `crypto_scalarmult*`; Crypto++ `ECDH<ECP>`, `ECDSA<ECP, SHA256>`, `DL_PrivateKey_EC<ECP>`, `ECIES<ECP>`, `x25519`;
   Botan `ECDH_PrivateKey`, `ECDSA_PrivateKey`, `X25519_PrivateKey`, `ECIES_Encryptor`; Mbed TLS `mbedtls_ecdh_*`,
   `mbedtls_ecdsa_*`, `mbedtls_ecp_gen_key`, `PSA_ALG_ECDH`, `PSA_ALG_ECDSA(...)`.
2. **By a key-type or algorithm argument to a generic API.** OpenSSL `EVP_PKEY_CTX_new_id(EVP_PKEY_EC | EVP_PKEY_X25519)`,
   `EVP_PKEY_Q_keygen(.., "EC" | "X25519")`, `EVP_PKEY_CTX_new_from_name(.., "EC")`, `EVP_SIGNATURE_fetch(.., "ECDSA")`;
   Botan `create_private_key("ECDH" | "ECDSA", ..)`, `botan_privkey_create(&k, "ECDSA", "secp256r1", rng)`; PSA
   `PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1)`. With ECDSA and bare keygen in scope, `"EC"`/`EVP_PKEY_EC` are now
   unambiguous: they are EC whatever the key is later used for. The argument regex only has to tell EC from the other key
   types the same call accepts (RSA, DH, EdDSA, SM2, ML-KEM, hybrids).
3. **By composition (residual).** A generic operation (`EVP_PKEY_derive`, `EVP_DigestSign`, `EVP_PKEY_sign`,
   `Botan::PK_Key_Agreement`, `Botan::PK_Signer`, `mbedtls_pk_sign`) adds only `CryptoFunction`. It needs a
   same-function gate only when the only EC evidence is a type test on a key from the caller
   (`EVP_PKEY_is_a(k, "EC")`, `EVP_PKEY_get_base_id(k) == EVP_PKEY_EC`); see `ecdh_with_is_a`.

## Decision: ECDSA also gets a DigitalSignature usage

Owner decision: same as Go and Python. Every ECDSA keygen/sign/verify call that matches EC here also gets a second usage
from a separate C++ config with `"Types": ["DigitalSignature"]` and `AdditionalProperties.algorithm = "Elliptic Curve"`
(precedent: `Go.EcdsaSignature.json`, `Python.EcdsaSignature.json`). ECDH, X25519/X448 and bare EC keygen with no
ECDSA signal stay EC only. EdDSA stays out of both (it is DigitalSignature "Edwards-curve" elsewhere).

## Libraries chosen

| Library | Version checked | Headers (as LIM sees them) | Why chosen |
|---|---|---|---|
| OpenSSL 3.x (+ BoringSSL, LibreSSL) | 3.5.2 local (Homebrew); 4.1.1 provider names; BoringSSL `main` | `openssl/evp`, `openssl/ec`, `openssl/ecdh`, `openssl/ecdsa`, `openssl/hpke`, `openssl/core_names`, `openssl/obj_mac`; BoringSSL adds `openssl/curve25519`, `openssl/ec_key`, `openssl/nid` | The default crypto library on every Linux distro and the most-used C/C++ crypto dependency on GitHub. BoringSSL (Chromium/gRPC/Envoy/Android) has different EC symbols (`X25519()`, `EVP_HPKE_*`, `EVP_pkey_*`), so it is covered too |
| libsodium | 1.0.23 | `sodium` (umbrella), rarely `sodium/crypto_box`, `sodium/crypto_kx`, `sodium/crypto_scalarmult` | The most common way C/C++ code uses X25519 (box / sealed box / kx); packaged everywhere; parity target `Python.PyNaClKeyAgreement.json` |
| Crypto++ | 8.9.0 | `cryptopp/eccrypto`, `cryptopp/xed25519`, `cryptopp/oids`, `cryptopp/osrng`, `cryptopp/filters` (also `crypto++/*` on Debian) | The most-used native C++ crypto class library; the only one of the five with ECMQV/HMQV/FHMQV and P1363 ECIES |
| Botan | 3.14.1 (+ 2.19.5 legacy) | `botan/ecdh`, `botan/ecdsa`, `botan/x25519`, `botan/x448`, `botan/curve25519` (2.x / deprecated), `botan/ec_group`, `botan/pk_algs`, `botan/pubkey`, `botan/ecies`, `botan/hpke` (3.14+), `botan/ffi` | The second modern C++ crypto library; BSI-audited; packaged everywhere; has ECIES, HPKE and a C FFI |
| Mbed TLS / TF-PSA-Crypto | 3.6.8 LTS; TF-PSA-Crypto 1.3.0 (= Mbed TLS 4.x crypto) | `mbedtls/ecdh`, `mbedtls/ecdsa`, `mbedtls/ecp`, `mbedtls/pk`, `psa/crypto` | The dominant embedded/IoT C library (ESP-IDF, Zephyr, Arm). The legacy ECDH API was removed in 4.x and is PSA-only there |

Considered, not sampled. Identifiers were checked against real headers unless marked otherwise:
- **wolfSSL** v5.9.6 (`wolfssl/wolfcrypt/ecc`, `curve25519`, `curve448`): `wc_ecc_shared_secret`, `wc_ecc_shared_secret_ex`,
  ECIES `wc_ecc_encrypt` / `wc_ecc_encrypt_ex` / `wc_ecc_decrypt` / `wc_ecc_ctx_new`, `wc_curve25519_shared_secret[_ex]`,
  `wc_curve25519_make_key`, `wc_curve448_shared_secret`, `wc_curve448_make_key`; curve ids `ECC_SECP256R1` etc.
  ECDSA / bare keygen (EC now): `wc_ecc_make_key`, `wc_ecc_make_key_ex(rng, keysize, key, ECC_SECP256R1)`,
  `wc_ecc_sign_hash[_ex]`, `wc_ecc_verify_hash[_ex]`. The OpenSSL compat layer (`wolfssl/openssl/*`) reuses the OpenSSL names.
- **Windows CNG** (`bcrypt`): `BCryptOpenAlgorithmProvider(&h, BCRYPT_ECDH_P256_ALGORITHM /* L"ECDH_P256" */, ...)`,
  `BCRYPT_ECDH_P384_ALGORITHM`, `BCRYPT_ECDH_P521_ALGORITHM`, `BCRYPT_ECDH_P256_ALG_HANDLE`, then `BCryptSecretAgreement` +
  `BCryptDeriveKey`. Two more names come from Microsoft docs only and are not in mingw-w64 `bcrypt.h`: `BCRYPT_ECDH_ALGORITHM`
  (`L"ECDH"`, Windows 10+, curve set with `BCryptSetProperty(h, BCRYPT_ECC_CURVE_NAME, BCRYPT_ECC_CURVE_25519 ...)`).
  The `_ALGORITHM` string names the curve. ECDSA is EC now: `BCRYPT_ECDSA_P256_ALGORITHM` (`L"ECDSA_P256"`), `_P384_`,
  `_P521_`, `BCRYPT_ECDSA_P256_ALG_HANDLE`, `BCRYPT_ECDSA_ALG_HANDLE`, used with `BCryptGenerateKeyPair` /
  `BCryptSignHash` / `BCryptVerifySignature`.
- **Apple Security.framework** (`Security/SecKey`): `SecKeyCopyKeyExchangeResult(priv, kSecKeyAlgorithmECDHKeyExchangeStandard[X963SHA256 ...] | kSecKeyAlgorithmECDHKeyExchangeCofactor*, ...)`,
  ECIES `SecKeyCreateEncryptedData(pub, kSecKeyAlgorithmECIESEncryption{Standard,Cofactor}[VariableIV]X963SHA*AESGCM, ...)`.
  The algorithm constant names EC. ECDSA: `SecKeyCreateSignature(key, kSecKeyAlgorithmECDSASignature{DigestX962,MessageX962,DigestRFC4754,...}SHA*, ...)`.
  Bare keygen: `SecKeyCreateRandomKey` with `kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom` (EC now; the curve is
  `kSecAttrKeySizeInBits` 256/384/521).
- **libgcrypt** 1.12.2 (`gcrypt`): `gcry_ecc_mul_point(GCRY_ECC_CURVE25519 | GCRY_ECC_CURVE448, ...)` is raw X25519/X448.
  ECDH runs through `gcry_pk_encrypt` with an ECC key from an S-expression string,
  `"(genkey (ecc (curve \"Curve25519\") (flags djb-tweak)))"`. The curve and use are inside the string, so this needs
  S-expression regex. `GCRY_PK_ECDH` / `GCRY_PK_ECDSA` are algorithm ids. ECDSA and bare keygen (EC now) are
  `gcry_pk_genkey` / `gcry_pk_sign` / `gcry_pk_verify` with `"(genkey (ecc (curve \"NIST P-256\")))"` (without
  `(flags eddsa)`, which makes it Ed25519).
- **Nettle** 4.0 (`nettle/curve25519`, `nettle/curve448`, `nettle/ecdsa`): `curve25519_mul`, `curve25519_mul_g`, `curve448_mul`,
  `curve448_mul_g` (X25519/X448); ECDSA `ecdsa_generate_keypair`, `ecdsa_sign`, `ecdsa_verify` with the curve from
  `nettle_get_secp_{192,224,256,384,521}r1()`. `ecc_point_mul` is generic arithmetic. Nettle has no ECIES.
- Qt has no EC API. Poco::Crypto (`Poco/Crypto/ECKey`, `Poco/Crypto/ECDSADigestEngine`, checked on GitHub `main`):
  `Poco::Crypto::ECKey(const std::string& eccGroup)` generates an EC key (curve = the OpenSSL short name, e.g.
  `"prime256v1"`) and `Poco::Crypto::ECDSADigestEngine(key, "SHA256")` signs with it; both are EC now. It has no ECDH.

## Detection facts per library

### OpenSSL 3.x (and BoringSSL / LibreSSL)

Samples: `openssl/ec_evp_xdh.cpp`, `openssl/ec_evp_ecdh.cpp`, `openssl/ec_hpke.cpp`, `openssl/ec_lowlevel_deprecated.cpp`,
`openssl/ecdsa_openssl.cpp`, `openssl/ec_boringssl.cpp`, `openssl/not_ec.cpp`.

1. **X25519 / X448 (EVP, `openssl/evp`).** The key type names the algorithm, and these key types can only do key agreement:
   - int constants `EVP_PKEY_X25519` (= `NID_X25519` = 1034) and `EVP_PKEY_X448` (= `NID_X448`). They appear as arg 1 of
     `EVP_PKEY_CTX_new_id`, `EVP_PKEY_new_raw_private_key` and `EVP_PKEY_new_raw_public_key`.
   - provider name strings `"X25519"` (aliases `"1.3.101.110"`) and `"X448"` (`"1.3.101.111"`). These names are
     **case-insensitive** in the provider namemap (`"x448"` works). They appear as arg 2 of `EVP_PKEY_CTX_new_from_name`,
     arg 3 of `EVP_PKEY_Q_keygen`, arg 2 of `EVP_PKEY_new_raw_private_key_ex` / `EVP_PKEY_new_raw_public_key_ex` and
     arg 2 of `EVP_KEYEXCH_fetch`.
   - `Curve` = `X25519`/`X448`, static per rule.
2. **ECDH over Weierstrass curves (EVP).** The derive call is generic.
   - ECDH-only symbols, each enough on its own: `EVP_PKEY_CTX_set_ecdh_cofactor_mode`, `EVP_PKEY_CTX_get_ecdh_cofactor_mode`,
     `EVP_PKEY_CTX_set_ecdh_kdf_type`, `EVP_PKEY_CTX_set_ecdh_kdf_md`, `EVP_PKEY_CTX_set_ecdh_kdf_outlen`,
     `EVP_PKEY_CTX_set0_ecdh_kdf_ukm` (declared in `openssl/ec.h`; in 1.1.x they were macros with the same names),
     constants `EVP_PKEY_ECDH_KDF_X9_63` / `EVP_PKEY_ECDH_KDF_X9_62` / `EVP_PKEY_ECDH_KDF_NONE`, param name
     `OSSL_EXCHANGE_PARAM_EC_ECDH_COFACTOR_MODE` (`"ecdh-cofactor-mode"`, `openssl/core_names`), and
     `EVP_KEYEXCH_fetch(ctx, "ECDH", propq)`.
   - EC key-type markers, **each an EC usage on its own** (they create an EC key; item 6 lists them with the ECDSA
     facts): `EVP_PKEY_EC` (= `NID_X9_62_id_ecPublicKey`, 408) as arg 1 of `EVP_PKEY_CTX_new_id`; the string `"EC"`
     (aliases `"id-ecPublicKey"`, `"1.2.840.10045.2.1"`, case-insensitive) as arg 2 of `EVP_PKEY_CTX_new_from_name` /
     arg 3 of `EVP_PKEY_Q_keygen`; the macro `EVP_EC_gen(curve)` (= `EVP_PKEY_Q_keygen(NULL, NULL, "EC", curve)`);
     `EVP_PKEY_CTX_set_ec_paramgen_curve_nid`; an EC curve name (see below) given to `EVP_PKEY_CTX_set_group_name` or to
     `OSSL_PKEY_PARAM_GROUP_NAME` (`"group"`) on a keygen ctx; `EC_KEY_new_by_curve_name` / `EC_KEY_generate_key`.
   - Key-agreement calls `EVP_PKEY_derive_init`, `EVP_PKEY_derive_init_ex`, `EVP_PKEY_derive_set_peer`,
     `EVP_PKEY_derive_set_peer_ex` and `EVP_PKEY_derive` are key-type agnostic. They need no gate any more: when a marker
     is in the function, the marker is already the EC usage and the derive only adds `CryptoFunction=keyagree`. The one
     residual gate: a derive whose only EC evidence is a type test on a caller key, `EVP_PKEY_is_a(k, "EC")` or
     `EVP_PKEY_get_base_id(k) == EVP_PKEY_EC` (`ecdh_with_is_a`). The type test alone, and the accessors
     `EVP_PKEY_get1_EC_KEY` / `EVP_PKEY_get0_EC_KEY`, are not usages (`not_ec.cpp` `key_type_name`).
   - Where the curve is, in the same function as the marker:
     - variadic arg 4 of `EVP_PKEY_Q_keygen(.., "EC", "<curve>")`, or the only arg of `EVP_EC_gen("<curve>")`;
     - arg 2 of `EVP_PKEY_CTX_set_group_name`;
     - the utf8 value paired with `OSSL_PKEY_PARAM_GROUP_NAME`;
     - a NID macro in `EVP_PKEY_CTX_set_ec_paramgen_curve_nid` / `EC_KEY_new_by_curve_name` / `EC_GROUP_new_by_curve_name`:
       `NID_X9_62_prime256v1`, `NID_secp384r1`, `NID_secp521r1`, `NID_secp256k1`, `NID_secp224r1`, `NID_brainpoolP256r1`/`384r1`/`512r1`, `NID_sect*`;
     - a NID resolved from a name with `OBJ_sn2nid("<sn>")` / `OBJ_txt2nid` / `EC_curve_nist2nid("P-256")`.
     NIST names `"P-192"`, `"P-224"`, `"P-256"`, `"P-384"`, `"P-521"`, `"B-*"`, `"K-*"` are matched **case-sensitively**
     (`strcmp` in `ossl_ec_curve_nist2nid_int`). Short names `"prime256v1"`, `"secp384r1"`, `"secp521r1"`, `"secp256k1"`,
     `"brainpoolP256r1"`, ... are matched case-insensitively (`OPENSSL_strcasecmp` in `ossl_ec_curve_name2nid`).
   - Key loaded from PEM/DER (`PEM_read_PrivateKey`, `d2i_AutoPrivateKey`, `OSSL_DECODER`) with no marker: the key type
     cannot be seen statically. Do not report it (`derive_unknown_key`, `sign_unknown_key` in the samples).
3. **RFC 9180 DHKEM as a raw KEM (3.2+).** `EVP_PKEY_CTX_set_kem_op(ctx, "DHKEM")` or `OSSL_KEM_PARAM_OPERATION_DHKEM`,
   before `EVP_PKEY_encapsulate`/`decapsulate`. OpenSSL implements DHKEM only for EC/X25519/X448 keys, so `"DHKEM"`
   alone means EC (same as Java's `KEM.getInstance("DHKEM")` in `Java.EcdhKeyExchange.json`).
4. **HPKE (3.2+, `openssl/hpke`).** `OSSL_HPKE_SUITE` is a struct `{kem_id, kdf_id, aead_id}`, so the KEM is an int macro
   inside an aggregate initializer:
   - `OSSL_HPKE_KEM_ID_P256` (0x10), `OSSL_HPKE_KEM_ID_P384` (0x11), `OSSL_HPKE_KEM_ID_P521` (0x12),
     `OSSL_HPKE_KEM_ID_X25519` (0x20), `OSSL_HPKE_KEM_ID_X448` (0x21);
   - the macro `OSSL_HPKE_SUITE_DEFAULT` (X25519/HKDF-SHA256/AES-128-GCM, or P-256 when built with `no-ecx`);
   - the string form `OSSL_HPKE_str2suite("<kem>,<kdf>,<aead>", &suite)`. Each part is case-insensitive and accepts a
     name, a hex id or a decimal id. KEM part: `P-256|0x10|16`, `P-384|0x11|17`, `P-521|0x12|18`, `X25519|0x20|32`,
     `X448|0x21|33`; constants `OSSL_HPKE_KEMSTR_P256` ... `OSSL_HPKE_KEMSTR_X448`.
   - The consuming calls are `OSSL_HPKE_CTX_new`, `OSSL_HPKE_encap` / `OSSL_HPKE_seal` (Encrypt),
     `OSSL_HPKE_decap` / `OSSL_HPKE_open` (Decrypt) and `OSSL_HPKE_keygen`. In OpenSSL every HPKE KEM is DH-based,
     so `OSSL_HPKE_*` alone already implies EC. In BoringSSL it does not (ML-KEM / X-Wing KEMs).
5. **Deprecated low-level API** (`openssl/ec`; `openssl/ecdh` only includes `openssl/ec`). These are
   `OSSL_DEPRECATEDIN_3_0` but still present in 3.5, and common: `ECDH_compute_key(out, outlen, pub, ec_key, kdf)`,
   `ECDH_KDF_X9_62`, the flag `EC_FLAG_COFACTOR_ECDH` for `EC_KEY_set_flags`, and `ECDH_compute_key` used as a
   function-pointer value. The curve comes from `EC_KEY_new_by_curve_name(NID_...)` in the same function. The 1.0.x
   `ECDH_set_method` / `ECDH_OpenSSL` were removed in 1.1.0.
6. **ECDSA and bare EC key generation** (sample `openssl/ecdsa_openssl.cpp`). All of these are EC on their own:
   - EVP keygen (`openssl/evp`, `openssl/ec`): `EVP_EC_gen("<curve>")`; `EVP_PKEY_Q_keygen(libctx, propq, "EC", "<curve>")`;
     `EVP_PKEY_CTX_new_id(EVP_PKEY_EC, e)` (+ `EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_...)`);
     `EVP_PKEY_CTX_new_from_name(libctx, "EC" | "id-ecPublicKey" | "1.2.840.10045.2.1", propq)` (+ `EVP_PKEY_CTX_set_group_name`
     or `OSSL_PKEY_PARAM_GROUP_NAME`). The keygen/generate calls themselves (`EVP_PKEY_keygen_init`, `EVP_PKEY_keygen`,
     `EVP_PKEY_generate`) are generic.
   - EVP signatures: `EVP_SIGNATURE_fetch(libctx, "<name>", propq)` (3.0+) with `"ECDSA"` or a composite name (3.4+)
     `"ECDSA-SHA1|SHA224|SHA256|SHA384|SHA512"`, `"ECDSA-SHA2-256"` ..., `"ECDSA-SHA3-256"` ..., `"ecdsa-with-SHA256"` ...,
     or the OIDs `1.2.840.10045.4.*` / `2.16.840.1.101.3.4.3.9-12`; names are case-insensitive (`"ecdsa"` fetched OK
     on 3.5.2). The fetched object goes to `EVP_PKEY_sign_init_ex2` / `EVP_PKEY_verify_init_ex2` or
     `EVP_PKEY_sign_message_init` / `EVP_PKEY_verify_message_init` (3.4+). `EVP_DigestSign*`, `EVP_DigestVerify*`,
     `EVP_PKEY_sign`, `EVP_PKEY_verify` are generic (RSA, EdDSA, ML-DSA use them too).
   - Low-level (`openssl/ec`; `openssl/ecdsa` only includes `openssl/ec` in 3.x): keys `EC_KEY_new_by_curve_name(NID_...)`,
     `EC_KEY_new_by_curve_name_ex(libctx, propq, NID_...)`, `EC_KEY_new()` + `EC_KEY_set_group(key, group)`,
     `EC_KEY_generate_key`; ECDSA `ECDSA_sign`, `ECDSA_sign_ex`, `ECDSA_sign_setup`, `ECDSA_verify`, `ECDSA_do_sign`,
     `ECDSA_do_sign_ex`, `ECDSA_do_verify`, `ECDSA_size`. `ECDSA_SIG_new/free/get0/set0` are signature-struct
     plumbing; they appear only next to `ECDSA_do_sign`, so they need no rule.
   - Curve: as in item 2. `ECDSA_*` take an `EC_KEY*`, so their curve is the `EC_KEY_new_by_curve_name` NID in the same
     function, or not visible when the key comes from the caller (`ecdsa_sign_caller_key`).
   - Still not EC on its own: `EC_GROUP_new_by_curve_name` + `EC_POINT_*` arithmetic (no key is created),
     `EVP_PKEY_CTX_set_ec_param_enc`, `OPENSSL_EC_NAMED_CURVE`, `PEM_write_*` / `PEM_read_*` I/O.
7. **BoringSSL-specific** (same `openssl/*` include paths):
   - `openssl/curve25519`: `X25519_keypair`, `X25519` (a function named exactly `X25519`), `X25519_public_from_private`;
   - `openssl/ecdh`: `ECDH_compute_key` (same signature as OpenSSL), `ECDH_compute_key_fips`;
   - `openssl/hpke`: KEM getters `EVP_hpke_x25519_hkdf_sha256`, `EVP_hpke_p256_hkdf_sha256`, `EVP_hpke_p384_hkdf_sha384`,
     passed to `EVP_HPKE_CTX_setup_sender` / `_recipient` / `_auth_*`, `EVP_HPKE_KEY_generate` and `EVP_HPKE_KEY_init`;
   - `openssl/evp`: `EVP_pkey_x25519()` and `EVP_pkey_ec_p224/p256/p384/p521()`, each EC on its own (the `p*` ones
     give `Curve`), passed to `EVP_PKEY_from_raw_private_key` / `EVP_PKEY_generate_from_alg`;
   - `openssl/ec`: `EC_group_p224/p256/p384/p521()`, curve getters only (the `EC_KEY_set_group` +
     `EC_KEY_generate_key` they feed is the usage);
   - `openssl/ecdsa`: same `ECDSA_sign` / `ECDSA_verify` / `ECDSA_do_sign` / `ECDSA_do_verify` as OpenSSL (the length
     arguments are `size_t`), plus the P1363 forms `ECDSA_sign_p1363` / `ECDSA_verify_p1363` / `ECDSA_size_p1363`;
     `openssl/ec_key`: `EC_KEY_new_by_curve_name`, `EC_KEY_generate_key`.
   - Negatives: `EVP_hpke_xwing` (X25519+ML-KEM-768, Hybrid-ML-KEM), `EVP_hpke_mlkem768` / `EVP_hpke_mlkem1024` (ML-KEM),
     and the X448 constant `EVP_PKEY_X448` (it exists, but BoringSSL has no X448 implementation).
   - LibreSSL: same EC_KEY/ECDH/EVP_PKEY_derive surface as OpenSSL 1.1, plus `X25519*` from BoringSSL in
     `openssl/curve25519`. It has no `EVP_PKEY_Q_keygen` / `EVP_EC_gen` / HPKE.
8. C++ shapes in the samples:
   - `std::unique_ptr<EVP_PKEY, Deleter>` and `std::unique_ptr<EVP_PKEY_CTX, Deleter>` wrappers;
   - `auto` results;
   - `static constexpr const char* kCurve = "P-521"` used as an argument (needs constant propagation, as for AES's `kCipherName`);
   - keygen in a constructor and the derive in another member function (`EcdhParty`): the `EVP_PKEY_Q_keygen "EC"`
     marker in the constructor matches on its own, so the split no longer matters;
   - `static constexpr const char* kEcdsaCurve = "P-521"` fed to `EVP_EC_gen` inside a `std::unique_ptr` wrapper (`EcdsaKey`);
   - a function-pointer variable initialized with `ECDH_compute_key`;
   - aggregate-initialized `OSSL_HPKE_SUITE`.

### libsodium

Samples: `libsodium/ec_sodium.cpp`, `libsodium/not_ec.cpp`. Everything is a plain C function and the curve is always
X25519 (`crypto_box_PRIMITIVE` = `"curve25519xsalsa20poly1305"`, `crypto_kx_PRIMITIVE` = `"x25519blake2b"`,
`crypto_scalarmult_PRIMITIVE` = `"curve25519"`). Include `sodium` (umbrella), or rarely `sodium/<function family>`.

- `crypto_box`: `crypto_box_keypair`, `crypto_box_seed_keypair`, `crypto_box_easy`, `crypto_box_open_easy`,
  `crypto_box_detached`, `crypto_box_open_detached`, `crypto_box_beforenm`, `crypto_box_easy_afternm`,
  `crypto_box_open_easy_afternm`, `crypto_box_detached_afternm`, `crypto_box_open_detached_afternm`, NaCl-style
  `crypto_box`, `crypto_box_open`, `crypto_box_afternm`, `crypto_box_open_afternm`.
- Sealed box (anonymous ECIES-style): `crypto_box_seal`, `crypto_box_seal_open`.
- Explicit-primitive variants: `crypto_box_curve25519xsalsa20poly1305_{keypair,seed_keypair,beforenm,afternm,open,open_afternm}`
  and `crypto_box_curve25519xsalsa20poly1305` itself; `crypto_box_curve25519xchacha20poly1305_{keypair,seed_keypair,easy,open_easy,detached,open_detached,beforenm,easy_afternm,open_easy_afternm,detached_afternm,open_detached_afternm,seal,seal_open}`
  (not in `--enable-minimal` builds).
- `crypto_kx`: `crypto_kx_keypair`, `crypto_kx_seed_keypair`, `crypto_kx_client_session_keys`, `crypto_kx_server_session_keys`.
- Raw X25519: `crypto_scalarmult`, `crypto_scalarmult_base`, `crypto_scalarmult_curve25519`, `crypto_scalarmult_curve25519_base`.
- Matches `Python.PyNaClKeyAgreement.json` exactly, plus the detached/xchacha/explicit names PyNaCl does not expose.
- Size getters and macros (`crypto_box_*bytes()`, `crypto_box_PUBLICKEYBYTES`, `crypto_box_primitive()`) are not uses.
- The `crypto_box_*` functions also run XSalsa20-Poly1305 / XChaCha20-Poly1305. The Salsa20 and ChaCha20-Poly1305
  research covers that half; PyNaCl labels only EC.
- The Go/.NET scope adds nothing here: libsodium has no ECDSA and no Weierstrass-curve keys. `crypto_box_keypair` /
  `crypto_kx_keypair` (X25519 keygen) are already EC. `crypto_sign_*` is Ed25519 and stays not EC. No sample changed.

### Crypto++

Samples: `cryptopp/ec_cryptopp.cpp`, `cryptopp/ecdsa_cryptopp.cpp`, `cryptopp/not_ec.cpp`. No call names EC; the
signal is a **type**.

- `cryptopp/eccrypto`:
  - `CryptoPP::ECDH<EC, COFACTOR_OPTION>::Domain`;
  - `CryptoPP::ECMQV<EC, COFACTOR_OPTION>::Domain`;
  - `CryptoPP::ECHMQV<EC, COFACTOR_OPTION, HASH>::Domain` and its typedefs `ECHMQV160/256/384/512`;
  - `CryptoPP::ECFHMQV<...>::Domain` and its typedefs `ECFHMQV160/256/384/512`;
  - `CryptoPP::ECIES<EC, HASH, COFACTOR_OPTION, DHAES_MODE, LABEL_OCTETS>` with nested
    `::Encryptor`/`::Decryptor`/`::PrivateKey`/`::PublicKey`;
  - `CryptoPP::ECIES_P1363<EC, HASH, COFACTOR_OPTION>`.
  `EC` is `CryptoPP::ECP` (prime field) or `CryptoPP::EC2N` (binary field). The cofactor options are
  `NoCofactorMultiplication`, `CompatibleCofactorMultiplication` and `IncompatibleCofactorMultiplication`.
- `cryptopp/xed25519`: `CryptoPP::x25519` (a class: `x25519 ecdh(rng); ecdh.Agree(...)`), `Curve=X25519`.
- ECDSA (`cryptopp/eccrypto`), EC now: `CryptoPP::ECDSA<EC, HASH>` and `CryptoPP::ECDSA_RFC6979<EC, HASH>` (deterministic
  ECDSA), with nested `::Signer` / `::Verifier` / `::PrivateKey` / `::PublicKey`. `HASH` (`SHA256`, ...) is a hash
  label, not EC. Signing goes through algorithm-agnostic `SignMessage` / `VerifyMessage` / `SignerFilter`.
- Bare EC keys (`cryptopp/eccrypto`), EC now: `CryptoPP::DL_PrivateKey_EC<EC>` / `CryptoPP::DL_PublicKey_EC<EC>`
  (`ECDSA<...>::PrivateKey` is a typedef of `DL_PrivateKey_EC<EC>`), generated with `.Initialize(rng, ASN1::<curve>())`
  or `.GenerateRandom(rng, params)`; also `CryptoPP::DL_Keys_EC<EC>::PrivateKey`.
- Not EC: `CryptoPP::ECNR<EC, HASH>`, `CryptoPP::ECGDSA<EC, HASH>` (EC signatures that are not ECDSA, no LIM config in
  any language), `DL_GroupParameters_EC<EC>` used alone for point arithmetic, `ed25519*` (EdDSA).
- Curve: an OID-returning function `CryptoPP::ASN1::<name>()` from `cryptopp/oids`, given to the `Domain` /
  `Decryptor` constructor, `DL_GroupParameters_EC<ECP>(oid)` or `.Initialize(oid)`. Names: `secp256r1`, `secp384r1`,
  `secp521r1`, `secp256k1`, `secp224r1`, `brainpoolP256r1`/`384r1`/`512r1`, `sect283k1`, ...; `ASN1::X25519()` for
  `x25519(oid)`.
- Shapes in the samples:
  - `using namespace CryptoPP;` (unqualified names);
  - `using EciesSha256 = ECIES<ECP, SHA256, IncompatibleCofactorMultiplication, true>;` then `EciesSha256::Decryptor`;
  - nested template typedefs (`ECDH<ECP>::Domain`);
  - `std::make_unique<ECDH<ECP>::Domain>(...)` returned as `std::unique_ptr<SimpleKeyAgreementDomain>`.
  - `using EcdsaSha512 = ECDSA<ECP, SHA512>;` then `EcdsaSha512::Signer` with `StringSource` + `SignerFilter`.
- Consuming calls (`Agree`, `GenerateKeyPair`, `PK_EncryptorFilter`, `SignMessage`, `VerifyMessage`) are inherited from
  algorithm-agnostic bases. Match the type, not the call.

### Botan 3 (and 2)

Samples: `botan/ec_botan3.cpp`, `botan/ec_botan_ffi.cpp`, `botan/ecdsa_botan3.cpp`, `botan/ec_botan2_legacy.cpp`,
`botan/not_ec.cpp`.

- **Key classes** (constructor = use). Each class names the algorithm:
  - `Botan::ECDH_PrivateKey(rng, group)`, `Botan::ECDH_PublicKey` (`botan/ecdh`);
  - `Botan::X25519_PrivateKey(rng)` / `(secret_span)`, `Botan::X25519_PublicKey` (`botan/x25519`);
  - `Botan::X448_PrivateKey` / `Botan::X448_PublicKey` (`botan/x448`, 3.4+);
  - the deprecated typedef `Botan::Curve25519_PrivateKey` (`botan/curve25519`, a real class in Botan 2, where
    `X25519_PrivateKey` is the typedef).
- **Factory, by string**:
  - `Botan::create_private_key("<algo>", rng, "<params>")` (`botan/pk_algs`). EC algos are `"ECDH"` (params = group
    name, default `"secp256r1"`), `"X25519"`, `"Curve25519"` and `"X448"`. The match is exact and case-sensitive.
  - `"ECDSA"` is EC too (Go/.NET scope). `"ECGDSA"`, `"ECKCDSA"`, `"SM2[_Sig|_Enc]"` (no LIM label) and `"Ed25519"`,
    `"Ed448"` (DigitalSignature `"Edwards-curve"`) are not EC.
  - `Botan::create_ec_private_key("<algo>", group, rng)` (3.0+, `botan/pk_algs`): same algo names for EC algorithms
    (`"ECDH"`, `"ECDSA"`, ...); the curve is the `EC_Group` argument.
- **Curve**:
  - `Botan::EC_Group::from_name("<name>")` (3.x);
  - the deprecated `Botan::EC_Group("<name>")` constructor (also the 2.x way);
  - `Botan::EC_Group::from_OID(oid)`.
  - Names: `secp192r1`, `secp224r1`, `secp256r1`, `secp384r1`, `secp521r1`, `secp256k1`, `brainpool256r1`,
    `brainpool384r1`, `brainpool512r1` (**no `P`**), `sm2p256v1`, `frp256v1`, `x962_p*`, `gost_256A`, ...
    `OID::from_name` also accepts `"Curve25519"`.
- **ECIES** (`botan/ecies`):
  - `Botan::ECIES_System_Params(group, kdf_spec, dem_algo_spec, dem_key_len, mac_spec, mac_key_len[, point_format, flags])`;
  - `Botan::ECIES_Encryptor(rng, params)` / `(private_key, params, rng)` (Encrypt);
  - `Botan::ECIES_Decryptor(private_key, params, rng)` (Decrypt);
  - `Botan::ECIES_KA_Operation`, `Botan::ECIES_KA_Params`, `Botan::ECIES_Flags`.
  - The DEM spec string (`"AES-256/CBC"`) belongs to the AES label.
- **HPKE** (`botan/hpke`, **new in 3.14**, namespace `Botan::HPKE`):
  - enum class `KEM_Code` with `DHKEM_P256`, `DHKEM_P384`, `DHKEM_P521`, `DHKEM_X25519`, `DHKEM_X448`;
  - these values are wrapped in `KEM_Id`, used in `Suite(kem, kdf, aead)`, and passed to
    `Private_Key::generate(kem, rng)` / `derive` / `deserialize` and `Public_Key::deserialize(kem, bytes)`;
  - contexts `Sender_Context::setup_base|setup_psk|setup_auth|setup_auth_psk` with `.seal()` (Encrypt), and
    `Recipient_Context::setup_*` with `.open()` (Decrypt).
  - All HPKE KEMs in 3.14 are DHKEMs, so `KEM_Code::DHKEM_*` is the signal and gives `Curve`.
- **ECDSA** (`botan/ecdsa`), EC now: `Botan::ECDSA_PrivateKey(rng, group)` / `(group, scalar)` / `(alg_id, key_bits)`,
  `Botan::ECDSA_PublicKey(group, point)` / `(alg_id, key_bits)`. Botan 2 is the same with `EC_Group("<name>")`.
  Botan has no algorithm-neutral EC key class (`EC_PrivateKey` is an abstract base), so "bare EC keygen" in Botan is
  always one of `ECDH_PrivateKey` / `ECDSA_PrivateKey` / `create_private_key(...)`.
- **PK_Key_Agreement**, **PK_Signer** and **PK_Verifier** (`botan/pubkey`) and their strings (`"Raw"`, `"HKDF(SHA-256)"`,
  `"SHA-256"`, 2.x `"EMSA1(SHA-256)"`) are generic.
- **FFI** (`botan/ffi`):
  - `botan_privkey_create(&k, "<algo>", "<params>", rng)` (same algo names as `create_private_key`);
  - deprecated `botan_privkey_create_ecdh(&k, rng, "<curve>")`;
  - `botan_ec_privkey_create(&k, "ECDH", ec_group, rng)` with `botan_ec_group_from_name(&g, "<curve>")` (3.8+);
  - `botan_privkey_load_x25519` / `botan_pubkey_load_x25519` (2.8+), `botan_privkey_load_x448` /
    `botan_pubkey_load_x448` (3.4+), `botan_privkey_load_ecdh(&k, scalar, "<curve>")`,
    `botan_pubkey_load_ecdh(&k, x, y, "<curve>")`, `botan_pubkey_load_ecdh_sec1(&k, sec1, len, "<curve>")`;
  - ECDSA (EC now): `botan_privkey_create(&k, "ECDSA", "<curve>", rng)`, `botan_ec_privkey_create(&k, "ECDSA", group, rng)`,
    deprecated `botan_privkey_create_ecdsa(&k, rng, "<curve>")`, `botan_privkey_load_ecdsa(&k, scalar, "<curve>")` (2.2+),
    `botan_pubkey_load_ecdsa(&k, x, y, "<curve>")` (2.2+), `botan_pubkey_load_ecdsa_sec1(&k, sec1, len, "<curve>")` (3.10+);
  - `botan_pk_op_key_agreement_create` / `botan_pk_op_key_agreement` and `botan_pk_op_sign_create` /
    `botan_pk_op_verify_create` are generic.
- C++ shapes: `std::make_unique<Botan::ECDH_PrivateKey>(...)` (the type is a template argument), `auto key = Botan::X448_PrivateKey(rng);`,
  `using Botan::HPKE::KEM_Code;`, and `constexpr Botan::HPKE::Suite`.

### Mbed TLS 3.6 / TF-PSA-Crypto (Mbed TLS 4.x)

Samples: `mbedtls/ec_mbedtls_legacy.cpp` and `mbedtls/ecdsa_mbedtls_legacy.cpp` (3.6 only), `mbedtls/ec_mbedtls_psa.cpp` and
`mbedtls/ecdsa_mbedtls_psa.cpp` (3.6 and 4.x), `mbedtls/not_ec.cpp`.

- **Legacy `mbedtls/ecdh`** (public in 3.6; in TF-PSA-Crypto 1.3.0 there is no `ecdh.h` at all, and `ecp.h` moved to
  private headers):
  - every `mbedtls_ecdh_*` function names ECDH: `mbedtls_ecdh_init`, `mbedtls_ecdh_setup`, `mbedtls_ecdh_free`,
    `mbedtls_ecdh_gen_public`, `mbedtls_ecdh_compute_shared`, `mbedtls_ecdh_make_params`, `mbedtls_ecdh_read_params`,
    `mbedtls_ecdh_get_params`, `mbedtls_ecdh_make_public`, `mbedtls_ecdh_read_public`, `mbedtls_ecdh_calc_secret`,
    `mbedtls_ecdh_can_do`, `mbedtls_ecdh_get_grp_id`, `mbedtls_ecdh_enable_restart`;
  - the type `mbedtls_ecdh_context`;
  - the key type `MBEDTLS_PK_ECKEY_DH` is ECDH-only. `MBEDTLS_PK_ECKEY` (generic EC) and `MBEDTLS_PK_ECDSA` are EC too
    now, as arg 1 of `mbedtls_pk_info_from_type` (in 4.x `pk.h` keeps only `MBEDTLS_PK_SIGALG_ECDSA` /
    `MBEDTLS_PK_ALG_ECDSA(hash)`).
- **Legacy ECDSA `mbedtls/ecdsa`** (3.6 public; private in TF-PSA-Crypto 1.x), EC now: every `mbedtls_ecdsa_*` function
  (`mbedtls_ecdsa_init`, `_free`, `_genkey`, `_sign`, `_sign_det_ext`, `_sign_restartable`, `_sign_det_restartable`,
  `_verify`, `_verify_restartable`, `_write_signature`, `_write_signature_restartable`, `_read_signature`,
  `_read_signature_restartable`, `_from_keypair`, `_can_do`) and the type `mbedtls_ecdsa_context`. Curve: arg 2 of
  `mbedtls_ecdsa_genkey`, or `mbedtls_ecp_group_load` in the same function.
- **Bare EC keygen `mbedtls/ecp`** (3.6), EC now: `mbedtls_ecp_gen_key(grp_id, keypair, f_rng, p_rng)` (curve = arg 1),
  `mbedtls_ecp_gen_keypair(grp, d, Q, ...)` / `mbedtls_ecp_gen_keypair_base` / `mbedtls_ecp_gen_privkey` (curve from
  `mbedtls_ecp_group_load`). `mbedtls_ecp_group_load` alone is a curve object, not a usage. `mbedtls_pk_sign` /
  `mbedtls_pk_verify` are generic.
- **Curve**: the `mbedtls_ecp_group_id` enum argument of `mbedtls_ecdh_setup` (arg 2) or `mbedtls_ecp_group_load`
  (arg 2) / `mbedtls_ecp_gen_key` (arg 1) in the same function. Values: `MBEDTLS_ECP_DP_{SECP192R1, SECP224R1,
  SECP256R1, SECP384R1, SECP521R1, BP256R1, BP384R1, BP512R1, CURVE25519, SECP192K1, SECP224K1, SECP256K1, CURVE448}`.
- **PSA** (`psa/crypto`):
  - the algorithm macro `PSA_ALG_ECDH` (alone, or inside `PSA_ALG_KEY_AGREEMENT(PSA_ALG_ECDH, <kdf>)`);
  - used in `psa_set_key_algorithm(&attr, ...)`, `psa_raw_key_agreement(PSA_ALG_ECDH, ...)` (arg 1),
    `psa_key_derivation_setup(&op, alg)` + `psa_key_derivation_key_agreement`, and `psa_key_agreement(key, peer, len,
    PSA_ALG_ECDH, &attr, &out)` (arg 4, TF-PSA-Crypto/PSA 1.3 only).
  - `PSA_ALG_FFDH` in the same positions is finite-field DH.
- **PSA curve**: family macro + bits.
  - Family: `PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_{SECP_R1,SECP_K1,BRAINPOOL_P_R1,MONTGOMERY,SECT_K1,SECT_R1})` /
    `PSA_KEY_TYPE_ECC_PUBLIC_KEY(...)` in `psa_set_key_type`.
  - Bits: `psa_set_key_bits(&attr, N)`.
  - `MONTGOMERY`+255 = X25519 and `MONTGOMERY`+448 = X448; `SECP_R1`+256/384/521 = P-*; `SECP_K1`+256 = secp256k1;
    `BRAINPOOL_P_R1`+N = brainpoolPNr1. `TWISTED_EDWARDS` is EdDSA.
  - `psa_set_key_bits` is the only place where C++ EC code states a numeric `KeyLength`.
- **PSA ECDSA**, EC now: `PSA_ALG_ECDSA(hash)`, `PSA_ALG_DETERMINISTIC_ECDSA(hash)`, `PSA_ALG_ECDSA_ANY`, in
  `psa_set_key_algorithm` (arg 2) and `psa_sign_hash` / `psa_verify_hash` / `psa_sign_message` / `psa_verify_message`
  (arg 2). The inner hash (`PSA_ALG_SHA_256`) is a hash label.
- **PSA bare EC key**, EC now: `PSA_KEY_TYPE_ECC_KEY_PAIR(family)` / `PSA_KEY_TYPE_ECC_PUBLIC_KEY(family)` in
  `psa_set_key_type`, for every family except `PSA_ECC_FAMILY_TWISTED_EDWARDS` (EdDSA). `MONTGOMERY` keys are
  X25519/X448. The key type no longer needs `PSA_ALG_ECDH` next to it; in an ECDH function both point at one usage.

## Telling EC apart in generic APIs (EVP_PKEY, PSA, Botan PK_*)

With ECDSA and bare keygen in scope, the EC key-type markers are positives on their own. What is still needed is an
argument regex on generic key-type / algorithm arguments that accepts the EC spellings and rejects every other key type
the same call takes. Generic operations (derive, sign, verify, keygen, generate) carry no EC rule of their own.

| Generic call | EC if ... | Not EC if ... |
|---|---|---|
| OpenSSL `EVP_PKEY_Q_keygen` (arg 3) / `EVP_PKEY_CTX_new_from_name` (arg 2) | `(?i)^(EC\|id-ecPublicKey\|1\.2\.840\.10045\.2\.1\|X25519\|X448\|1\.3\.101\.11[01])$`, alone | `"RSA"`/`"RSA-PSS"` (variadic arg is `size_t` bits), `"ED25519"`/`"ED448"`, `"DH"`/`"DHX"`, `"SM2"`, `"X25519MLKEM768"`, `"SecP256r1MLKEM768"`, `"ML-KEM-768"`, `"ML-DSA-65"` |
| OpenSSL `EVP_PKEY_CTX_new_id` (arg 1) | `^(?:EVP_PKEY_\|NID_)(EC\|X25519\|X448)$` (`NID_X9_62_id_ecPublicKey` too), alone | `EVP_PKEY_RSA`, `EVP_PKEY_DH`/`DHX`, `EVP_PKEY_ED25519`/`ED448`, `EVP_PKEY_SM2` |
| OpenSSL `EVP_PKEY_CTX_set_group_name` (arg 2) / `OSSL_PKEY_PARAM_GROUP_NAME` value | an EC curve name (Curve regex below) | a DH group name (`ffdhe2048..8192`, `modp_1536..8192`, `dh_1024_160`, `dh_2048_224`, `dh_2048_256`) -> DH label |
| OpenSSL `EVP_SIGNATURE_fetch` (arg 2) | `(?i)^(ECDSA(?:-SHA(?:1\|224\|256\|384\|512\|2-\d+\|3-\d+))?\|(?:id-)?ecdsa[-_]with[-_]SHA3?-?\d+\|1\.2\.840\.10045\.4\.[\d.]+\|2\.16\.840\.1\.101\.3\.4\.3\.(?:9\|1[0-2]))$` | `"RSA*"`, `"ED25519"`, `"ML-DSA-*"`, `"SM2"`, `"DSA"` |
| OpenSSL `EVP_PKEY_derive*`, `EVP_DigestSign*` / `EVP_DigestVerify*`, `EVP_PKEY_sign` / `verify`, `EVP_PKEY_keygen` / `generate` | never on their own; they add `CryptoFunction` when a marker is in the function. Residual gate: a derive/sign next to only a type test (`EVP_PKEY_is_a(k, "EC")`, `EVP_PKEY_get_base_id(k) == EVP_PKEY_EC`) | key from the caller / PEM with no marker -> skip |
| OpenSSL `EVP_PKEY_encapsulate*` | `EVP_PKEY_CTX_set_kem_op(.., "DHKEM")` | the RSA KEM op `"RSASVE"`; ML-KEM keys |
| PSA `psa_set_key_type` (arg 2) | `PSA_KEY_TYPE_ECC_(KEY_PAIR\|PUBLIC_KEY)\(PSA_ECC_FAMILY_(?!TWISTED_EDWARDS)\w+\)` | `PSA_ECC_FAMILY_TWISTED_EDWARDS` (EdDSA), `PSA_KEY_TYPE_RSA_*`, `PSA_KEY_TYPE_DH_*` |
| PSA `psa_set_key_algorithm` / `psa_sign_*` / `psa_verify_*` / `psa_*key_agreement` (alg arg) | `PSA_ALG_ECDH`, `PSA_ALG_ECDSA(...)`, `PSA_ALG_DETERMINISTIC_ECDSA(...)`, `PSA_ALG_ECDSA_ANY` | `PSA_ALG_FFDH`, `PSA_ALG_RSA_*`, `PSA_ALG_PURE_EDDSA`, `PSA_ALG_ED25519PH` |
| Botan `create_private_key` (arg 1) / `create_ec_private_key` (arg 1) / FFI `botan_privkey_create` (arg 2) / `botan_ec_privkey_create` (arg 2) | `^(ECDH\|ECDSA\|X25519\|Curve25519\|X448)$` (case-sensitive) | `"DH"`, `"RSA"`, `"Ed25519"`, `"Ed448"`, `"ECGDSA"`, `"ECKCDSA"`, `"SM2*"`, `"ML-KEM"` |
| Botan `PK_Key_Agreement` / `PK_Signer` / `PK_Verifier` | never on their own; the key class or factory string is the usage | - |
| Mbed TLS `mbedtls_pk_info_from_type` (arg 1) | `^MBEDTLS_PK_(ECKEY\|ECKEY_DH\|ECDSA)$` | `MBEDTLS_PK_RSA`, `MBEDTLS_PK_RSASSA_PSS` |

Markers that are a curve or key type but still not a usage: `NID_*` / curve names given to `EC_GROUP_new_by_curve_name`
for point arithmetic, `EVP_PKEY_EC` in a comparison, `EVP_PKEY_is_a(k, "EC")`, `EVP_PKEY_get1_EC_KEY`,
`EC_Group::from_name` alone, `mbedtls_ecp_group_load` alone, `ASN1::secp256r1()` alone, and every TLS group string.
The NID or curve name is EC only through the key-creating call it is passed to (`EC_KEY_new_by_curve_name`,
`EVP_PKEY_CTX_set_ec_paramgen_curve_nid`, `EVP_EC_gen`, `EVP_PKEY_Q_keygen "EC"`); otherwise it is only the `Curve`
source.

## False-positive traps (all libraries)

- **EdDSA** uses the same curve family names and some of the same calls, but stays DigitalSignature `"Edwards-curve"`
  (`Go.EdDsaSignature.json`, `Dotnet.EdDsa.json`): `EVP_PKEY_ED25519`/`ED448`, `"ED25519"`/`"ED448"`, `crypto_sign_*`,
  `crypto_sign_ed25519_*`, `CryptoPP::ed25519*`, `Botan::Ed25519_PrivateKey` / `Ed448_PrivateKey`,
  `create_private_key("Ed25519")`, `PSA_ECC_FAMILY_TWISTED_EDWARDS`, `PSA_ALG_PURE_EDDSA` / `PSA_ALG_ED25519PH`,
  libgcrypt `(flags eddsa)`.
- **EC signatures that are not ECDSA**: `CryptoPP::ECNR`, `CryptoPP::ECGDSA`, Botan `"ECGDSA"` / `"ECKCDSA"`, and **SM2**
  (`EVP_PKEY_SM2`, `"SM2"`, Botan `"SM2_Enc"`) have no LIM config in any language. The samples treat them as not EC;
  decide explicitly.
- **Key I/O, accessors and type tests**: `PEM_read_*` / `PEM_write_*`, `d2i_*`, `EVP_PKEY_get1_EC_KEY`, `EVP_PKEY_is_a`,
  `EVP_PKEY_get_base_id(..) == EVP_PKEY_EC`. Go/.NET do not label key parsing either (`x509.ParseECPrivateKey` is in no
  EC config).
- **Substrings.**
  - `DH` is inside `ECDH`, so match whole tokens: `CryptoPP::DH` and `mbedtls_dhm_*` are FFDH.
  - `crypto_secretbox_*` contains "box" but is symmetric.
  - `ECDHE` / `ECDSA` in a cipher-suite string (`"ECDHE-ECDSA-AES128-GCM-SHA256"`).
  - `EC` appears inside `EVP_PKEY_CTX_set_ec_param_enc`, `EC_POINT_*` and `OPENSSL_EC_NAMED_CURVE`, none of which are uses.
  - `X25519` is inside the hybrid `X25519MLKEM768` and BoringSSL `EVP_hpke_xwing`; these belong to Hybrid-ML-KEM, not EC.
- **TLS configuration strings/enums**: `SSL_CTX_set_cipher_list("ECDHE-...")`, `SSL_CTX_set1_groups_list("X25519:P-256")`,
  `SSL_set1_curves_list`, `SSL_CTX_set_ecdh_auto` (a no-op macro in 3.x), `SSL_CTX_set1_sigalgs_list("ECDSA+SHA256")`,
  `mbedtls_ssl_conf_groups(MBEDTLS_SSL_IANA_TLS_GROUP_*)`, `Botan::TLS::Group_Params::X25519`. These go to the TLS
  configs' `TlsCipherList` / `TlsGroups`, not to EC.
- **Group arithmetic with no key**: `EC_GROUP_new_by_curve_name` + `EC_POINT_mul`, `DL_GroupParameters_EC` +
  `ECP::Multiply`, `crypto_scalarmult_ed25519*`, `crypto_scalarmult_ristretto255*`, `crypto_core_ed25519_*`,
  `gcry_mpi_ec_*`, `ecc_point_mul`. libsodium's `crypto_scalarmult` (X25519) is the exception: the PyNaCl config labels it EC.
- **Ed25519 -> X25519 conversion** (`crypto_sign_ed25519_pk_to_curve25519`) prepares an X25519 key. The box/scalarmult
  call that follows is the usage, so do not double-count the conversion.
- **One usage per function.** An ECDH or ECDSA function now usually has two or three EC matches (marker, ECDSA call,
  keygen call). The samples list them as one usage with combined `CryptoFunction` values; report them however the
  engine dedups same-framework matches in one function, as long as `Curve` is attached.

## Suggested detection rules (sketch, not a config)

These suggestions follow the AES research. No existing `Cpp.*.json` uses `Methods`/`MethodsWithArguments`, so C++ first
needs call and argument matching. Use any include under the library directory as the import gate, not the exact
declaring header (`openssl/evp.h` arrives through `openssl/ssl.h`, everything through `sodium.h`). Suggested framework
split, mirroring Go/.NET and the other languages so enhancers can target them:
"EC Cryptography C++" (ECDSA, bare EC keygen, ECDH-by-marker, ECIES/HPKE), "ECDH Key Exchange C++" (ECDH-only symbols),
"XDH Key Exchange C++" (X25519/X448). One framework for everything EC is also fine; Go and .NET use one
("EC Cryptography Go" / ".NET") plus the XDH ones. Add a `CryptoFunction` enhancer (`keygen` / `sign` / `verify` /
`keyagree` / `Encrypt` / `Decrypt`) like `Go.EcCryptoFunctionEnhancer.json`, matching the generic calls listed in the
table above (`EVP_PKEY_derive`, `EVP_DigestSign`, `PK_Signer`, `psa_sign_hash`, ...) only for the per-function value.

- **OpenSSL / BoringSSL**
  - `Methods`, each EC with no gate:
    - ECDH: `ECDH_compute_key`, `ECDH_compute_key_fips`, `ECDH_KDF_X9_62`; `EVP_PKEY_CTX_set_ecdh_cofactor_mode`,
      `EVP_PKEY_CTX_set_ecdh_kdf_type`, `EVP_PKEY_CTX_set_ecdh_kdf_md`, `EVP_PKEY_CTX_set_ecdh_kdf_outlen`,
      `EVP_PKEY_CTX_set0_ecdh_kdf_ukm`;
    - ECDSA / EC keys: `ECDSA_sign`, `ECDSA_sign_ex`, `ECDSA_sign_setup`, `ECDSA_verify`, `ECDSA_do_sign`, `ECDSA_do_sign_ex`,
      `ECDSA_do_verify`, BoringSSL `ECDSA_sign_p1363` / `ECDSA_verify_p1363`; `EC_KEY_new_by_curve_name`,
      `EC_KEY_new_by_curve_name_ex`, `EC_KEY_generate_key`; `EVP_EC_gen` (a macro: match the macro name, or its
      expansion `EVP_PKEY_Q_keygen` with arg 3 `"EC"`); `EVP_PKEY_CTX_set_ec_paramgen_curve_nid`;
    - HPKE: `OSSL_HPKE_CTX_new`, `OSSL_HPKE_keygen`, `OSSL_HPKE_str2suite`;
    - BoringSSL `X25519`, `X25519_keypair`, `X25519_public_from_private`, `EVP_hpke_x25519_hkdf_sha256`,
      `EVP_hpke_p256_hkdf_sha256`, `EVP_hpke_p384_hkdf_sha384`, `EVP_pkey_x25519`, `EVP_pkey_ec_p224/p256/p384/p521`.
    - Identifier references (no call) are needed for `ECDH_compute_key` as a function-pointer value and for macros in
      aggregate initializers: `OSSL_HPKE_KEM_ID_{P256,P384,P521,X25519,X448}`, `OSSL_HPKE_SUITE_DEFAULT`,
      `EVP_PKEY_ECDH_KDF_X9_63`, `EC_FLAG_COFACTOR_ECDH`, `OSSL_EXCHANGE_PARAM_EC_ECDH_COFACTOR_MODE`,
      `OSSL_KEM_PARAM_OPERATION_DHKEM`.
  - `MethodsWithArguments` Regexp (the regexes are in the table above):
    - arg 1 of `EVP_PKEY_CTX_new_id`: `^(?:EVP_PKEY_|NID_)(EC|X25519|X448)$`; arg 1 of `EVP_PKEY_new_raw_private_key` /
      `EVP_PKEY_new_raw_public_key`: `^(?:EVP_PKEY_|NID_)(X25519|X448)$`;
    - arg 2 of `EVP_PKEY_CTX_new_from_name` and arg 3 of `EVP_PKEY_Q_keygen`:
      `(?i)^(EC|id-ecPublicKey|1\.2\.840\.10045\.2\.1|X25519|X448|1\.3\.101\.11[01])$`; arg 2 of
      `EVP_PKEY_new_raw_*_key_ex`: the X25519/X448 part only;
    - arg 2 of `EVP_KEYEXCH_fetch`: `(?i)^(ECDH|X25519|X448)$`; arg 2 of `EVP_SIGNATURE_fetch`: the ECDSA regex above;
    - arg 2 of `EVP_PKEY_CTX_set_group_name`: the EC curve regex below (rejects DH groups);
    - arg 2 of `EVP_PKEY_CTX_set_kem_op`: `^(?:OSSL_KEM_PARAM_OPERATION_)?(DHKEM)$` (string `"DHKEM"`).
  - **No more per-function gate for the common case.** The marker call is the usage. Keep one optional gated rule for
    `EVP_PKEY_derive*` / `EVP_DigestSign*` / `EVP_PKEY_sign*` in a function whose only EC evidence is
    `EVP_PKEY_is_a(k, "EC")` or `EVP_PKEY_get_base_id(k) == EVP_PKEY_EC` (`ecdh_with_is_a`); if the engine cannot gate,
    drop that case (it is rare) rather than match the type test alone.
  - `Curve` enhancer (per-function, like `Go.EcCurveEnhancer.json` / `Dotnet.EcCurveEnhancer.json`), matching the EC
    frameworks above:
    - `RegexpOrDiscard` on arg 1 of `EVP_EC_gen`, arg 4 of `EVP_PKEY_Q_keygen`, arg 2 of `EVP_PKEY_CTX_set_group_name`,
      arg 1 of `EC_curve_nist2nid` / `OBJ_sn2nid` / `OBJ_txt2nid`:
      `^(P-(?:192|224|256|384|521)|(?i:prime(?:192|256)v1|secp(?:224r1|256k1|384r1|521r1)|brainpoolP(?:256|384|512)r1))$`;
    - for arg 2 of `EVP_PKEY_CTX_set_ec_paramgen_curve_nid` and arg 1 of `EC_KEY_new_by_curve_name` /
      `EC_GROUP_new_by_curve_name`: `^NID_(?:X9_62_)?(prime256v1|secp\w+|brainpoolP\w+)$`;
    - `RegexpToValue` `X25519`/`X448` from the XDH rules;
    - HPKE `OSSL_HPKE_KEM_ID_(P256|P384|P521|X25519|X448)` -> `P-256`... (map `P256` -> `P-256`);
    - BoringSSL `EVP_hpke_(x25519|p256|p384)_` and `EVP_pkey_ec_(p\d+)`.
- **libsodium** `Methods` (Import `sodium`, or any `sodium/*`), static `Curve: X25519`: every name listed in the
  libsodium section (a superset of `Python.PyNaClKeyAgreement.json`). A prefix rule
  `^crypto_(box|kx|scalarmult(_curve25519)?)(_|$)` minus the `*bytes`/`*_primitive`/`_messagebytes_max`/`_zerobytes`
  getters, minus `crypto_box_curve25519xsalsa20poly1305_*bytes`, is equivalent. `crypto_box_seal*`/`*_easy`/`*_detached`
  could also carry `CryptoFunction=Encrypt/Decrypt`. Unchanged by the Go/.NET scope.
- **Crypto++** type-reference rules (Import gate `cryptopp/*` or `crypto++/*`; namespaces may be dropped by `using namespace`):
  - `ECDH`, `ECMQV`, `ECHMQV`, `ECFHMQV`, `ECHMQV160|256|384|512`, `ECFHMQV160|256|384|512`, `ECIES`, `ECIES_P1363`,
    `ECDSA`, `ECDSA_RFC6979` as template names in a qualified type
    (`X<...>::Domain|Encryptor|Decryptor|Signer|Verifier|PrivateKey|PublicKey`);
  - `DL_PrivateKey_EC`, `DL_PublicKey_EC`, `DL_Keys_EC` as template names (bare EC keys);
  - `x25519` as a type (`Curve=X25519`).
  - Not: `ECNR`, `ECGDSA`, `DL_GroupParameters_EC` alone, `ed25519*`.
  - `Curve` enhancer: `ASN1::(\w+)\(\)` in the constructor argument or in `Initialize(...)`.
  - Needs type-reference matching that sees through `using` aliases (`EciesSha256::Decryptor`, `EcdsaSha512::Signer`).
- **Botan** (Import gate `botan/*`):
  - `Methods` (constructor = class name):
    - `Botan::ECDH_PrivateKey`, `Botan::ECDH_PublicKey`, `Botan::ECDSA_PrivateKey`, `Botan::ECDSA_PublicKey`;
    - `Botan::X25519_PrivateKey`, `Botan::X25519_PublicKey`, `Botan::Curve25519_PrivateKey`, `Botan::Curve25519_PublicKey`
      (`Curve=X25519`);
    - `Botan::X448_PrivateKey`, `Botan::X448_PublicKey` (`Curve=X448`);
    - `Botan::ECIES_Encryptor`, `Botan::ECIES_Decryptor`, `Botan::ECIES_System_Params`;
    - FFI `botan_privkey_create_ecdh`, `botan_privkey_create_ecdsa`, `botan_privkey_load_x25519`, `botan_pubkey_load_x25519`,
      `botan_privkey_load_x448`, `botan_pubkey_load_x448`, `botan_privkey_load_ecdh`, `botan_pubkey_load_ecdh`,
      `botan_pubkey_load_ecdh_sec1`, `botan_privkey_load_ecdsa`, `botan_pubkey_load_ecdsa`, `botan_pubkey_load_ecdsa_sec1`.
  - Also match the type as a template argument (`std::make_unique<Botan::ECDH_PrivateKey>`).
  - `MethodsWithArguments`:
    - arg 1 of `Botan::create_private_key` / `Botan::create_ec_private_key` and arg 2 of `botan_privkey_create` /
      `botan_ec_privkey_create`: `^(ECDH|ECDSA|X25519|Curve25519|X448)$` (case-sensitive);
    - HPKE identifier `Botan::HPKE::KEM_Code::DHKEM_(P256|P384|P521|X25519|X448)` (or `KEM_Code::` /
      `KEM_Id::` after `using`) anywhere in `botan/hpke` code.
  - `Curve` enhancer: arg 1 of `Botan::EC_Group::from_name`, of the `Botan::EC_Group` constructor and of
    `botan_ec_group_from_name`; arg 3 of `create_private_key`; arg 3 of `botan_privkey_create`; the curve-name
    argument of `botan_privkey_create_ecd{h,sa}` (arg 3) and of the `botan_*_load_ecd{h,sa}*` loaders (last arg). Map
    Botan `brainpool(\d+)r1` -> `brainpoolP$1r1`.
- **Mbed TLS**:
  - `Methods`: every `mbedtls_ecdh_*` and `mbedtls_ecdsa_*` function listed above (Import `mbedtls/ecdh` / `mbedtls/ecdsa`),
    plus `mbedtls_ecp_gen_key`, `mbedtls_ecp_gen_keypair`, `mbedtls_ecp_gen_keypair_base`, `mbedtls_ecp_gen_privkey`
    (Import `mbedtls/ecp`).
  - `MethodsWithArguments`, an identifier-argument regex like Kotlin's `^(?:KeyProperties\.)?KEY_ALGORITHM_(AES)$`:
    - `^PSA_ALG_(ECDH|ECDSA_ANY)$` and `^PSA_ALG_(?:DETERMINISTIC_)?(ECDSA)\(` on arg 1 of `psa_raw_key_agreement`,
      arg 4 of `psa_key_agreement`, arg 2 of `psa_set_key_algorithm` and arg 2 of `psa_sign_hash` / `psa_verify_hash` /
      `psa_sign_message` / `psa_verify_message`;
    - `PSA_ALG_KEY_AGREEMENT\(\s*(PSA_ALG_ECDH)\b` on arg 2 of `psa_set_key_algorithm` / `psa_key_derivation_setup`;
    - `^PSA_KEY_TYPE_ECC_(?:KEY_PAIR|PUBLIC_KEY)\(\s*PSA_ECC_FAMILY_(?!TWISTED_EDWARDS)(\w+)\s*\)$` on arg 2 of
      `psa_set_key_type`;
    - `^(MBEDTLS_PK_(?:ECKEY|ECKEY_DH|ECDSA))$` on arg 1 of `mbedtls_pk_info_from_type`.
  - `Curve` enhancer:
    - `RegexpToValue` on arg 2 of `mbedtls_ecdh_setup` / `mbedtls_ecdsa_genkey` / `mbedtls_ecp_group_load` and arg 1 of
      `mbedtls_ecp_gen_key`: `MBEDTLS_ECP_DP_SECP(\d+)R1` -> `P-$1`, `_SECP256K1` -> `secp256k1`,
      `_BP(\d+)R1` -> `brainpoolP$1r1`, `_CURVE25519` -> `X25519`, `_CURVE448` -> `X448`;
    - PSA: `PSA_ECC_FAMILY_MONTGOMERY` in `psa_set_key_type` plus `psa_set_key_bits` 255/448 -> X25519/X448. Other
      families need the bits too; capture `KeyLength` from arg 2 of `psa_set_key_bits` and let the deriver work from it.
  - Import gate `mbedtls/*` or `psa/*`.

## Compile-check status

Each sample was checked with `c++ -std=c++20 -fsyntax-only -Wall` (Apple clang 17). Nothing was linked or run, and the
`CMakeLists.txt` files were not exercised. All files were re-checked after the Go/.NET scope update (the `ecdsa_*.cpp`
files are new; the others changed only in their comment headers, plus the cases added to `ec_boringssl.cpp`,
`ec_botan2_legacy.cpp` and `openssl/not_ec.cpp`).
- Local Homebrew OpenSSL 3.5.2 headers, clean: `openssl/ec_evp_xdh.cpp`, `ec_evp_ecdh.cpp`, `ec_hpke.cpp`,
  `ec_lowlevel_deprecated.cpp`, `ecdsa_openssl.cpp` (both with `OPENSSL_SUPPRESS_DEPRECATED`), `not_ec.cpp`.
  `ecdsa_openssl.cpp` needs OpenSSL 3.4+ (`EVP_PKEY_sign_message_init`). The signature names `"ECDSA"`, `"ecdsa"`,
  `"ECDSA-SHA256"`, `"ECDSA-SHA2-256"`, `"ecdsa-with-SHA256"` were also fetched at runtime with `EVP_SIGNATURE_fetch`
  against the local 3.5.2 `libcrypto` (a throwaway probe, not a sample).
- Upstream headers downloaded into a scratch directory (not installed) by the earlier AES/ChaCha research. These
  samples are compile-checked against real headers, not against an installed package:
  - `openssl/ec_boringssl.cpp`: BoringSSL `main` `include/`. Clean.
  - `libsodium/*`: libsodium 1.0.23 `include/` with a generated `version.h`. No errors; `-Wunused-result` warnings
    because the samples ignore `crypto_box_*` return values. (Unchanged by the scope update.)
  - `cryptopp/*` (incl. `ecdsa_cryptopp.cpp`): Crypto++ 8.9.0 source tree. Clean.
  - `botan/ec_botan3.cpp`, `ec_botan_ffi.cpp`, `ecdsa_botan3.cpp`, `not_ec.cpp`: Botan 3.14.1 headers with a stub
    `botan/build.h`. No errors; one deprecation warning each in the first three for the intentionally deprecated
    `EC_Group(std::string_view)`, `botan_privkey_create_ecdh` and `botan_privkey_create_ecdsa`.
  - `botan/ec_botan2_legacy.cpp`: Botan 2.19.5 headers, `-std=c++17`, stub `build.h` plus `-D` stubs for the RNG
    build constants and `BOTAN_DEPRECATED_PUBLIC_MEMBER_VARIABLES=public`. Clean.
  - `mbedtls/ec_mbedtls_legacy.cpp`, `ecdsa_mbedtls_legacy.cpp`, `not_ec.cpp`: Mbed TLS 3.6.8 `include/`. Clean.
  - `mbedtls/ec_mbedtls_psa.cpp`, `ecdsa_mbedtls_psa.cpp`: Mbed TLS 3.6.8 and TF-PSA-Crypto 1.3.0 (`include/` +
    `drivers/builtin/include/`). Clean; the `psa_key_agreement` branch of `ec_mbedtls_psa.cpp` compiles only on
    TF-PSA-Crypto.
- Not sampled (checked against headers only): wolfSSL, Windows CNG, Apple Security, libgcrypt, Nettle (see above).
  `BCRYPT_ECDH_ALGORITHM` / `BCRYPT_ECC_CURVE_25519` come from Microsoft docs only. Poco::Crypto `ECKey` /
  `ECDSADigestEngine` were checked on GitHub `main` only.

## Sources

- OpenSSL: local `/opt/homebrew/opt/openssl@3/include/openssl/{evp,ec,ecdh,hpke,core_names,obj_mac,ecdsa}.h` (3.5.2);
  `PROV_NAMES_EC` / `PROV_NAMES_ECDSA*` in `names.h` (4.1.1) for the key-type and signature aliases;
  https://github.com/openssl/openssl/blob/openssl-3.5.2/crypto/hpke/hpke_util.c (suite string table),
  https://github.com/openssl/openssl/blob/openssl-3.5.2/crypto/evp/ec_support.c (curve name lookup, case rules),
  https://github.com/openssl/openssl/blob/openssl-4.1.1/providers/implementations/include/prov/names.h
- BoringSSL `main`: https://github.com/google/boringssl/tree/main/include/openssl (`curve25519.h`, `ecdh.h`, `ecdsa.h`, `hpke.h`, `evp.h`, `ec.h`, `ec_key.h`)
- libsodium 1.0.23: https://github.com/jedisct1/libsodium/tree/1.0.23-RELEASE/src/libsodium/include/sodium
  (`crypto_box*.h`, `crypto_kx.h`, `crypto_scalarmult*.h`, `crypto_sign_ed25519.h`)
- Crypto++ 8.9.0: https://github.com/weidai11/cryptopp/tree/CRYPTOPP_8_9_0 (`eccrypto.h`, `xed25519.h`, `oids.h`, `dh.h`, `filters.h`)
- Botan 3.14.1: https://github.com/randombit/botan/tree/3.14.1 (`src/lib/pubkey/{ecdh,ecdsa,x25519,x448,ecies,hpke,ec_group}`,
  `src/lib/pubkey/pk_algs.cpp`, `src/lib/pubkey/ec_group/ec_named.cpp`, `src/lib/ffi/ffi.h`); Botan 2.19.5:
  https://github.com/randombit/botan/tree/2.19.5 (`src/lib/pubkey/curve25519/curve25519.h`)
- Mbed TLS 3.6.8: https://github.com/Mbed-TLS/mbedtls/tree/mbedtls-3.6.8 (`include/mbedtls/{ecdh,ecp,pk,ecdsa,ssl}.h`,
  `include/psa/{crypto,crypto_values}.h`); TF-PSA-Crypto 1.3.0: https://github.com/Mbed-TLS/TF-PSA-Crypto/tree/v1.3.0
  (`include/mbedtls/pk.h`, `include/psa/crypto_values.h`, `drivers/builtin/include/mbedtls/private/{ecdsa,ecp}.h`)
- wolfSSL: https://github.com/wolfSSL/wolfssl/blob/master/wolfssl/wolfcrypt/{ecc,curve25519,curve448}.h (v5.9.6-stable)
- Windows CNG: mingw-w64 `bcrypt.h`; https://learn.microsoft.com/windows/win32/seccng/cng-algorithm-identifiers
- Apple: local macOS SDK `Security.framework/Headers/SecKey.h`
- Poco: https://github.com/pocoproject/poco/tree/main/Crypto/include/Poco/Crypto (`ECKey.h`, `ECDSADigestEngine.h`)
- libgcrypt 1.12.2 / Nettle 4.0: local `/opt/homebrew/include/gcrypt.h`, `/opt/homebrew/include/nettle/{curve25519,curve448,ecdsa,ecc-curve}.h`
- LIM parity: `src/Lim.Common/Resources/FrameworkUsagesExtractors/{Java,Kotlin,Scala,Node,Rust,Python,Go,Dotnet}*{Ec,Ecdh,Xdh,ECIES,X25519,X448,PyNaCl,RingAgreement}*.json`;
  the scope decision: `Go.GoEcCryptographyAlgorithm.json`, `Dotnet.EcCryptographyAlgorithm.json`,
  `Dotnet.X25519KeyExchange.json`, `Dotnet.X448KeyExchange.json`; the parallel signature configs `Go.EcdsaSignature.json`,
  `Dotnet.Ecdsa.json`, `Go.EdDsaSignature.json`, `Dotnet.EdDsa.json`;
  `src/Lim.Common/Resources/FrameworkUsagesEnhancers/*Curve*Enhancer.json`, `Go.EcCryptoFunctionEnhancer.json`,
  `Go.EcKeyLengthEnhancer.json`, `Dotnet.KeyAgreementCryptoFunctionEnhancer.json`,
  `src/Lim.Common.DotNET/Utils/Frameworks/Crypto/{CryptoStrength,CryptoStrengthDeriver}.cs`
