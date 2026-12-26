# EC in C++ - detection research for LIM `EncryptionAlgorithm` / `"algorithm": "EC"`

## Summary and scope

In LIM, `"algorithm": "EC"` with `"Types": ["EncryptionAlgorithm"]` means an elliptic-curve **key-agreement or
encryption** scheme. Other elliptic-curve uses have other labels. The scope below comes from the existing configs in
`src/Lim.Common/Resources/FrameworkUsagesExtractors/`, not from the wording of the ticket:

| Use | LIM label / type today | Evidence |
|---|---|---|
| ECIES and other EC hybrid encryption (HPKE DHKEM, JWE ECDH-ES, Ethereum IES) | **EC** / EncryptionAlgorithm | `Java.EcCryptographyAlgorithm.json` (only `Cipher.getInstance("ECIES")`), `Kotlin/Scala.EcCryptographyAlgorithm.json`, `Node.EcCryptographyAlgorithm.json`, `Node.ECIES.json` |
| ECDH over NIST/SEC/Brainpool curves, incl. cofactor ECDH (ECDHC), ECMQV, ECKA-EG, RFC 9180 DHKEM | **EC** / EncryptionAlgorithm | `Java/Kotlin/Scala/Node/Rust.EcdhKeyExchange.json`, `Python.CryptographyEcdhKeyAgreement.json`, `Python.PyCryptodomeEcdhKeyAgreement.json` |
| X25519 / X448 (XDH) | **EC** / EncryptionAlgorithm, static `Curve` = `X25519`/`X448` | `*.XdhKeyExchange.json`, `Python.CryptographyX25519/X448KeyAgreement.json`, `Dotnet.X25519/X448KeyExchange.json`, `Rust.X25519Dalek.json`, `Rust.RingAgreement.json`, and **`Python.PyNaClKeyAgreement.json`, which maps the libsodium `crypto_box*`/`crypto_kx*`/`crypto_scalarmult*` functions one-to-one** |
| ECDSA (and ECNR/ECGDSA/ECKCDSA) | `"Elliptic Curve"` / **DigitalSignature** | `Java.Ecdsa.json`, `Rust.RingEllipticCurveDigitalSignature.json`, `Rust.P256DigitalSignature.json` |
| EdDSA (Ed25519/Ed448) | `"Edwards-curve"` / **DigitalSignature** | `Java.EdDsa.json`, `Rust.Ed25519DalekDigitalSignature.json`, 14 configs |
| Bare EC key generation (`KeyPairGenerator.getInstance("EC")`) | **not classified** | the `TechnologyDescription`s of Java/Kotlin/Node say so: "the key may back signing (ECDSA), key agreement (ECDH), or encryption (ECIES)" |
| ECDHE in TLS cipher suites / groups | TLS configs (`TlsCipherList`, `TlsGroups`) | `*.TLS.json`, `Java.JSSE.json`, `OpenSslTlsNames.cs` |
| X25519MLKEM768, SecP256r1MLKEM768, X-Wing | `Hybrid-ML-KEM` | separate label in the crypto queue |

Legacy outliers: `Go.GoEcCryptographyAlgorithm.json` (lists `ecdsa.Sign`) and `Dotnet.EcCryptographyAlgorithm.json`
(`ECDsa.Create`, `ECDsaSigner`) put ECDSA under EC. The newer CBOM configs (Java, Kotlin, Scala, Node, Python, Rust) do not.
For C++, follow the newer configs: ECDH, XDH, ECIES and HPKE-DHKEM. ECDSA and EdDSA facts below are listed only to
document the negatives.

**Properties.** Capture `Curve` as written in the code. `CryptoStrengthDeriver.ResolveKeyBits` derives the key length
from the curve when `KeyLength` is absent, and `CanonicalizeCurve` normalizes it through
`CryptoStrength.CanonicalCurve` (`secp256r1`/`prime256v1`/`p-256`/`P256` -> `P-256`, `x25519` -> `X25519`, etc.).
`KeyLength` is almost never written in C++ EC code; the exception is PSA (`psa_set_key_bits`). Gaps in
`CanonicalCurve`/`CurveToBits` that C++ will hit: Botan's `brainpool256r1` (no `P`), Mbed TLS enum tails `SECP256R1`
(works, lowercased) but `BP256R1` and `CURVE25519` (not canonical; `curve25519` gives 256 bits but no canonical name),
PSA family+bits pairs (`SECP_R1`+`256`), and SEC binary curves (`sect283k1`). Map these with `RegexpToValue` +
`FixedValue`, as `Rust.RingAgreementCurveEnhancer.json` does.

**How C++ names the algorithm.** C++ names EC in three ways:
1. **By the symbol.** The scheme is in the name: OpenSSL `ECDH_compute_key`, `EVP_PKEY_CTX_set_ecdh_*`,
   `OSSL_HPKE_KEM_ID_X25519`; BoringSSL `X25519()`, `EVP_hpke_x25519_hkdf_sha256`; libsodium `crypto_box_*`,
   `crypto_kx_*`, `crypto_scalarmult*`; Crypto++ `ECDH<ECP>`, `ECIES<ECP>`, `x25519`; Botan `ECDH_PrivateKey`,
   `X25519_PrivateKey`, `ECIES_Encryptor`; Mbed TLS `mbedtls_ecdh_*`, `PSA_ALG_ECDH`.
2. **By a key-type argument to a generic API.** OpenSSL `EVP_PKEY_CTX_new_id(EVP_PKEY_X25519)`,
   `EVP_PKEY_Q_keygen(.., "X25519")`, `EVP_PKEY_CTX_new_from_name(.., "EC")`, Botan `create_private_key("ECDH", ..)`,
   `botan_privkey_create(&k, "ECDH", "secp256r1", rng)`. This is unambiguous for X25519/X448, which can only do key
   agreement. It is ambiguous for `"EC"`/`EVP_PKEY_EC`, which also back ECDSA (see the next section).
3. **By composition.** A generic key-agreement call (`EVP_PKEY_derive`, `Botan::PK_Key_Agreement`, `psa_raw_key_agreement`)
   is EC only if an EC key-type marker appears with it. This is the main OpenSSL ECDH shape.

## Libraries chosen

| Library | Version checked | Headers (as LIM sees them) | Why chosen |
|---|---|---|---|
| OpenSSL 3.x (+ BoringSSL, LibreSSL) | 3.5.2 local (Homebrew); 4.1.1 provider names; BoringSSL `main` | `openssl/evp`, `openssl/ec`, `openssl/ecdh`, `openssl/hpke`, `openssl/core_names`, `openssl/obj_mac`; BoringSSL adds `openssl/curve25519`, `openssl/ec_key`, `openssl/nid` | The default crypto library on every Linux distro and the most-used C/C++ crypto dependency on GitHub. BoringSSL (Chromium/gRPC/Envoy/Android) has different EC symbols (`X25519()`, `EVP_HPKE_*`, `EVP_pkey_*`), so it is covered too |
| libsodium | 1.0.23 | `sodium` (umbrella), rarely `sodium/crypto_box`, `sodium/crypto_kx`, `sodium/crypto_scalarmult` | The most common way C/C++ code uses X25519 (box / sealed box / kx); packaged everywhere; parity target `Python.PyNaClKeyAgreement.json` |
| Crypto++ | 8.9.0 | `cryptopp/eccrypto`, `cryptopp/xed25519`, `cryptopp/oids`, `cryptopp/osrng` (also `crypto++/*` on Debian) | The most-used native C++ crypto class library; the only one of the five with ECMQV/HMQV/FHMQV and P1363 ECIES |
| Botan | 3.14.1 (+ 2.19.5 legacy) | `botan/ecdh`, `botan/x25519`, `botan/x448`, `botan/curve25519` (2.x / deprecated), `botan/ec_group`, `botan/pk_algs`, `botan/pubkey`, `botan/ecies`, `botan/hpke` (3.14+), `botan/ffi` | The second modern C++ crypto library; BSI-audited; packaged everywhere; has ECIES, HPKE and a C FFI |
| Mbed TLS / TF-PSA-Crypto | 3.6.8 LTS; TF-PSA-Crypto 1.3.0 (= Mbed TLS 4.x crypto) | `mbedtls/ecdh`, `mbedtls/ecp`, `mbedtls/pk`, `psa/crypto` | The dominant embedded/IoT C library (ESP-IDF, Zephyr, Arm). The legacy ECDH API was removed in 4.x and is PSA-only there |

Considered, not sampled. Identifiers were checked against real headers unless marked otherwise:
- **wolfSSL** v5.9.6 (`wolfssl/wolfcrypt/ecc`, `curve25519`, `curve448`): `wc_ecc_shared_secret`, `wc_ecc_shared_secret_ex`,
  ECIES `wc_ecc_encrypt` / `wc_ecc_encrypt_ex` / `wc_ecc_decrypt` / `wc_ecc_ctx_new`, `wc_curve25519_shared_secret[_ex]`,
  `wc_curve25519_make_key`, `wc_curve448_shared_secret`, `wc_curve448_make_key`; curve ids `ECC_SECP256R1` etc. The
  OpenSSL compat layer (`wolfssl/openssl/*`) reuses the OpenSSL names.
- **Windows CNG** (`bcrypt`): `BCryptOpenAlgorithmProvider(&h, BCRYPT_ECDH_P256_ALGORITHM /* L"ECDH_P256" */, ...)`,
  `BCRYPT_ECDH_P384_ALGORITHM`, `BCRYPT_ECDH_P521_ALGORITHM`, `BCRYPT_ECDH_P256_ALG_HANDLE`, then `BCryptSecretAgreement` +
  `BCryptDeriveKey`. Two more names come from Microsoft docs only and are not in mingw-w64 `bcrypt.h`: `BCRYPT_ECDH_ALGORITHM`
  (`L"ECDH"`, Windows 10+, curve set with `BCryptSetProperty(h, BCRYPT_ECC_CURVE_NAME, BCRYPT_ECC_CURVE_25519 ...)`).
  The `_ALGORITHM` string names the curve. `BCRYPT_ECDSA_*` is ECDSA, not EC.
- **Apple Security.framework** (`Security/SecKey`): `SecKeyCopyKeyExchangeResult(priv, kSecKeyAlgorithmECDHKeyExchangeStandard[X963SHA256 ...] | kSecKeyAlgorithmECDHKeyExchangeCofactor*, ...)`,
  ECIES `SecKeyCreateEncryptedData(pub, kSecKeyAlgorithmECIESEncryption{Standard,Cofactor}[VariableIV]X963SHA*AESGCM, ...)`.
  The algorithm constant names EC; `kSecAttrKeyTypeECSECPrimeRandom` is the key type and is ambiguous.
- **libgcrypt** 1.12.2 (`gcrypt`): `gcry_ecc_mul_point(GCRY_ECC_CURVE25519 | GCRY_ECC_CURVE448, ...)` is raw X25519/X448.
  ECDH runs through `gcry_pk_encrypt` with an ECC key from an S-expression string,
  `"(genkey (ecc (curve \"Curve25519\") (flags djb-tweak)))"`. The curve and use are inside the string, so this needs
  S-expression regex. `GCRY_PK_ECDH` is an algorithm id.
- **Nettle** 4.0 (`nettle/curve25519`, `nettle/curve448`): `curve25519_mul`, `curve25519_mul_g`, `curve448_mul`,
  `curve448_mul_g` (X25519/X448). `ecc_point_mul` is generic arithmetic. Nettle has no ECIES.
- Qt has no EC API. Poco::Crypto `ECKey` is generic key handling with no ECDH, so it is not EC.

## Detection facts per library

### OpenSSL 3.x (and BoringSSL / LibreSSL)

Samples: `openssl/ec_evp_xdh.cpp`, `openssl/ec_evp_ecdh.cpp`, `openssl/ec_hpke.cpp`, `openssl/ec_lowlevel_deprecated.cpp`,
`openssl/ec_boringssl.cpp`, `openssl/not_ec.cpp`.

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
   - Key-agreement calls: `EVP_PKEY_derive_init`, `EVP_PKEY_derive_init_ex`, `EVP_PKEY_derive_set_peer`,
     `EVP_PKEY_derive_set_peer_ex` and `EVP_PKEY_derive`. These are EC only when the same function also has an EC
     key-type marker:
     `EVP_PKEY_EC` (= `NID_X9_62_id_ecPublicKey`, 408), the string `"EC"` (aliases `"id-ecPublicKey"`,
     `"1.2.840.10045.2.1"`, case-insensitive) to `EVP_PKEY_CTX_new_from_name` / `EVP_PKEY_Q_keygen` / `EVP_PKEY_is_a`,
     the macro `EVP_EC_gen(curve)` (= `EVP_PKEY_Q_keygen(NULL, NULL, "EC", curve)`), `EVP_PKEY_CTX_set_ec_paramgen_curve_nid`,
     `EVP_PKEY_assign_EC_KEY` / `EVP_PKEY_set1_EC_KEY` / `EVP_PKEY_get1_EC_KEY`, or an EC curve name (see below) given to
     `EVP_PKEY_CTX_set_group_name` or to `OSSL_PKEY_PARAM_GROUP_NAME` (`"group"`).
   - Where the curve is, each in the same function as the derive:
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
     cannot be seen statically. Do not report it (`derive_unknown_key` in the sample).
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
6. **BoringSSL-specific** (same `openssl/*` include paths):
   - `openssl/curve25519`: `X25519_keypair`, `X25519` (a function named exactly `X25519`), `X25519_public_from_private`;
   - `openssl/ecdh`: `ECDH_compute_key` (same signature as OpenSSL), `ECDH_compute_key_fips`;
   - `openssl/hpke`: KEM getters `EVP_hpke_x25519_hkdf_sha256`, `EVP_hpke_p256_hkdf_sha256`, `EVP_hpke_p384_hkdf_sha384`,
     passed to `EVP_HPKE_CTX_setup_sender` / `_recipient` / `_auth_*`, `EVP_HPKE_KEY_generate` and `EVP_HPKE_KEY_init`;
   - `openssl/evp`: `EVP_pkey_x25519()` (EC on its own), and `EVP_pkey_ec_p224/p256/p384/p521()`, which need a derive
     like `"EC"` does, passed to `EVP_PKEY_from_raw_private_key` / `EVP_PKEY_generate_from_alg`;
   - `openssl/ec`: `EC_group_p256()` etc., which are curve markers only.
   - Negatives: `EVP_hpke_xwing` (X25519+ML-KEM-768, Hybrid-ML-KEM), `EVP_hpke_mlkem768` / `EVP_hpke_mlkem1024` (ML-KEM),
     and the X448 constant `EVP_PKEY_X448` (it exists, but BoringSSL has no X448 implementation).
   - LibreSSL: same EC_KEY/ECDH/EVP_PKEY_derive surface as OpenSSL 1.1, plus `X25519*` from BoringSSL in
     `openssl/curve25519`. It has no `EVP_PKEY_Q_keygen` / `EVP_EC_gen` / HPKE.
7. C++ shapes in the samples:
   - `std::unique_ptr<EVP_PKEY, Deleter>` and `std::unique_ptr<EVP_PKEY_CTX, Deleter>` wrappers;
   - `auto` results;
   - `static constexpr const char* kCurve = "P-521"` used as an argument (needs constant propagation, as for AES's `kCipherName`);
   - keygen in a constructor and the derive in another member function (the per-function gate splits them, so
     `EcdhParty` only matches if class-level scope is accepted, or through the `EVP_PKEY_Q_keygen "EC"` rule alone);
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

### Crypto++

Samples: `cryptopp/ec_cryptopp.cpp`, `cryptopp/not_ec.cpp`. No call names EC; the signal is a **type**.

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
- Curve: an OID-returning function `CryptoPP::ASN1::<name>()` from `cryptopp/oids`, given to the `Domain` /
  `Decryptor` constructor, `DL_GroupParameters_EC<ECP>(oid)` or `.Initialize(oid)`. Names: `secp256r1`, `secp384r1`,
  `secp521r1`, `secp256k1`, `secp224r1`, `brainpoolP256r1`/`384r1`/`512r1`, `sect283k1`, ...; `ASN1::X25519()` for
  `x25519(oid)`.
- Shapes in the samples:
  - `using namespace CryptoPP;` (unqualified names);
  - `using EciesSha256 = ECIES<ECP, SHA256, IncompatibleCofactorMultiplication, true>;` then `EciesSha256::Decryptor`;
  - nested template typedefs (`ECDH<ECP>::Domain`);
  - `std::make_unique<ECDH<ECP>::Domain>(...)` returned as `std::unique_ptr<SimpleKeyAgreementDomain>`.
- Consuming calls (`Agree`, `GenerateKeyPair`, `PK_EncryptorFilter`) are inherited from algorithm-agnostic bases.
  Match the type, not the call.

### Botan 3 (and 2)

Samples: `botan/ec_botan3.cpp`, `botan/ec_botan_ffi.cpp`, `botan/ec_botan2_legacy.cpp`, `botan/not_ec.cpp`.

- **Key classes** (constructor = use). Each class names the algorithm:
  - `Botan::ECDH_PrivateKey(rng, group)`, `Botan::ECDH_PublicKey` (`botan/ecdh`);
  - `Botan::X25519_PrivateKey(rng)` / `(secret_span)`, `Botan::X25519_PublicKey` (`botan/x25519`);
  - `Botan::X448_PrivateKey` / `Botan::X448_PublicKey` (`botan/x448`, 3.4+);
  - the deprecated typedef `Botan::Curve25519_PrivateKey` (`botan/curve25519`, a real class in Botan 2, where
    `X25519_PrivateKey` is the typedef).
- **Factory, by string**:
  - `Botan::create_private_key("<algo>", rng, "<params>")` (`botan/pk_algs`). EC algos are `"ECDH"` (params = group
    name, default `"secp256r1"`), `"X25519"`, `"Curve25519"` and `"X448"`. The match is exact and case-sensitive.
  - `"ECDSA"`, `"ECGDSA"`, `"ECKCDSA"`, `"Ed25519"`, `"Ed448"` and `"SM2[_Sig|_Enc]"` are other labels.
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
- **PK_Key_Agreement** (`botan/pubkey`) and its KDF string (`"Raw"`, `"HKDF(SHA-256)"`, `"KDF2(SHA-256)"`) are generic.
- **FFI** (`botan/ffi`):
  - `botan_privkey_create(&k, "<algo>", "<params>", rng)` (same algo names as `create_private_key`);
  - deprecated `botan_privkey_create_ecdh(&k, rng, "<curve>")`;
  - `botan_ec_privkey_create(&k, "ECDH", ec_group, rng)` with `botan_ec_group_from_name(&g, "<curve>")` (3.8+);
  - `botan_privkey_load_x25519` / `botan_pubkey_load_x25519` (2.8+), `botan_privkey_load_x448` /
    `botan_pubkey_load_x448` (3.4+), `botan_privkey_load_ecdh(&k, scalar, "<curve>")`,
    `botan_pubkey_load_ecdh(&k, x, y, "<curve>")`, `botan_pubkey_load_ecdh_sec1(&k, sec1, len, "<curve>")`;
  - `botan_pk_op_key_agreement_create` / `botan_pk_op_key_agreement` are generic.
- C++ shapes: `std::make_unique<Botan::ECDH_PrivateKey>(...)` (the type is a template argument), `auto key = Botan::X448_PrivateKey(rng);`,
  `using Botan::HPKE::KEM_Code;`, and `constexpr Botan::HPKE::Suite`.

### Mbed TLS 3.6 / TF-PSA-Crypto (Mbed TLS 4.x)

Samples: `mbedtls/ec_mbedtls_legacy.cpp` (3.6 only), `mbedtls/ec_mbedtls_psa.cpp` (3.6 and 4.x), `mbedtls/not_ec.cpp`.

- **Legacy `mbedtls/ecdh`** (public in 3.6; in TF-PSA-Crypto 1.3.0 there is no `ecdh.h` at all, and `ecp.h` moved to
  private headers):
  - every `mbedtls_ecdh_*` function names ECDH: `mbedtls_ecdh_init`, `mbedtls_ecdh_setup`, `mbedtls_ecdh_free`,
    `mbedtls_ecdh_gen_public`, `mbedtls_ecdh_compute_shared`, `mbedtls_ecdh_make_params`, `mbedtls_ecdh_read_params`,
    `mbedtls_ecdh_get_params`, `mbedtls_ecdh_make_public`, `mbedtls_ecdh_read_public`, `mbedtls_ecdh_calc_secret`,
    `mbedtls_ecdh_can_do`, `mbedtls_ecdh_get_grp_id`, `mbedtls_ecdh_enable_restart`;
  - the type `mbedtls_ecdh_context`;
  - the key type `MBEDTLS_PK_ECKEY_DH` is ECDH-only (`MBEDTLS_PK_ECKEY` is generic, `MBEDTLS_PK_ECDSA` is a signature key).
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
- The PSA ECC key type without `PSA_ALG_ECDH` is ambiguous, because it also backs `PSA_ALG_ECDSA(...)`.

## Telling EC apart in generic APIs (EVP_PKEY, PSA, Botan PK_Key_Agreement)

| Generic call | EC if ... | Not EC if ... |
|---|---|---|
| OpenSSL `EVP_PKEY_derive*` | the same function has `EVP_PKEY_EC`, `"EC"`, `EVP_EC_gen`, `set_ec_paramgen_curve_nid`, an EC curve name/NID, `EVP_PKEY_*_EC_KEY`, `EVP_PKEY_X25519`/`X448`, `"X25519"`/`"X448"`, or BoringSSL `EVP_pkey_x25519`/`EVP_pkey_ec_p*` | `EVP_PKEY_DH`/`EVP_PKEY_DHX`, `"DH"`/`"DHX"`, a DH group name to `set_group_name` (`ffdhe2048..8192`, `modp_1536..8192`, `dh_1024_160`, `dh_2048_224`, `dh_2048_256`) -> DH label; nothing visible -> skip |
| OpenSSL `EVP_PKEY_Q_keygen` / `EVP_PKEY_CTX_new_from_name` / `EVP_PKEY_CTX_new_id` | key type `X25519`/`X448` (always), `"EC"`/`EVP_PKEY_EC` **only together with a derive** | `"RSA"`/`EVP_PKEY_RSA`/`"RSA-PSS"` (variadic arg is `size_t` bits), `"ED25519"`/`"ED448"`, `"DH"`, `"SM2"`, `"X25519MLKEM768"`, `"SecP256r1MLKEM768"`, `"ML-KEM-768"`, `"ML-DSA-65"` |
| OpenSSL `EVP_PKEY_encapsulate*` | `EVP_PKEY_CTX_set_kem_op(.., "DHKEM")` | the RSA KEM op `"RSASVE"`; ML-KEM keys |
| PSA `psa_raw_key_agreement` / `psa_key_agreement` / `psa_key_derivation_key_agreement` | `PSA_ALG_ECDH` | `PSA_ALG_FFDH` |
| Botan `PK_Key_Agreement` | key is `ECDH_PrivateKey`/`X25519_PrivateKey`/`X448_PrivateKey`, or `create_private_key("ECDH"|"X25519"|"Curve25519"|"X448")` | `DH_PrivateKey`, `create_private_key("DH")` |

The three OpenSSL markers `EVP_PKEY_EC`, `"EC"` and `NID_X9_62_prime256v1` mark a curve/key type, not a use. On their
own they mean bare key generation, which every other language leaves unclassified. Use them as a per-function gate
for the derive, and as the `Curve` source.

## False-positive traps (all libraries)

- **ECDSA / EdDSA** use the same curve calls (`EVP_EC_gen("P-256")`, `EC_KEY_new_by_curve_name`,
  `EC_Group::from_name`, `MBEDTLS_ECP_DP_SECP256R1`, `PSA_ECC_FAMILY_SECP_R1`, `ASN1::secp256r1()`) and the same key types.
  - ECDSA symbols: `ECDSA_do_sign`, `ECDSA_sign`, `ECDSA_verify`, `ECDSA_SIG_*`, `EVP_DigestSign*` with an EC key,
    `CryptoPP::ECDSA<...>`, `ECDSA_RFC6979`, `ECNR`, `ECGDSA`, `Botan::ECDSA_PrivateKey`, `mbedtls_ecdsa_*`,
    `PSA_ALG_ECDSA(...)`, `PSA_ALG_DETERMINISTIC_ECDSA(...)` -> DigitalSignature `"Elliptic Curve"`.
  - EdDSA symbols: `EVP_PKEY_ED25519`/`ED448`, `"ED25519"`, `crypto_sign_*`, `CryptoPP::ed25519*`,
    `Botan::Ed25519_PrivateKey`, `PSA_ALG_PURE_EDDSA` / `PSA_ALG_ED25519PH` -> `"Edwards-curve"`.
- **Bare EC key generation / loading / PEM I/O** is not EC encryption.
- **Substrings.**
  - `DH` is inside `ECDH`, so match whole tokens: `CryptoPP::DH` and `mbedtls_dhm_*` are FFDH.
  - `crypto_secretbox_*` contains "box" but is symmetric.
  - `ECDHE` in a cipher-suite string.
  - `EC` appears inside `EVP_PKEY_CTX_set_ec_param_enc`, `EC_POINT_*` and `OPENSSL_EC_NAMED_CURVE`, none of which are uses.
  - `X25519` is inside the hybrid `X25519MLKEM768` and BoringSSL `EVP_hpke_xwing`; these belong to Hybrid-ML-KEM, not EC.
- **TLS configuration strings/enums**: `SSL_CTX_set_cipher_list("ECDHE-...")`, `SSL_CTX_set1_groups_list("X25519:P-256")`,
  `SSL_set1_curves_list`, `SSL_CTX_set_ecdh_auto` (a no-op macro in 3.x), `mbedtls_ssl_conf_groups(MBEDTLS_SSL_IANA_TLS_GROUP_*)`,
  `Botan::TLS::Group_Params::X25519`. These go to the TLS configs' `TlsCipherList` / `TlsGroups`, not to EC.
- **Group arithmetic with no scheme**: `EC_POINT_mul`, `ECP::Multiply`, `crypto_scalarmult_ed25519*`,
  `crypto_scalarmult_ristretto255*`, `crypto_core_ed25519_*`, `gcry_mpi_ec_*`, `ecc_point_mul`. libsodium's
  `crypto_scalarmult` (X25519) is the exception: the PyNaCl config labels it EC.
- **SM2** (`EVP_PKEY_SM2`, `"SM2"`, Botan `"SM2_Enc"`) is EC-based encryption/signature with no LIM label. Decide
  explicitly; the samples treat it as not EC.
- **Ed25519 -> X25519 conversion** (`crypto_sign_ed25519_pk_to_curve25519`) prepares an X25519 key. The box/scalarmult
  call that follows is the usage, so do not double-count the conversion.

## Suggested detection rules (sketch, not a config)

These suggestions follow the AES research. No existing `Cpp.*.json` uses `Methods`/`MethodsWithArguments`, so C++ first
needs call and argument matching. Use any include under the library directory as the import gate, not the exact
declaring header (`openssl/evp.h` arrives through `openssl/ssl.h`, everything through `sodium.h`). Suggested framework
split, mirroring other languages so enhancers can target them:
"ECDH Key Exchange C++", "XDH Key Exchange C++", "EC Cryptography C++" (ECIES/HPKE).

- **OpenSSL / BoringSSL**
  - `Methods`, each EC with no gate:
    - `ECDH_compute_key`, `ECDH_compute_key_fips`, `ECDH_KDF_X9_62`;
    - `EVP_PKEY_CTX_set_ecdh_cofactor_mode`, `EVP_PKEY_CTX_set_ecdh_kdf_type`, `EVP_PKEY_CTX_set_ecdh_kdf_md`,
      `EVP_PKEY_CTX_set_ecdh_kdf_outlen`, `EVP_PKEY_CTX_set0_ecdh_kdf_ukm`;
    - `OSSL_HPKE_CTX_new`, `OSSL_HPKE_keygen`, `OSSL_HPKE_str2suite`;
    - BoringSSL `X25519`, `X25519_keypair`, `X25519_public_from_private`, `EVP_hpke_x25519_hkdf_sha256`,
      `EVP_hpke_p256_hkdf_sha256`, `EVP_hpke_p384_hkdf_sha384`, `EVP_pkey_x25519`.
    - Identifier references (no call) are needed for `ECDH_compute_key` as a function-pointer value and for macros in
      aggregate initializers: `OSSL_HPKE_KEM_ID_{P256,P384,P521,X25519,X448}`, `OSSL_HPKE_SUITE_DEFAULT`,
      `EVP_PKEY_ECDH_KDF_X9_63`, `EC_FLAG_COFACTOR_ECDH`, `OSSL_EXCHANGE_PARAM_EC_ECDH_COFACTOR_MODE`,
      `OSSL_KEM_PARAM_OPERATION_DHKEM`.
  - `MethodsWithArguments` Regexp:
    - arg 1 of `EVP_PKEY_CTX_new_id` / `EVP_PKEY_new_raw_private_key` / `EVP_PKEY_new_raw_public_key`:
      `^(?:EVP_PKEY_|NID_)(X25519|X448)$`;
    - arg 2 of `EVP_PKEY_CTX_new_from_name`, `EVP_PKEY_new_raw_*_key_ex` and `EVP_KEYEXCH_fetch`, and arg 3 of
      `EVP_PKEY_Q_keygen`: `(?i)^(X25519|X448|1\.3\.101\.11[01])$`;
    - arg 2 of `EVP_KEYEXCH_fetch`: `(?i)^(ECDH)$`;
    - arg 2 of `EVP_PKEY_CTX_set_kem_op`: `^(?:OSSL_KEM_PARAM_OPERATION_)?(DHKEM)$` (string `"DHKEM"`).
  - **Gated rule for P-curve ECDH.** The candidate is `EVP_PKEY_derive` (or `_init`). Keep it only when the same function
    also has an EC marker from the table above. If the engine cannot gate on co-occurrence, the closest approximation
    is to match `EVP_EC_gen` / `EVP_PKEY_Q_keygen "EC"` / `EVP_PKEY_CTX_new_id EVP_PKEY_EC` /
    `EVP_PKEY_CTX_new_from_name "EC"` **only in functions that call `EVP_PKEY_derive*`**. Do not match them alone:
    that would classify bare key generation and ECDSA, against the Java/Node rule.
  - `Curve` enhancer (per-function, like `Java.EcCurveEnhancer.json` / `Node.KeyExchangeCurveEnhancer.json`):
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
  could also carry `CryptoFunction=Encrypt/Decrypt`.
- **Crypto++** type-reference rules (Import gate `cryptopp/*` or `crypto++/*`; namespaces may be dropped by `using namespace`):
  - `ECDH`, `ECMQV`, `ECHMQV`, `ECFHMQV`, `ECHMQV160|256|384|512`, `ECFHMQV160|256|384|512`, `ECIES`, `ECIES_P1363` as
    template names in a qualified type (`X<...>::Domain|Encryptor|Decryptor|PrivateKey|PublicKey`);
  - `x25519` as a type (`Curve=X25519`).
  - `Curve` enhancer: `ASN1::(\w+)\(\)` in the constructor argument or in `Initialize(...)`.
  - Needs type-reference matching that sees through `using` aliases (`EciesSha256::Decryptor`).
- **Botan** (Import gate `botan/*`):
  - `Methods` (constructor = class name):
    - `Botan::ECDH_PrivateKey`, `Botan::ECDH_PublicKey`;
    - `Botan::X25519_PrivateKey`, `Botan::X25519_PublicKey`, `Botan::Curve25519_PrivateKey`, `Botan::Curve25519_PublicKey`
      (`Curve=X25519`);
    - `Botan::X448_PrivateKey`, `Botan::X448_PublicKey` (`Curve=X448`);
    - `Botan::ECIES_Encryptor`, `Botan::ECIES_Decryptor`, `Botan::ECIES_System_Params`;
    - FFI `botan_privkey_create_ecdh`, `botan_privkey_load_x25519`, `botan_pubkey_load_x25519`,
      `botan_privkey_load_x448`, `botan_pubkey_load_x448`, `botan_privkey_load_ecdh`, `botan_pubkey_load_ecdh`,
      `botan_pubkey_load_ecdh_sec1`.
  - Also match the type as a template argument (`std::make_unique<Botan::ECDH_PrivateKey>`).
  - `MethodsWithArguments`:
    - arg 1 of `Botan::create_private_key` and arg 2 of `botan_privkey_create` / `botan_ec_privkey_create`:
      `^(ECDH|X25519|Curve25519|X448)$` (case-sensitive);
    - HPKE identifier `Botan::HPKE::KEM_Code::DHKEM_(P256|P384|P521|X25519|X448)` (or `KEM_Code::` /
      `KEM_Id::` after `using`) anywhere in `botan/hpke` code.
  - `Curve` enhancer: arg 1 of `Botan::EC_Group::from_name`, of the `Botan::EC_Group` constructor and of
    `botan_ec_group_from_name`; arg 3 of `create_private_key`; arg 3 of `botan_privkey_create`. Map Botan
    `brainpool(\d+)r1` -> `brainpoolP$1r1`.
- **Mbed TLS**:
  - `Methods`: every `mbedtls_ecdh_*` function listed above (Import `mbedtls/ecdh`).
  - `MethodsWithArguments`, an identifier-argument regex like Kotlin's `^(?:KeyProperties\.)?KEY_ALGORITHM_(AES)$`:
    `^PSA_ALG_(ECDH)$` on arg 1 of `psa_raw_key_agreement`, arg 4 of `psa_key_agreement` and arg 2 of
    `psa_set_key_algorithm`; `PSA_ALG_KEY_AGREEMENT\(\s*(PSA_ALG_ECDH)\b` on arg 2 of `psa_set_key_algorithm` /
    `psa_key_derivation_setup`; `^(MBEDTLS_PK_ECKEY_DH)$` on arg 1 of `mbedtls_pk_info_from_type`.
  - `Curve` enhancer:
    - `RegexpToValue` on arg 2 of `mbedtls_ecdh_setup` / `mbedtls_ecp_group_load` and arg 1 of `mbedtls_ecp_gen_key`:
      `MBEDTLS_ECP_DP_SECP(\d+)R1` -> `P-$1`, `_SECP256K1` -> `secp256k1`, `_BP(\d+)R1` -> `brainpoolP$1r1`,
      `_CURVE25519` -> `X25519`, `_CURVE448` -> `X448`;
    - PSA: `PSA_ECC_FAMILY_MONTGOMERY` in `psa_set_key_type` plus `psa_set_key_bits` 255/448 -> X25519/X448. Other
      families need the bits too; capture `KeyLength` from arg 2 of `psa_set_key_bits` and let the deriver work from it.
  - Import gate `mbedtls/*` or `psa/*`.

## Compile-check status

Each sample was checked with `c++ -std=c++20 -fsyntax-only -Wall` (Apple clang 17). Nothing was linked or run, and the
`CMakeLists.txt` files were not exercised.
- Local Homebrew OpenSSL 3.5.2 headers, clean: `openssl/ec_evp_xdh.cpp`, `ec_evp_ecdh.cpp`, `ec_hpke.cpp`,
  `ec_lowlevel_deprecated.cpp` (built with `OPENSSL_SUPPRESS_DEPRECATED`), `not_ec.cpp`.
- Upstream headers downloaded into a scratch directory (not installed) by the earlier AES/ChaCha research. These
  samples are compile-checked against real headers, not against an installed package:
  - `openssl/ec_boringssl.cpp`: BoringSSL `main` `include/`. Clean.
  - `libsodium/*`: libsodium 1.0.23 `include/` with a generated `version.h`. No errors; `-Wunused-result` warnings
    because the samples ignore `crypto_box_*` return values.
  - `cryptopp/*`: Crypto++ 8.9.0 source tree. Clean.
  - `botan/ec_botan3.cpp`, `ec_botan_ffi.cpp`, `not_ec.cpp`: Botan 3.14.1 headers with a stub `botan/build.h`. No
    errors; deprecation warnings for the intentionally deprecated `EC_Group(std::string_view)` and
    `botan_privkey_create_ecdh`.
  - `botan/ec_botan2_legacy.cpp`: Botan 2.19.5 headers, `-std=c++17`, stub `build.h` plus `-D` stubs for the RNG
    build constants. Clean.
  - `mbedtls/ec_mbedtls_legacy.cpp`, `not_ec.cpp`: Mbed TLS 3.6.8 `include/`. Clean.
  - `mbedtls/ec_mbedtls_psa.cpp`: Mbed TLS 3.6.8 and TF-PSA-Crypto 1.3.0 (`include/` + `drivers/builtin/include/`).
    Clean; the `psa_key_agreement` branch compiles only on TF-PSA-Crypto.
- Not sampled (checked against headers only): wolfSSL, Windows CNG, Apple Security, libgcrypt, Nettle (see above).
  `BCRYPT_ECDH_ALGORITHM` / `BCRYPT_ECC_CURVE_25519` come from Microsoft docs only.

## Sources

- OpenSSL: local `/opt/homebrew/opt/openssl@3/include/openssl/{evp,ec,ecdh,hpke,core_names,obj_mac,ecdsa}.h` (3.5.2);
  https://github.com/openssl/openssl/blob/openssl-3.5.2/crypto/hpke/hpke_util.c (suite string table),
  https://github.com/openssl/openssl/blob/openssl-3.5.2/crypto/evp/ec_support.c (curve name lookup, case rules),
  https://github.com/openssl/openssl/blob/openssl-4.1.1/providers/implementations/include/prov/names.h
- BoringSSL `main`: https://github.com/google/boringssl/tree/main/include/openssl (`curve25519.h`, `ecdh.h`, `hpke.h`, `evp.h`, `ec.h`, `ec_key.h`)
- libsodium 1.0.23: https://github.com/jedisct1/libsodium/tree/1.0.23-RELEASE/src/libsodium/include/sodium
  (`crypto_box*.h`, `crypto_kx.h`, `crypto_scalarmult*.h`, `crypto_sign_ed25519.h`)
- Crypto++ 8.9.0: https://github.com/weidai11/cryptopp/tree/CRYPTOPP_8_9_0 (`eccrypto.h`, `xed25519.h`, `oids.h`, `dh.h`)
- Botan 3.14.1: https://github.com/randombit/botan/tree/3.14.1 (`src/lib/pubkey/{ecdh,x25519,x448,ecies,hpke,ec_group}`,
  `src/lib/pubkey/pk_algs.cpp`, `src/lib/pubkey/ec_group/ec_named.cpp`, `src/lib/ffi/ffi.h`); Botan 2.19.5:
  https://github.com/randombit/botan/tree/2.19.5 (`src/lib/pubkey/curve25519/curve25519.h`)
- Mbed TLS 3.6.8: https://github.com/Mbed-TLS/mbedtls/tree/mbedtls-3.6.8 (`include/mbedtls/{ecdh,ecp,pk,ecdsa,ssl}.h`,
  `include/psa/{crypto,crypto_values}.h`); TF-PSA-Crypto 1.3.0: https://github.com/Mbed-TLS/TF-PSA-Crypto/tree/v1.3.0
- wolfSSL: https://github.com/wolfSSL/wolfssl/blob/master/wolfssl/wolfcrypt/{ecc,curve25519,curve448}.h (v5.9.6-stable)
- Windows CNG: mingw-w64 `bcrypt.h`; https://learn.microsoft.com/windows/win32/seccng/cng-algorithm-identifiers
- Apple: local macOS SDK `Security.framework/Headers/SecKey.h`
- libgcrypt 1.12.2 / Nettle 4.0: local `/opt/homebrew/include/gcrypt.h`, `/opt/homebrew/include/nettle/{curve25519,curve448}.h`
- LIM parity: `src/Lim.Common/Resources/FrameworkUsagesExtractors/{Java,Kotlin,Scala,Node,Rust,Python,Go,Dotnet}*{Ec,Ecdh,Xdh,ECIES,X25519,X448,PyNaCl,RingAgreement}*.json`,
  `src/Lim.Common/Resources/FrameworkUsagesEnhancers/*Curve*Enhancer.json`,
  `src/Lim.Common.DotNET/Utils/Frameworks/Crypto/{CryptoStrength,CryptoStrengthDeriver}.cs`
