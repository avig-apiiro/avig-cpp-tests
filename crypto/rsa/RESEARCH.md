# RSA in C++ - detection research for LIM `"algorithm": "RSA"`

## Summary

RSA (PKCS #1 / RFC 8017) is the integer-factorisation public-key system used for key transport (RSAES-OAEP,
RSAES-PKCS1-v1_5, raw/textbook RSA, RSA-KEM/RSASVE) and signatures (RSASSA-PKCS1-v1_5, RSASSA-PSS, plus legacy X9.31 and
ISO 9796-2). LIM has one label, `"algorithm": "RSA"`, used by two framework types in every language
(`FrameworkUsagesExtractors/{Java,Kotlin,Scala,Go,Python,Rust,Node,Dotnet}.Rsa*.json`):
- `"Types": ["EncryptionAlgorithm"]` (`*RsaCryptographyAlgorithm.json`, `Rust.Rsa.json`): key generation, key
  loading/import (`KeyFactory.getInstance("RSA")`), encryption, decryption, raw RSA.
- `"Types": ["DigitalSignature"]` (`*RsaSignature.json`, `*RsaDigitalSignature.json`): sign / verify.

The other properties are filled by enhancers (`FrameworkUsagesEnhancers/*Rsa*`), with these exact values:
- `CryptoFunction`: `keygen`, `encrypt`, `decrypt`, `sign`, `verify` (also `encapsulate`/`decapsulate` exist in the
  vocabulary, used here for OpenSSL RSASVE). Key loading has no CryptoFunction value.
- `KeyLength`: modulus bits as a decimal string (`Node.RsaKeyLengthEnhancer.json`: `^(\d+)$` on the bits argument).
- `Padding` (encryption): `PKCS1Padding`, `NoPadding`, `OAEPPadding` (hash unknown),
  `OAEPWith<H>AndMGF1Padding` with `<H>` in `MD5 SHA-1 SHA-224 SHA-256 SHA-384 SHA-512 SHA3-256 SHA3-384 SHA3-512`.
- `Padding` (signature): `PSS` or `PKCS1Padding`.
- `SignatureSpec`: `<H>withRSA` / `<H>withRSA/PSS` with `<H>` in `MD5 SHA1 SHA224 SHA256 SHA384 SHA512 SHA3-224 SHA3-256
  SHA3-384 SHA3-512`. `CryptoStrengthDeriver.WithRsaPssPadding` appends `/PSS` itself when `Padding=PSS` is captured apart
  from the spec, so a C++ config may capture hash and padding separately.
The sample headers use exactly these names; values that have no LIM equivalent yet are marked (X9.31, ISO 9796-2).

How C++ names RSA differs by library, and this is the main thing to get right:
- In the symbol: OpenSSL low-level `RSA_*`, `PEM_*RSA*`, `EVP_PKEY_CTX_set_rsa_*`, `EVP_RSA_gen`; BoringSSL
  `EVP_pkey_rsa()`; Mbed TLS `mbedtls_rsa_*`; Botan `Botan::RSA_PrivateKey`; Crypto++ `RSAES<...>`, `RSASS<...>`.
- Only in an argument to an algorithm-agnostic function: OpenSSL 3 EVP (`EVP_PKEY_CTX_new_id(EVP_PKEY_RSA)`,
  `EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL)`, `EVP_PKEY_Q_keygen(..., "RSA", bits)`, `EVP_SIGNATURE_fetch(...,
  "RSA-SHA256", ...)`), Botan (`create_private_key("RSA", ...)`, `PK_Signer(key, rng, "PSS(SHA-256)")`), Mbed TLS PK/PSA
  (`MBEDTLS_PK_RSA`, `PSA_KEY_TYPE_RSA_KEY_PAIR`, `PSA_ALG_RSA_OAEP(...)`), Windows CNG (`BCRYPT_RSA_ALGORITHM`,
  `BCRYPT_PAD_OAEP`).
- Modern OpenSSL code that uses only `EVP_PKEY_CTX_new(pkey)` + `EVP_PKEY_encrypt` / `EVP_DigestSign` with a key loaded
  by a generic loader never names RSA anywhere: it is undetectable statically, and the same calls are ECDSA/EdDSA/SM2.

## Libraries chosen

| Library | Version checked | Headers (as LIM sees them) | Why chosen |
|---|---|---|---|
| OpenSSL (+ BoringSSL, LibreSSL) | 3.5.2 local (Homebrew); BoringSSL `main` | `openssl/rsa`, `openssl/evp`, `openssl/pem`, `openssl/x509`, `openssl/core_names`, `openssl/params`, `openssl/param_build`, `openssl/decoder`, `openssl/ssl` | The default crypto library on every Linux distro and the most used crypto dependency in C/C++ on GitHub; BoringSSL ships in Chromium/gRPC/Envoy/Android. Most C++ RSA code is OpenSSL |
| Crypto++ | 8.9.0 | `cryptopp/rsa`, `cryptopp/oaep`, `cryptopp/pssr`, `cryptopp/pkcspad`, `cryptopp/osrng`, `cryptopp/filters` | The most used native C++ crypto class library; packaged in Debian/Fedora/Homebrew/vcpkg/conan |
| Botan | 3.14.1 (current), 2.19.5 (legacy, EOL) | `botan/rsa`, `botan/pubkey`, `botan/pk_algs`, `botan/pk_options` (3.14+), `botan/ffi` | Second modern C++ crypto library, packaged everywhere; RSA padding is string-driven |
| Mbed TLS (+ TF-PSA-Crypto) | 3.6.8 LTS; 4.x via TF-PSA-Crypto 1.3.0 | `mbedtls/rsa` (3.x only), `mbedtls/pk`, `psa/crypto` | Dominant TLS/crypto library in embedded and IoT C/C++ (ESP-IDF, Zephyr, Arm) |
| Windows CNG + CryptoAPI | mingw-w64 `master` headers (match the Windows SDK names) | `bcrypt`, `ncrypt`, `wincrypt` | The OS RSA API for Windows-native C++ (no third-party dependency); very common in Windows desktop/agent code |

Considered, not sampled (identifiers verified against headers; candidates for a later pass):
- wolfSSL native (`wolfssl/wolfcrypt/rsa`): `wc_InitRsaKey[_ex]`, `wc_MakeRsaKey(&key, 2048, WC_RSA_EXPONENT, &rng)`
  (KeyLength arg 2), `wc_RsaPublicEncrypt`, `wc_RsaPublicEncrypt_ex(..., WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, ...)`,
  `wc_RsaPrivateDecrypt[_ex]`, `wc_RsaSSL_Sign`/`wc_RsaSSL_Verify` (PKCS#1 v1.5), `wc_RsaPSS_Sign[_ex]`/`wc_RsaPSS_Verify[_ex]`,
  `wc_RsaPrivateKeyDecode`, `wc_RsaPublicKeyDecode`; pads `WC_RSA_PKCSV15_PAD WC_RSA_OAEP_PAD WC_RSA_PSS_PAD WC_RSA_NO_PAD`.
  Its OpenSSL layer (`wolfssl/openssl/rsa`, `wolfssl/openssl/evp`) reuses the OpenSSL names below.
- Nettle 4 (`nettle/rsa`): `rsa_generate_keypair`, `rsa_encrypt`/`rsa_decrypt` (PKCS#1 v1.5), `rsa_oaep_sha256_encrypt`,
  `rsa_sha256_sign`/`rsa_sha256_verify`, `rsa_pss_sha256_sign_digest_tr`, `rsa_keypair_from_der` - all `rsa_*` prefix.
- libgcrypt 1.12 (`gcrypt`): RSA is named only inside S-expression strings, e.g. `gcry_sexp_build(&p, NULL,
  "(genkey (rsa (nbits 4:2048)))")`, `"(data (flags oaep) (hash-algo sha256) (value %b))"`, `"(data (flags pss) ...)"`,
  then generic `gcry_pk_genkey/encrypt/sign`; plus `GCRY_PK_RSA` for `gcry_pk_algo_info`. Regex on the S-expression
  literal: `\(\s*(rsa)\s*\(`; padding from `(flags oaep|pss|pkcs1|raw)`.
- Apple Security framework (`Security/SecKey`, `Security/SecItem`): `kSecAttrKeyTypeRSA` (key type for
  `SecKeyCreateRandomKey`, KeyLength from `kSecAttrKeySizeInBits`), `kSecKeyAlgorithmRSAEncryption{PKCS1,Raw,OAEPSHA1..512,
  OAEPSHA*AESGCM}`, `kSecKeyAlgorithmRSASignature{Message,Digest}{PKCS1v15,PSS}SHA{1,224,256,384,512}`,
  `kSecKeyAlgorithmRSASignatureRaw`. Every constant names RSA, padding and hash. CommonCrypto has no public RSA.
- Poco::Crypto (`Poco/Crypto/RSAKey`, `Poco/Crypto/RSADigestEngine`): `Poco::Crypto::RSAKey(RSAKey::KL_2048, RSAKey::EXP_LARGE)`
  (KeyLength in the enum name), `RSADigestEngine(key, "SHA256")`, `CipherFactory::defaultFactory().createCipher(rsaKey,
  RSA_PADDING_PKCS1_OAEP)` (`RSA_PADDING_PKCS1 RSA_PADDING_PKCS1_OAEP RSA_PADDING_NONE`); wraps OpenSSL.
- Qt has no RSA primitive; `QSslKey(data, QSsl::Rsa, ...)` loads an RSA key for TLS (enum `QSsl::KeyAlgorithm::Rsa`).
- libsodium and liboqs have no RSA.

## Detection facts per library

Argument positions in this file and in the sample headers are 1-based (LIM enhancer `ArgumentIndex` is 0-based).

### OpenSSL (and BoringSSL / LibreSSL)

Samples: `openssl/rsa_evp_keygen.cpp`, `openssl/rsa_evp_encrypt.cpp`, `openssl/rsa_evp_sign.cpp`, `openssl/rsa_keyload.cpp`,
`openssl/rsa_lowlevel_deprecated.cpp`, `openssl/rsa_boringssl.cpp`, `openssl/not_rsa.cpp`.

Name rules verified at runtime against OpenSSL 3.5.2 (`EVP_PKEY_CTX_new_from_name`, `EVP_SIGNATURE_fetch`,
`EVP_ASYM_CIPHER_fetch`, `EVP_PKEY_Q_keygen`): provider names are case-insensitive (`"rsa"` works).
- Key type names (keymgmt): `RSA` `rsaEncryption` `1.2.840.113549.1.1.1` `2.5.8.1.1`; `RSA-PSS` `RSASSA-PSS` `rsassaPss`
  `1.2.840.113549.1.1.10` (a PSS-restricted RSA key).
- Signature names: `RSA` (padding from params) and the composite names `RSA-SHA1 RSA-SHA-1 sha1WithRSAEncryption`,
  `RSA-SHA224 RSA-SHA2-224 sha224WithRSAEncryption`, `RSA-SHA256 RSA-SHA2-256 sha256WithRSAEncryption`, same for 384/512,
  `RSA-SHA512-224 RSA-SHA2-512/224 sha512-224WithRSAEncryption`, `RSA-SHA512-256 ...`, `RSA-SHA3-224..512
  id-rsassa-pkcs1-v1_5-with-sha3-*`, `RSA-RIPEMD160 ripemd160WithRSA`, `RSA-SM3 sm3WithRSAEncryption`
  (`openssl list -signature-algorithms`). Composite names are always PKCS#1 v1.5. `EVP_SIGNATURE_fetch("RSA-PSS")` and
  `EVP_ASYM_CIPHER_fetch("RSA-PSS")` FAIL: PSS is a padding mode of the `RSA` signature, `RSA-PSS` is only a key type.
- Asymmetric cipher name: `RSA` (aliases as keymgmt). KEM name: `RSA`, operation `"RSASVE"` (`OSSL_KEM_PARAM_OPERATION_RSASVE`).

1. Key generation (all `EncryptionAlgorithm`, `CryptoFunction=keygen`):
   - `EVP_RSA_gen(bits)` (`openssl/rsa`; a macro for `EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)bits)` in OpenSSL 3, a
     real function in BoringSSL). KeyLength = arg 1.
   - `EVP_PKEY_Q_keygen(libctx, propq, type, ...)` (`openssl/evp`): RSA iff arg 3 is an RSA key-type name; then the
     variadic arg 4 is `size_t` bits. For `"EC"` the variadic is a curve name string, for `"X25519"` there is none.
   - `EVP_PKEY_CTX_new_id(id, engine)`: RSA iff arg 1 is `EVP_PKEY_RSA`, `EVP_PKEY_RSA2`, `EVP_PKEY_RSA_PSS`
     (or `NID_rsaEncryption` / `NID_rsassaPss`). Followed by `EVP_PKEY_keygen_init` + `EVP_PKEY_keygen`/`EVP_PKEY_generate`.
   - `EVP_PKEY_CTX_new_from_name(libctx, name, propq)`: RSA iff arg 2 is an RSA key-type name.
   - KeyLength: `EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits)` arg 2 (`openssl/rsa`; a function in 3.x, a macro over
     `EVP_PKEY_CTX_ctrl(ctx, EVP_PKEY_RSA, EVP_PKEY_OP_KEYGEN, EVP_PKEY_CTRL_RSA_KEYGEN_BITS, bits, NULL)` in 1.1.1 - same
     source text either way); `OSSL_PARAM_construct_size_t(OSSL_PKEY_PARAM_RSA_BITS, &bits)` (macro value is just `"bits"`,
     which EC/DH also use - match the macro name, not the string); `EVP_PKEY_CTX_ctrl_str(ctx, "rsa_keygen_bits", "2048")`
     (value is a string). Other RSA-only setters: `EVP_PKEY_CTX_set1_rsa_keygen_pubexp`, `EVP_PKEY_CTX_set_rsa_keygen_primes`,
     `EVP_PKEY_CTX_set_rsa_pss_keygen_md[_name]`, `EVP_PKEY_CTX_set_rsa_pss_keygen_mgf1_md[_name]`, `..._saltlen`.
   - Low level (deprecated 3.0): `RSA_generate_key_ex(rsa, bits, e, cb)` arg 2, `RSA_generate_multi_prime_key(rsa, bits,
     primes, e, cb)` arg 2, `RSA_generate_key(bits, e, cb, arg)` arg 1 (deprecated since 0.9.8), `RSA_X931_generate_key_ex`.
   - BoringSSL: `RSA_generate_key_fips(rsa, bits, cb)` arg 2, `EVP_PKEY_generate_from_alg(EVP_pkey_rsa())` (fixed 2048).
2. Encryption / decryption (`EncryptionAlgorithm`):
   - EVP: `EVP_PKEY_encrypt[_init[_ex]]` / `EVP_PKEY_decrypt[...]` are generic (also SM2). RSA is named by
     `EVP_PKEY_CTX_set_rsa_padding(ctx, pad)` arg 2, `EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256())`,
     `EVP_PKEY_CTX_set_rsa_oaep_md_name(ctx, "SHA256", NULL)`, `EVP_PKEY_CTX_set_rsa_mgf1_md[_name]`,
     `EVP_PKEY_CTX_set0_rsa_oaep_label`, `OSSL_PARAM` `OSSL_ASYM_CIPHER_PARAM_PAD_MODE` = `OSSL_PKEY_RSA_PAD_MODE_OAEP`
     (`"oaep"`), `_PKCSV15` (`"pkcs1"`), `_NONE` (`"none"`), `_X931` (`"x931"`), `_PSS` (`"pss"`) - the pad-mode values
     are RSA-only; `EVP_PKEY_CTX_ctrl_str(ctx, "rsa_padding_mode", "oaep")` and `"rsa_oaep_md"`; `EVP_ASYM_CIPHER_fetch(...,
     "RSA", ...)` arg 2.
   - Padding constants (`openssl/rsa`): `RSA_PKCS1_PADDING` (1) -> `PKCS1Padding`, `RSA_NO_PADDING` (3) -> `NoPadding`,
     `RSA_PKCS1_OAEP_PADDING` (4) -> OAEP, `RSA_X931_PADDING` (5), `RSA_PKCS1_PSS_PADDING` (6, signatures only),
     `RSA_PKCS1_WITH_TLS_PADDING` (7, internal TLS). OAEP hash: SHA-1 unless an `*_oaep_md*` call in the same function says
     otherwise; MGF1 hash defaults to the OAEP hash. Recommend `OAEPPadding` when only the padding call is present (other
     languages do the same) and `OAEPWith<H>AndMGF1Padding` when the md call is present.
   - CryptoFunction: `encrypt` vs `decrypt` from `EVP_PKEY_encrypt*` vs `EVP_PKEY_decrypt*` in the same function. A
     padding setter alone is ambiguous only for `RSA_PKCS1_PADDING` / `RSA_NO_PADDING` (OAEP is always encryption, PSS
     always signature).
   - Low level (deprecated 3.0, current in BoringSSL/LibreSSL): `RSA_public_encrypt` / `RSA_private_decrypt` (padding arg 5),
     `RSA_private_encrypt` / `RSA_public_decrypt` (raw-sign / raw-verify, padding arg 5), `RSA_padding_add_PKCS1_OAEP[_mgf1]`,
     `RSA_padding_check_PKCS1_OAEP[_mgf1]`, `RSA_padding_add_PKCS1_type_2`, `RSA_padding_add_none`. In the low-level API
     OAEP is always SHA-1 (`OAEPWithSHA-1AndMGF1Padding`) unless `RSA_padding_add_PKCS1_OAEP_mgf1` passes a digest (arg 7).
   - BoringSSL: `RSA_encrypt(rsa, &out_len, out, max_out, in, in_len, padding)` / `RSA_decrypt` (padding arg 7).
   - KEM: `EVP_KEM_fetch(NULL, "RSA", NULL)` + `EVP_PKEY_CTX_set_kem_op(ctx, "RSASVE")` -> `CryptoFunction=encapsulate`.
   - `EVP_SealInit` / `EVP_OpenInit` wrap a session key with whatever EVP_PKEY is passed: not an RSA signal.
3. Signatures (`DigitalSignature`):
   - `EVP_DigestSign*` / `EVP_DigestVerify*` / `EVP_PKEY_sign*` / `EVP_PKEY_verify*` are generic. RSA is named by
     `EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING | RSA_PKCS1_PADDING | RSA_X931_PADDING)`,
     `EVP_PKEY_CTX_set_rsa_pss_saltlen`, `EVP_PKEY_CTX_set_rsa_mgf1_md[_name]`, `OSSL_SIGNATURE_PARAM_PAD_MODE` =
     `OSSL_PKEY_RSA_PAD_MODE_PSS`, `EVP_PKEY_CTX_ctrl_str(ctx, "rsa_padding_mode", "pss")`, or `EVP_SIGNATURE_fetch(libctx,
     name, propq)` arg 2 with `RSA` or a composite name (used with `EVP_PKEY_sign_message_init` /
     `EVP_PKEY_verify_message_init`, OpenSSL 3.4+, or `EVP_PKEY_sign_init_ex2`).
   - Hash for `SignatureSpec`: arg 3 of `EVP_DigestSignInit` / `EVP_DigestVerifyInit` (`EVP_sha256()`), arg 3 of
     `EVP_DigestSignInit_ex` / `EVP_DigestVerifyInit_ex` (string `"SHA256"`, case-insensitive), `EVP_PKEY_CTX_set_signature_md`
     arg 2, or the composite name. Only use these when an RSA signal is in the same function.
   - Low level: `RSA_sign(type, m, m_len, sigret, siglen, rsa)` / `RSA_verify(...)` - hash NID in arg 1 (`NID_sha256` ->
     `SHA256withRSA`), always PKCS#1 v1.5; `RSA_padding_add_PKCS1_PSS[_mgf1](rsa, EM, mHash, Hash, [mgf1Hash,] sLen)` (hash
     arg 4), `RSA_verify_PKCS1_PSS[_mgf1](rsa, mHash, Hash, ...)` (hash arg 3), `RSA_sign_ASN1_OCTET_STRING`,
     `RSA_padding_add_X931`. BoringSSL: `RSA_sign_pss_mgf1(rsa, &out_len, out, max_out, digest, digest_len, md, mgf1_md,
     salt_len)` (md arg 7), `RSA_verify_pss_mgf1(rsa, digest, digest_len, md, ...)` (md arg 4), `RSA_sign_raw`,
     `RSA_verify_raw`, `EVP_pkey_rsa_pss_sha256|384|512()` (PSS-restricted key algs).
4. Key loading (`EncryptionAlgorithm`, no CryptoFunction):
   - Name in the symbol (all deprecated in 3.0): `PEM_read[_bio]_RSAPrivateKey`, `PEM_read[_bio]_RSAPublicKey` (PKCS#1),
     `PEM_read[_bio]_RSA_PUBKEY` (SPKI), the `PEM_write[_bio]_*` counterparts, `d2i_RSAPrivateKey[_bio|_fp]`,
     `d2i_RSAPublicKey[_bio|_fp]`, `d2i_RSA_PUBKEY[_bio|_fp]`, `i2d_*` counterparts, `RSAPrivateKey_dup`,
     `RSAPublicKey_dup`, `EVP_PKEY_get0_RSA`, `EVP_PKEY_get1_RSA`, `EVP_PKEY_set1_RSA`, `EVP_PKEY_assign_RSA` (macro over
     `EVP_PKEY_assign(pkey, EVP_PKEY_RSA, rsa)`), `RSA_new` + `RSA_set0_key/_factors/_crt_params`,
     `SSL_CTX_use_RSAPrivateKey[_file|_ASN1]`, `SSL_use_RSAPrivateKey[_file|_ASN1]`.
   - Name in an argument: `OSSL_DECODER_CTX_new_for_pkey(&pkey, input_type, input_struct, keytype, selection, libctx,
     propq)` arg 4; `d2i_PrivateKey(type, ...)` / `d2i_PublicKey(type, ...)` arg 1; `EVP_PKEY_assign(pkey, type, key)` arg 2;
     `EVP_PKEY_CTX_new_from_name(.., "RSA", ..)` + `EVP_PKEY_fromdata`; `OSSL_PARAM_BLD_push_BN(bld,
     OSSL_PKEY_PARAM_RSA_N|_E|_D|_FACTOR1..., bn)` (macro names RSA, values `"n"`, `"e"` ...).
   - BoringSSL: `RSA_new_public_key`, `RSA_new_private_key[_no_crt|_no_e|_large_e]`, `RSA_parse_public_key`,
     `RSA_parse_private_key`, `RSA_public_key_from_bytes`, `RSA_private_key_from_bytes`, `RSA_marshal_*`, `*_to_bytes`,
     `EVP_PKEY_from_rsa_public_key(EVP_pkey_rsa(), ...)`, `EVP_PKEY_from_rsa_private_key`, and `EVP_pkey_rsa()` inside the
     allow-list array of `EVP_PKEY_from_subject_public_key_info` / `EVP_PKEY_from_private_key_info`.
5. C++ shapes covered by the samples: `std::unique_ptr<EVP_PKEY_CTX, Deleter>`, `std::unique_ptr<EVP_PKEY,
   decltype(&EVP_PKEY_free)>`, `std::unique_ptr<RSA, decltype(&RSA_free)>`, `bssl::UniquePtr<RSA>`, `auto`, `#define`
   for the type name and bits, `constexpr const char*` type name, function pointers `&EVP_PKEY_CTX_set_rsa_padding` /
   `&RSA_verify` without a call, `const_cast<char*>(OSSL_PKEY_RSA_PAD_MODE_OAEP)` inside an `OSSL_PARAM` array.
6. Deprecated vs current: every `RSA_*` function and every `RSA*`-typed PEM/d2i/EVP_PKEY accessor is
   `OSSL_DEPRECATEDIN_3_0` (still compiled by default; code often defines `OPENSSL_API_COMPAT` or
   `OPENSSL_SUPPRESS_DEPRECATED`). They are NOT deprecated in BoringSSL/LibreSSL. Current OpenSSL 3 code uses the EVP shapes
   in 1-4. `EVP_PKEY_CTX_set_rsa_*` became real functions in 3.0 (macros in 1.1.1). `RSA_generate_key` is deprecated
   since 0.9.8.

### Crypto++

Samples: `cryptopp/rsa_cryptopp_encrypt.cpp`, `cryptopp/rsa_cryptopp_sign.cpp`, `cryptopp/not_rsa.cpp`.

No free function names RSA; every signal is a type in namespace `CryptoPP` (often written without the namespace after
`using namespace CryptoPP;`). Header `cryptopp/rsa` (also reachable as `crypto++/rsa` on some distros).
- Key types: `CryptoPP::RSA` (struct, `StaticAlgorithmName()` = `"RSA"`), `CryptoPP::RSA::PrivateKey` (=
  `InvertibleRSAFunction`), `CryptoPP::RSA::PublicKey` (= `RSAFunction`), `CryptoPP::RSA_ISO`,
  `CryptoPP::InvertibleRSAFunction_ISO`, `CryptoPP::RSAFunction_ISO`.
  - keygen: `GenerateRandomWithKeySize(rng, bits)` (arg 2) or `Initialize(rng, bits[, e])` (arg 2) on
    `RSA::PrivateKey` / `InvertibleRSAFunction` (also `signer.AccessKey().GenerateRandomWithKeySize(...)`).
  - load: `Load`, `BERDecode`, `BERDecodePublicKey`, `BERDecodePrivateKey`, `Initialize(n, e)` on those types.
  - raw RSA: `RSAFunction::ApplyFunction(x)` (encrypt/verify direction) and `InvertibleRSAFunction::CalculateInverse(rng, x)`
    -> `Padding=NoPadding`.
- Encryption: `CryptoPP::RSAES<STANDARD>::Encryptor` / `::Decryptor` with STANDARD = `OAEP<H>` / `OAEP<H, MGF>` or
  `PKCS1v15`; typedefs `RSAES_OAEP_SHA_Encryptor/Decryptor` (SHA-1), `RSAES_OAEP_SHA256_Encryptor/Decryptor` (8.x),
  `RSAES_PKCS1v15_Encryptor/Decryptor`. Padding: `OAEP<SHA1>` -> `OAEPWithSHA-1AndMGF1Padding`, `OAEP<SHA256>` ->
  `OAEPWithSHA-256AndMGF1Padding`, `PKCS1v15` -> `PKCS1Padding`. CryptoFunction from `Encryptor` vs `Decryptor`.
- Signatures: `CryptoPP::RSASS<STANDARD, H>::Signer` / `::Verifier` with STANDARD = `PKCS1v15` (-> `PKCS1Padding`),
  `PSS` or `PSSR` (-> `PSS`; PSSR = PSS with message recovery); `H` = `SHA1`, `SHA224`, `SHA256`, `SHA384`, `SHA512`,
  `SHA3_256` ..., `Weak1::MD5`. Typedefs/classes `RSASSA_PKCS1v15_SHA_Signer/Verifier` (SHA-1),
  `RSASSA_PKCS1v15_SHA256_Signer/Verifier`, and in namespace `CryptoPP::Weak` (only with
  `CRYPTOPP_ENABLE_NAMESPACE_WEAK`): `RSASSA_PKCS1v15_MD2_*`, `RSASSA_PKCS1v15_MD5_*`. `RSASS_ISO<H>::Signer/Verifier` is
  ISO 9796-2 (P1363 EMSA2) over RSA. SignatureSpec from H, e.g. `RSASS<PSS, SHA256>` -> `SHA256withRSA/PSS`.
- Plumbing that is NOT a signal: `PK_EncryptorFilter`, `PK_DecryptorFilter`, `SignerFilter`, `SignatureVerificationFilter`,
  `PK_Encryptor`, `PK_Signer`, `AutoSeededRandomPool`, `StringSource`, `Integer`.
- C++ shapes: nested template types `RSAES<OAEP<SHA256>>::Encryptor`, `RSASS<PSS, SHA512>::Signer`, using-alias
  (`using OaepSha512Encryptor = RSAES<OAEP<SHA512>>::Encryptor;`), `std::make_unique<RSAES_OAEP_SHA_Encryptor>(pub)` held
  as `std::unique_ptr<PK_Encryptor>`, `auto`, `using namespace CryptoPP;`.
- Traps: `OAEP<>`, `PKCS1v15`, `PSS`, `PSSR` are shared with `RabinES/RabinSS` (`cryptopp/rabin`), `RWSS` (Rabin-Williams,
  `cryptopp/rw`) and `LUCES/LUCSS` (`cryptopp/luc`), so never match the padding type alone. `PKCS5_PBKDF2_HMAC` is a KDF.

### Botan

Samples: `botan/rsa_botan3.cpp`, `botan/rsa_botan_ffi.cpp`, `botan/rsa_botan2_legacy.cpp`, `botan/not_rsa.cpp`.

- Named by symbol: `Botan::RSA_PrivateKey` (`botan/rsa`; ctors `(rng, bits[, exp=65537])` -> keygen KeyLength ctor arg 2;
  `(alg_id, key_bits)` and `(p, q, e, d, n)` -> key load), `Botan::RSA_PublicKey` (`(n, e)`, `(alg_id, key_bits)` ->
  key load), also as `dynamic_cast<const Botan::RSA_PrivateKey*>` / template arguments.
- Named by string (exact, case-sensitive):
  - `Botan::create_private_key(alg_name, rng, params = "", provider = "")` (`botan/pk_algs`): `"RSA"` -> keygen;
    KeyLength = arg 3 as a decimal string, default 3072 when empty or omitted (pk_algs.cpp `modulus_bits =
    params.empty() ? 3072 : to_u32bit(params)`).
  - Operation classes (`botan/pubkey`) are generic: `PK_Encryptor_EME(key, rng, padding)`, `PK_Decryptor_EME(key, rng,
    padding)`, `PK_Signer(key, rng, padding[, format, provider])`, `PK_Verifier(key, padding[, format, provider])`.
    Padding grammar (Botan 3.14.1 `pk_options_impl.cpp`; Botan 2.19.5 `eme.cpp`/`emsa.cpp`):
    - encryption: `OAEP(<hash>)`, `OAEP(<hash>,MGF1,<label>)`, `OAEP(<hash>,MGF1(<mgf_hash>)[,<label>])`, aliases
      `EME-OAEP(...)`, `EME1(...)`; `PKCS1v15` / `EME-PKCS1-v1_5`; `Raw`. ElGamal accepts the same strings, so they mean
      RSA only when the key is not known to be ElGamal (ElGamal is very rare; report RSA).
    - signature (all RSA-only): `PSS(<hash>)`, `PSS(<hash>,MGF1,<salt>)`, `PSS_Raw(<hash>)`, aliases `PSSR`, `EMSA-PSS`,
      `PSS-MGF1`, `EMSA4`, `PSSR_Raw`; `PKCS1v15(<hash>)`, `PKCS1v15(Raw[,<hash>])`, aliases `EMSA_PKCS1`,
      `EMSA-PKCS1-v1_5`, `EMSA3`; `X9.31(<hash>)` aliases `EMSA_X931`, `EMSA2`; `ISO_9796_DS2(<hash>[,imp|exp[,<salt>]])`,
      `ISO_9796_DS3(<hash>[,imp|exp])`; `Raw` / `Raw(<hash>)` (ambiguous: also ECDSA raw).
    - NOT RSA: `EMSA1(<hash>)` and a bare `<hash>` (`"SHA-256"`) are DSA/ECDSA/SM2; `""` is Ed25519/ML-DSA default.
    Hash names are Botan's (`SHA-1`, `SHA-256`, `SHA-384`, `SHA-512`, `SHA-3(256)`), map to LIM `SHA256` etc.
  - 3.14 options builder (`botan/pk_options`): `PK_Signature_Options().with_padding("PSS"|"PKCS1v15"|"X9.31"|
    "ISO_9796_DS2"|"ISO_9796_DS3"|"PSS_Raw"|"Raw").with_hash("SHA-256")` and
    `PK_Encryption_Options().with_padding("OAEP"|"PKCS1v15"|"Raw").with_hash("SHA-256")` passed to the same constructors.
    Padding and hash are in separate chained calls; `with_padding("PSS")` alone is RSA-only.
- FFI (`botan/ffi`): `botan_privkey_create_rsa(&key, rng, n_bits)` (KeyLength arg 3; deprecated in 3.x: "Use
  botan_privkey_create"), `botan_privkey_create(&key, "RSA", "3072", rng)` (arg 2 name, arg 3 bits string),
  `botan_privkey_load_rsa`, `botan_privkey_load_rsa_pkcs1`, `botan_pubkey_load_rsa`, `botan_pubkey_load_rsa_pkcs1` (FFI
  3.11), `botan_privkey_rsa_get_{p,q,d,n,e,privkey}` and `botan_pubkey_rsa_get_{n,e}` (deprecated: "Use
  botan_privkey_get_field", which is generic); `botan_pk_op_encrypt_create` / `botan_pk_op_decrypt_create` /
  `botan_pk_op_sign_create` / `botan_pk_op_verify_create` with the padding string at arg 3.
- Botan 2 vs 3: same class names and FFI; Botan 2 code mostly uses the alias strings (`EME1`, `EMSA4`, `EMSA3`,
  `EMSA_PKCS1`) - still accepted by 3.14 (marked `TODO(Botan4) Remove`). Botan 4 will drop the aliases.
- Generic loaders `Botan::PKCS8::load_key`, `Botan::X509::load_key`, `botan_privkey_load`: not signals.
  `key->algo_name() == "RSA"` is a type test.

### Mbed TLS / TF-PSA-Crypto

Samples: `mbedtls/rsa_mbedtls_legacy.cpp`, `mbedtls/rsa_mbedtls_pk.cpp`, `mbedtls/rsa_mbedtls_psa.cpp`,
`mbedtls/rsa_mbedtls4_pk.cpp`, `mbedtls/not_rsa.cpp`.

- Legacy RSA (`mbedtls/rsa`, public in 2.x/3.x, private in 4.x - `<mbedtls/rsa.h>` is not found with TF-PSA-Crypto 1.3.0
  include paths): every function is `mbedtls_rsa_*`.
  - keygen: `mbedtls_rsa_gen_key(ctx, f_rng, p_rng, nbits, exponent)` -> KeyLength arg 4.
  - padding in the name: `mbedtls_rsa_rsaes_oaep_encrypt/decrypt` (OAEP), `mbedtls_rsa_rsaes_pkcs1_v15_encrypt/decrypt`,
    `mbedtls_rsa_rsassa_pss_sign[_ext]/verify[_ext]`, `mbedtls_rsa_rsassa_pkcs1_v15_sign/verify`; raw:
    `mbedtls_rsa_public`, `mbedtls_rsa_private`.
  - padding in the context: `mbedtls_rsa_pkcs1_encrypt/decrypt/sign/verify` dispatch on
    `mbedtls_rsa_set_padding(ctx, MBEDTLS_RSA_PKCS_V15 | MBEDTLS_RSA_PKCS_V21, hash_id)` (V21 = OAEP/PSS; hash_id = OAEP/PSS
    hash); context default is V15. In Mbed TLS 2.x the padding was `mbedtls_rsa_init(&ctx, padding, hash_id)` args 2-3.
  - signature hash: `md_alg` arg of the sign/verify calls (`MBEDTLS_MD_SHA256` -> `SHA256withRSA`).
  - key load: `mbedtls_rsa_import`, `mbedtls_rsa_import_raw`, `mbedtls_rsa_complete`.
- PK layer (`mbedtls/pk`) is generic. 3.6: RSA via `mbedtls_pk_info_from_type(MBEDTLS_PK_RSA)` (arg 1; also
  `MBEDTLS_PK_RSASSA_PSS`, `MBEDTLS_PK_RSA_ALT`), the accessor `mbedtls_pk_rsa(pk)`, `mbedtls_pk_sign_ext(MBEDTLS_PK_RSASSA_PSS
  | MBEDTLS_PK_RSA, ...)` arg 1 (hash arg 3), `mbedtls_pk_verify_ext(type, options, ...)` arg 1 with
  `mbedtls_pk_rsassa_pss_options`. 4.x / TF-PSA-Crypto 1.x: `mbedtls_pk_sign_ext(MBEDTLS_PK_SIGALG_RSA_PKCS1V15 |
  MBEDTLS_PK_SIGALG_RSA_PSS, ...)` / `mbedtls_pk_verify_ext(...)` arg 1 (no options struct, no RNG);
  `MBEDTLS_PK_SIGALG_ECDSA` is NOT RSA; `mbedtls_pk_setup` and `mbedtls_pk_rsa` are gone.
- PSA (`psa/crypto`, 3.6 and the only public RSA API in 4.x): `psa_*` functions are generic. RSA is in macro arguments:
  `PSA_KEY_TYPE_RSA_KEY_PAIR`, `PSA_KEY_TYPE_RSA_PUBLIC_KEY` (`psa_set_key_type` arg 2); algorithms
  `PSA_ALG_RSA_OAEP(h)` -> `OAEPWith<h>AndMGF1Padding`, `PSA_ALG_RSA_PKCS1V15_CRYPT` -> `PKCS1Padding`,
  `PSA_ALG_RSA_PKCS1V15_SIGN(h)`, `PSA_ALG_RSA_PKCS1V15_SIGN_RAW`, `PSA_ALG_RSA_PSS(h)`, `PSA_ALG_RSA_PSS_ANY_SALT(h)` (arg
  2 of `psa_set_key_algorithm`, `psa_asymmetric_encrypt/decrypt`, `psa_sign_hash/message`, `psa_verify_hash/message`, or
  stored in a `constexpr psa_algorithm_t`). Hash inside the macro: `PSA_ALG_SHA_256` etc., `PSA_ALG_ANY_HASH` for
  wildcard key policies. KeyLength: `psa_set_key_bits(&attr, bits)` arg 2. CryptoFunction from the psa call
  (`psa_generate_key` keygen, `psa_import_key` key load, `psa_asymmetric_encrypt` encrypt ...).
- Traps: `MBEDTLS_TLS_ECDHE_RSA_WITH_*` cipher-suite ids, `MBEDTLS_TLS1_3_SIG_RSA_PSS_RSAE_*` sig-alg ids,
  `MBEDTLS_KEY_EXCHANGE_*_RSA_*` / `MBEDTLS_RSA_C` config macros, `MBEDTLS_ERR_RSA_*` codes, `MBEDTLS_PK_ECKEY`,
  `MBEDTLS_PK_ECDSA`, `PSA_KEY_TYPE_ECC_KEY_PAIR(...)`, `PSA_ALG_ECDSA(...)`. Type tests `mbedtls_pk_can_do(&pk,
  MBEDTLS_PK_RSA)` / `mbedtls_pk_get_type(&pk) == MBEDTLS_PK_RSA` are not uses.

### Windows CNG and CryptoAPI

Samples: `windows/rsa_cng.cpp`, `windows/rsa_capi.cpp`, `windows/not_rsa.cpp`.

- CNG (`bcrypt`, `ncrypt`): algorithm id strings `BCRYPT_RSA_ALGORITHM` (`L"RSA"`), `BCRYPT_RSA_SIGN_ALGORITHM`
  (`L"RSA_SIGN"`), `NCRYPT_RSA_ALGORITHM` / `NCRYPT_RSA_SIGN_ALGORITHM` (aliases) as arg 2 of `BCryptOpenAlgorithmProvider`
  or arg 3 of `NCryptCreatePersistedKey`; the literal `L"RSA"` / `L"RSA_SIGN"` also appears in real code. Windows 10+
  pseudo-handles `BCRYPT_RSA_ALG_HANDLE`, `BCRYPT_RSA_SIGN_ALG_HANDLE` as arg 1 of
  `BCryptGenerateKeyPair` etc.
  - KeyLength: `BCryptGenerateKeyPair(alg, &key, bits, 0)` arg 3; NCrypt: `NCryptSetProperty(key, NCRYPT_LENGTH_PROPERTY,
    (PBYTE)&bits, ...)`.
  - Padding (generic functions, RSA-only flags): `BCryptEncrypt/BCryptDecrypt` arg 10, `BCryptSignHash` arg 8,
    `BCryptVerifySignature` arg 7, `NCryptEncrypt/NCryptDecrypt` arg 8, `NCryptSignHash` arg 8, `NCryptVerifySignature`
    arg 7: `BCRYPT_PAD_OAEP` / `NCRYPT_PAD_OAEP_FLAG` (OAEP; hash in `BCRYPT_OAEP_PADDING_INFO::pszAlgId`),
    `BCRYPT_PAD_PKCS1` / `NCRYPT_PAD_PKCS1_FLAG` (PKCS#1 v1.5 enc or sig; sig hash in `BCRYPT_PKCS1_PADDING_INFO::pszAlgId`),
    `BCRYPT_PAD_PSS` / `NCRYPT_PAD_PSS_FLAG` (hash in `BCRYPT_PSS_PADDING_INFO::pszAlgId`), `BCRYPT_PAD_NONE` (raw).
    `pszAlgId` values: `BCRYPT_SHA1_ALGORITHM` (`L"SHA1"`), `BCRYPT_SHA256_ALGORITHM` ... `BCRYPT_SHA512_ALGORITHM`.
    `BCRYPT_BLOCK_PADDING` is the symmetric flag (NOT RSA); ECDSA signs with flags 0.
  - Key load/export: `BCryptImportKeyPair` / `BCryptExportKey` / `NCryptImportKey` / `NCryptExportKey` blob-type arg
    `BCRYPT_RSAPUBLIC_BLOB` (`L"RSAPUBLICBLOB"`), `BCRYPT_RSAPRIVATE_BLOB`, `BCRYPT_RSAFULLPRIVATE_BLOB`,
    `LEGACY_RSAPUBLIC_BLOB`, `LEGACY_RSAPRIVATE_BLOB`; struct `BCRYPT_RSAKEY_BLOB`, magics `BCRYPT_RSAPUBLIC_MAGIC` ...
- CryptoAPI (`wincrypt`, legacy but common): `CALG_RSA_KEYX` / `CALG_RSA_SIGN` as `CryptGenKey` arg 2 or
  `BLOBHEADER::aiKeyAlg`; KeyLength in the upper 16 bits of `CryptGenKey` arg 3 (`(2048 << 16) | CRYPT_EXPORTABLE`,
  `RSA1024BIT_KEY`); `AT_KEYEXCHANGE` / `AT_SIGNATURE` as `CryptGenKey` arg 2 or `CryptSignHash` arg 2 mean RSA only with
  a `PROV_RSA_*` provider (with `PROV_DSS*` they are DSA). `CryptEncrypt(..., CRYPT_OAEP, ...)` = OAEP SHA-1.
  `CryptDecodeObjectEx` / `CryptEncodeObjectEx` arg 2 `RSA_CSP_PUBLICKEYBLOB`, `PKCS_RSA_PRIVATE_KEY`,
  `CNG_RSA_PUBLIC_KEY_BLOB` -> key load. OIDs: `szOID_RSA_RSA` (`"1.2.840.113549.1.1.1"`), `szOID_RSAES_OAEP`
  (`.1.1.7`), `szOID_RSA_SSA_PSS` (`.1.1.10`), `szOID_RSA_SHA1RSA` / `_SHA256RSA` / `_SHA384RSA` / `_SHA512RSA` /
  `_MD5RSA` (`.1.1.5/11/12/13/4`).
- Traps: `PROV_RSA_FULL`, `PROV_RSA_AES`, `PROV_RSA_SCHANNEL`, `PROV_RSA_SIG`, `MS_ENHANCED_PROV`,
  `MS_ENH_RSA_AES_PROV` name a CSP TYPE; `CryptAcquireContext(..., PROV_RSA_AES, CRYPT_VERIFYCONTEXT)` is the standard way
  to get random bytes / hashes / AES and is NOT an RSA use on its own. `szOID_RSA_data`, `szOID_RSA_signingTime`,
  `szOID_RSA_MD5`, `szOID_RSA_emailAddr`, ... are in RSA Security's OID arc (1.2.840.113549.1.7/.1.9/.2), not RSA
  algorithms - only `szOID_RSA_RSA`, `szOID_RSAES_OAEP`, `szOID_RSA_SSA_PSS`, `szOID_RSA_*RSA` are. `CALG_RSA_KEYX` inside
  `SCHANNEL_CRED::palgSupportedAlgs` is TLS configuration - so do not match `CALG_RSA_*` as a bare identifier.

## How to tell RSA from EC / DH / others in generic APIs (OpenSSL focus)

| API | Argument | RSA when | Not RSA (examples) |
|---|---|---|---|
| `EVP_PKEY_CTX_new_id(id, e)` | 1 | `EVP_PKEY_RSA`, `EVP_PKEY_RSA2`, `EVP_PKEY_RSA_PSS`, `NID_rsaEncryption`, `NID_rsassaPss` | `EVP_PKEY_EC`, `EVP_PKEY_DH`, `EVP_PKEY_DHX`, `EVP_PKEY_DSA`, `EVP_PKEY_X25519`, `EVP_PKEY_ED25519`, `EVP_PKEY_SM2`, `EVP_PKEY_HMAC` |
| `EVP_PKEY_CTX_new_from_name(libctx, name, propq)` | 2 | `(?i)^(RSA|rsaEncryption|1\.2\.840\.113549\.1\.1\.1|2\.5\.8\.1\.1|RSA-PSS|RSASSA-PSS|rsassaPss|1\.2\.840\.113549\.1\.1\.10)$` | `EC`, `DH`, `DHX`, `DSA`, `X25519`, `ED25519`, `SM2`, `ML-KEM-768`, `ML-DSA-65` |
| `EVP_PKEY_Q_keygen(libctx, propq, type, ...)` | 3 | same regex; then variadic arg 4 = bits (`size_t`) | `"EC"` (+ curve string), `"X25519"`, `"ML-KEM-768"` |
| `EVP_KEYMGMT_fetch` / `EVP_ASYM_CIPHER_fetch` / `EVP_KEM_fetch` | 2 | `(?i)^(RSA|rsaEncryption|1\.2\.840\.113549\.1\.1\.1|2\.5\.8\.1\.1)$` (+ PSS names for KEYMGMT) | `SM2`, `ML-KEM-*`, `EC`, `X25519` |
| `EVP_SIGNATURE_fetch(libctx, name, propq)` | 2 | `RSA` or a composite: `(?i)^(?:(RSA)(?:-(?:SHA-?1|SHA2?-?(?:224|256|384|512)|SHA2-512/(?:224|256)|SHA512-(?:224|256)|SHA3-(?:224|256|384|512)|RIPEMD160|SM3))?|(?:sha(?:1|224|256|384|512|512-224|512-256)|sm3)With(RSA)Encryption|ripemd160With(RSA)|id-(rsa)ssa-pkcs1-v1_5-with-sha3-(?:224|256|384|512))$` | `ECDSA`, `ECDSA-SHA256`, `ED25519`, `ED448`, `ML-DSA-*`, `SLH-DSA-*`, `SM2`, `DSA` |
| `OSSL_DECODER_CTX_new_for_pkey(&pkey, in_type, in_struct, keytype, ...)` | 4 | same key-type regex | `"EC"`, `NULL` (any) |
| `d2i_PrivateKey(type, ...)` / `d2i_PublicKey(type, ...)` / `EVP_PKEY_assign(pkey, type, key)` | 1 / 1 / 2 | `EVP_PKEY_RSA`, `EVP_PKEY_RSA2`, `EVP_PKEY_RSA_PSS` | `EVP_PKEY_EC`, `EVP_PKEY_DH`, ... |
| `EVP_PKEY_CTX_set_rsa_*`, `EVP_PKEY_CTX_set0_rsa_oaep_label` | function name | always RSA (they fail on non-RSA ctxs) | `EVP_PKEY_CTX_set_ec_*`, `EVP_PKEY_CTX_set_dh_*`, `EVP_PKEY_CTX_set_dsa_*` |
| `OSSL_PARAM_construct_utf8_string(key, value, 0)` | 1 / 2 | key `OSSL_ASYM_CIPHER_PARAM_PAD_MODE` / `OSSL_SIGNATURE_PARAM_PAD_MODE` / `OSSL_PKEY_PARAM_PAD_MODE` / `"pad-mode"` with value `OSSL_PKEY_RSA_PAD_MODE_*` or `"oaep" "pkcs1" "pss" "none" "x931"`; `OSSL_PKEY_PARAM_RSA_*` keys | `OSSL_PKEY_PARAM_GROUP_NAME` (EC/DH group), `OSSL_PKEY_PARAM_EC_*` |
| `EVP_PKEY_CTX_ctrl_str(ctx, type, value)` | 2 | `^rsa_` prefix (`rsa_keygen_bits`, `rsa_padding_mode`, `rsa_oaep_md`, `rsa_mgf1_md`, `rsa_pss_saltlen`, `rsa_keygen_pubexp`) | `ec_paramgen_curve`, `dh_paramgen_prime_len`, `dsa_paramgen_bits` |
| `EVP_PKEY_CTX_new(pkey)`, `EVP_PKEY_encrypt/decrypt/sign/verify`, `EVP_DigestSign*`, `EVP_SealInit`, `X509_sign`, `PEM_read_bio_PrivateKey`, `EVP_PKEY_is_a`, `EVP_PKEY_get_base_id` | - | never on their own | - |

## TLS cipher-suite strings (all libraries) - do NOT report as RSA

RSA appears in TLS configuration strings and ids that belong to LIM's TLS detection (`TlsProperties`), not to
`EncryptionAlgorithm` / `DigitalSignature` RSA: OpenSSL `SSL_CTX_set_cipher_list(ctx, "ECDHE-RSA-AES256-GCM-SHA384:kRSA:aRSA")`
(`SSL_TXT_kRSA` `"kRSA"`, `SSL_TXT_aRSA` `"aRSA"`, `SSL_TXT_RSA` `"RSA"`, `"kRSAPSK"`), `SSL_CTX_set1_sigalgs_list(ctx,
"RSA-PSS+SHA256:rsa_pss_rsae_sha256:RSA+SHA256")`, `SSL_CTX_set1_client_sigalgs_list`; Mbed TLS
`MBEDTLS_TLS_ECDHE_RSA_WITH_*`, `MBEDTLS_TLS1_3_SIG_RSA_PSS_RSAE_*`, `MBEDTLS_TLS1_3_SIG_RSA_PKCS1_*`; Botan
`TLS::Policy::allowed_signature_methods()` returning `{"RSA", ...}`; Schannel `SCHANNEL_CRED::palgSupportedAlgs` with
`CALG_RSA_KEYX`. A rule that matches `"RSA"` as a bare string anywhere, or `CALG_RSA_KEYX` as a bare identifier, will hit
all of these: scope every argument rule to its function and argument index. (`SSL_CTX_use_RSAPrivateKey_file` is not a
TLS string - it loads an RSA key and is reported as key load.)

## Other false-positive traps

- Substrings: `RSA` inside `ERR_LIB_RSA`, `RSA_R_*` / `RSA_F_*` error codes, `MBEDTLS_ERR_RSA_*`, `NID_rsadsi` /
  `SN_rsadsi` (RSADSI OID arc), `szOID_RSA_data` etc., provider names `PROV_RSA_*`, identifiers like `kRsaLabel`, file
  paths `server-rsa.pem`, log text. Match exact symbols, never `contains("RSA")`.
- Same padding, other algorithm: Crypto++ `RabinES/RabinSS/RWSS/LUCES/LUCSS` with `OAEP`/`PKCS1v15`/`PSS(R)`; Botan
  ElGamal with `OAEP(...)`/`PKCS1v15`; SM2 encryption through `EVP_PKEY_encrypt`.
- Type tests (`EVP_PKEY_is_a(pkey, "RSA")`, `EVP_PKEY_get_base_id(pkey) == EVP_PKEY_RSA`, `mbedtls_pk_can_do(&pk,
  MBEDTLS_PK_RSA)`, Botan `algo_name() == "RSA"`) show the code handles RSA keys but perform no RSA operation; the
  samples treat them as NOT detected. If the implementer wants them, report key handling without CryptoFunction.
- `CryptoPP::PKCS5_PBKDF2_HMAC`, `PKCS1v15` alone, `EVP_PKEY_CTX_set_signature_md` alone, `EVP_SealInit`: not RSA.

## Suggested detection rules (sketch, not a config)

No existing `Cpp.*.json` uses `Methods` / `MethodsWithArguments` yet (all are import-only), and there are no `Cpp.*`
enhancers. Follow the other languages' split: one `Cpp.RsaCryptographyAlgorithm.json` (`EncryptionAlgorithm`) and one
`Cpp.RsaSignature.json` (`DigitalSignature`), plus `Cpp.RsaKeyLengthEnhancer.json`, `Cpp.RsaCryptoFunctionEnhancer.json`,
`Cpp.RsaEncryptionPaddingEnhancer.json`, `Cpp.RsaSignaturePaddingEnhancer.json`, `Cpp.RsaSignatureSpecEnhancer.json`
mirroring the Go ones (`MethodToValue` for function-name facts, `RegexpToValue` / `RegexpOrDiscard` for arguments).
C library headers are usually included transitively (`openssl/rsa.h` via `openssl/ssl.h`), so gate on any include under
the library directory (`openssl/*`, `mbedtls/*`, `psa/*`, `botan/*`, `cryptopp/*` / `crypto++/*`, `bcrypt`, `ncrypt`,
`wincrypt`, `windows`) rather than the exact declaring header.

- OpenSSL `EncryptionAlgorithm` `Methods` (Import `openssl/rsa` / `openssl/evp` / `openssl/pem` / `openssl/x509` /
  `openssl/ssl`): `EVP_RSA_gen`; `EVP_PKEY_CTX_set_rsa_padding` (when arg 2 is not `RSA_PKCS1_PSS_PADDING`),
  `EVP_PKEY_CTX_set_rsa_oaep_md`, `EVP_PKEY_CTX_set_rsa_oaep_md_name`, `EVP_PKEY_CTX_set0_rsa_oaep_label`,
  `EVP_PKEY_CTX_set_rsa_keygen_bits`, `EVP_PKEY_CTX_set1_rsa_keygen_pubexp`, `EVP_PKEY_CTX_set_rsa_keygen_pubexp`,
  `EVP_PKEY_CTX_set_rsa_keygen_primes`; all `RSA_generate_*`, `RSA_public_encrypt`, `RSA_private_decrypt`,
  `RSA_padding_add_PKCS1_OAEP[_mgf1]`, `RSA_padding_check_PKCS1_OAEP[_mgf1]`, `RSA_padding_add_PKCS1_type_2`,
  `RSA_padding_add_none`, `RSA_new`, `RSA_set0_key`; key loaders `PEM_read_RSAPrivateKey`, `PEM_read_bio_RSAPrivateKey`,
  `PEM_read_RSAPublicKey`, `PEM_read_bio_RSAPublicKey`, `PEM_read_RSA_PUBKEY`, `PEM_read_bio_RSA_PUBKEY`, `PEM_write_*`
  same names, `d2i_RSAPrivateKey[_bio|_fp]`, `d2i_RSAPublicKey[_bio|_fp]`, `d2i_RSA_PUBKEY[_bio|_fp]`, `i2d_*` same,
  `EVP_PKEY_get0_RSA`, `EVP_PKEY_get1_RSA`, `EVP_PKEY_set1_RSA`, `EVP_PKEY_assign_RSA`, `SSL_CTX_use_RSAPrivateKey[_file|_ASN1]`,
  `SSL_use_RSAPrivateKey[_file|_ASN1]`; BoringSSL `RSA_encrypt`, `RSA_decrypt`, `RSA_generate_key_fips`, `RSA_new_public_key`,
  `RSA_new_private_key*`, `RSA_parse_*`, `RSA_marshal_*`, `RSA_*_key_from_bytes`, `RSA_*_key_to_bytes`,
  `EVP_PKEY_from_rsa_public_key`, `EVP_PKEY_from_rsa_private_key`, `EVP_pkey_rsa` (needs identifier-reference matching
  when used as an argument). `MethodsWithArguments` Regexp: key-type regex above on `EVP_PKEY_CTX_new_from_name` arg 2,
  `EVP_PKEY_Q_keygen` arg 3, `EVP_KEYMGMT_fetch` / `EVP_ASYM_CIPHER_fetch` / `EVP_KEM_fetch` arg 2,
  `OSSL_DECODER_CTX_new_for_pkey` arg 4; `^(?:EVP_PKEY_(RSA)(?:2|_PSS)?|NID_(rsa)(?:Encryption|ssaPss))$` on
  `EVP_PKEY_CTX_new_id` arg 1, `d2i_PrivateKey` / `d2i_PublicKey` arg 1, `EVP_PKEY_assign` arg 2;
  `^(rsa)_` on `EVP_PKEY_CTX_ctrl_str` arg 2; `^OSSL_PKEY_(RSA)_PAD_MODE_(?:OAEP|PKCSV15|NONE)$` and `^"?(?:oaep|pkcs1|none)"?$`
  (the literal only when arg 1 is a PAD_MODE key) on `OSSL_PARAM_construct_utf8_string` arg 2.
  KeyLength (`RegexpOrDiscard ^(\d+)$`): `EVP_RSA_gen` 1, `EVP_PKEY_Q_keygen` 4, `EVP_PKEY_CTX_set_rsa_keygen_bits` 2,
  `RSA_generate_key_ex` 2, `RSA_generate_multi_prime_key` 2, `RSA_generate_key` 1, `RSA_generate_key_fips` 2,
  `EVP_PKEY_CTX_ctrl_str` 3 when arg 2 is `rsa_keygen_bits` (string `^"?(\d+)"?$`).
  Padding (`RegexpToValue`): `RSA_PKCS1_PADDING` -> `PKCS1Padding`, `RSA_NO_PADDING` -> `NoPadding`, `RSA_PKCS1_OAEP_PADDING`
  -> `OAEPPadding` (EVP) / `OAEPWithSHA-1AndMGF1Padding` (low-level `RSA_*_encrypt/decrypt`, `RSA_encrypt/decrypt`), on
  `EVP_PKEY_CTX_set_rsa_padding` 2, `RSA_public_encrypt` / `RSA_private_decrypt` / `RSA_private_encrypt` /
  `RSA_public_decrypt` 5, `RSA_encrypt` / `RSA_decrypt` 7; OAEP hash from `EVP_PKEY_CTX_set_rsa_oaep_md` 2
  (`^EVP_(sha\w+)\(\)$`) or `_oaep_md_name` 2 / `ctrl_str "rsa_oaep_md"` 3 / `OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST` value.
  CryptoFunction (`MethodToValue`): `EVP_RSA_gen`, `RSA_generate_*`, `EVP_PKEY_CTX_set_rsa_keygen_bits` -> keygen;
  `RSA_public_encrypt`, `RSA_encrypt`, `EVP_PKEY_encrypt*` -> encrypt; `RSA_private_decrypt`, `RSA_decrypt`,
  `EVP_PKEY_decrypt*` -> decrypt; `EVP_PKEY_encapsulate*` -> encapsulate (the generic EVP ones only alongside an RSA
  signal in the same function - the per-function accumulation the CBOM work already uses).
- OpenSSL `DigitalSignature`: `Methods` `RSA_sign`, `RSA_verify`, `RSA_sign_ASN1_OCTET_STRING`,
  `RSA_verify_ASN1_OCTET_STRING`, `RSA_padding_add_PKCS1_PSS[_mgf1]`, `RSA_verify_PKCS1_PSS[_mgf1]`,
  `RSA_padding_add_PKCS1_type_1`, `RSA_padding_add_X931`, `EVP_PKEY_CTX_set_rsa_pss_saltlen`, `EVP_PKEY_CTX_set_rsa_mgf1_md[_name]`
  (when no OAEP signal), BoringSSL `RSA_sign_pss_mgf1`, `RSA_verify_pss_mgf1`, `RSA_sign_raw`, `RSA_verify_raw`,
  `EVP_pkey_rsa_pss_sha256|384|512`; `EVP_PKEY_CTX_set_rsa_padding` arg 2 `RSA_PKCS1_PSS_PADDING` (-> `PSS`) or
  `RSA_PKCS1_PADDING` / `RSA_X931_PADDING` when the function calls `EVP_DigestSign*`/`EVP_DigestVerify*`/`EVP_PKEY_sign*`/
  `EVP_PKEY_verify*`; `EVP_SIGNATURE_fetch` arg 2 with the signature regex in the table. SignatureSpec from
  `RSA_sign`/`RSA_verify` arg 1 (`^NID_(sha\d+|md5|sha3_\d+)$`), `EVP_DigestSignInit` arg 3 (`^EVP_(sha\w+)\(\)$`),
  `EVP_DigestSignInit_ex` arg 3 (`(?i)^"?(SHA-?\d+|SHA3-\d+)"?$`), composite name, `RSA_padding_add_PKCS1_PSS` arg 4,
  `RSA_sign_pss_mgf1` arg 7.
- Crypto++: type-reference rules (no method call carries the signal): `EncryptionAlgorithm` on `CryptoPP::RSA`,
  `RSA::PrivateKey`, `RSA::PublicKey`, `InvertibleRSAFunction`, `RSAFunction`, `RSAES<...>::Encryptor|Decryptor`,
  `RSAES_OAEP_SHA_Encryptor|Decryptor`, `RSAES_OAEP_SHA256_Encryptor|Decryptor`, `RSAES_PKCS1v15_Encryptor|Decryptor`;
  `DigitalSignature` on `RSASS<...>::Signer|Verifier`, `RSASSA_PKCS1v15_SHA_Signer|Verifier`,
  `RSASSA_PKCS1v15_SHA256_Signer|Verifier`, `Weak::RSASSA_PKCS1v15_MD2|MD5_Signer|Verifier`, `RSASS_ISO<...>::Signer|Verifier`,
  `RSA_ISO`, `InvertibleRSAFunction_ISO`, `RSAFunction_ISO`. Namespace may be absent. Padding/hash from the template
  arguments (`OAEP<(\w+)>`, `RSASS<(PKCS1v15|PSSR?),\s*(\w+)>`) or the typedef name; KeyLength from
  `GenerateRandomWithKeySize` arg 2 / `Initialize(rng, bits ...)` arg 2 on an RSA key type. Import gate `cryptopp/*`.
- Botan: `EncryptionAlgorithm` type/ctor rule on `Botan::RSA_PrivateKey` (KeyLength ctor arg 2 when arg 1 is an RNG),
  `Botan::RSA_PublicKey`; `MethodsWithArguments` `Botan::create_private_key` arg 1 `^(RSA)$` (KeyLength arg 3
  `^"?(\d+)"?$`, else default 3072); `Botan::PK_Encryptor_EME` / `PK_Decryptor_EME` arg 3
  `^(?:OAEP|EME-OAEP|EME1)\(|^(?:PKCS1v15|EME-PKCS1-v1_5)$` (and `Raw` only with an RSA key type in scope); FFI
  `botan_privkey_create` arg 2 `^(RSA)$`, `botan_pk_op_encrypt_create` / `botan_pk_op_decrypt_create` arg 3 same regex,
  `Methods` `botan_privkey_create_rsa`, `botan_privkey_load_rsa[_pkcs1]`, `botan_pubkey_load_rsa[_pkcs1]`,
  `botan_privkey_rsa_get_*`, `botan_pubkey_rsa_get_*`. `DigitalSignature`: `Botan::PK_Signer` arg 3, `Botan::PK_Verifier`
  arg 2, `botan_pk_op_sign_create` / `botan_pk_op_verify_create` arg 3:
  `^(?:PSS|PSSR|EMSA-PSS|PSS-MGF1|EMSA4|PSS_Raw|PSSR_Raw|PKCS1v15|EMSA_PKCS1|EMSA-PKCS1-v1_5|EMSA3|X9\.31|EMSA_X931|EMSA2|ISO_9796_DS2|ISO_9796_DS3)\(`
  (hash = first parenthesised argument; PSS family -> `Padding=PSS`, PKCS1 family -> `PKCS1Padding`); 3.14
  `Botan::PK_Signature_Options::with_padding` / `PK_Encryption_Options::with_padding` arg 1 with the same names. Case-sensitive.
- Mbed TLS: `Methods` every `mbedtls_rsa_*` (import `mbedtls/rsa`) and `mbedtls_pk_rsa`; split by name -
  `*_rsassa_*`, `mbedtls_rsa_pkcs1_sign/verify` -> DigitalSignature, the rest -> EncryptionAlgorithm. KeyLength
  `mbedtls_rsa_gen_key` arg 4; Padding from the function name, or `mbedtls_rsa_set_padding` arg 2
  (`MBEDTLS_RSA_PKCS_V21` + arg 3 hash -> OAEP/PSS, `MBEDTLS_RSA_PKCS_V15` -> PKCS1Padding); sig hash from the `md_alg`
  argument (`^MBEDTLS_MD_(SHA\d+|SHA3_\d+|MD5)$`). `MethodsWithArguments`: `mbedtls_pk_info_from_type` arg 1
  `^MBEDTLS_PK_(RSA)(?:SSA_PSS|_ALT)?$`; `mbedtls_pk_sign_ext` / `mbedtls_pk_verify_ext` arg 1
  `^MBEDTLS_PK_(RSA)(?:SSA_PSS)?$|^MBEDTLS_PK_SIGALG_(RSA)_(?:PKCS1V15|PSS)$`; PSA: `psa_set_key_type` arg 2
  `^PSA_KEY_TYPE_(RSA)_(?:KEY_PAIR|PUBLIC_KEY)$`, and arg 2 of `psa_set_key_algorithm`, `psa_asymmetric_encrypt`,
  `psa_asymmetric_decrypt`, `psa_sign_hash`, `psa_sign_message`, `psa_verify_hash`, `psa_verify_message`:
  `^PSA_ALG_(RSA)_(OAEP|PKCS1V15_CRYPT|PKCS1V15_SIGN|PKCS1V15_SIGN_RAW|PSS|PSS_ANY_SALT)\b(?:\((PSA_ALG_\w+)\))?` (OAEP /
  PKCS1V15_CRYPT -> EncryptionAlgorithm; the rest -> DigitalSignature). KeyLength `psa_set_key_bits` arg 2 when an RSA
  key type is set in the same function.
- Windows: `MethodsWithArguments` `BCryptOpenAlgorithmProvider` arg 2 and `NCryptCreatePersistedKey` arg 3
  `^(?:(?:B|N)CRYPT_(RSA)(?:_SIGN)?_ALGORITHM|L"(RSA)(?:_SIGN)?")$`; `BCryptGenerateKeyPair` / `BCryptImportKeyPair` /
  `BCryptEncrypt` / ... arg 1 `^BCRYPT_(RSA)(?:_SIGN)?_ALG_HANDLE$`; `BCryptImportKeyPair` / `BCryptExportKey` /
  `NCryptImportKey` / `NCryptExportKey` blob-type arg `^(?:BCRYPT_(RSA)(?:PUBLIC|PRIVATE|FULLPRIVATE)_BLOB|LEGACY_(RSA)(?:PUBLIC|PRIVATE)_BLOB)$`;
  padding flag on `BCryptEncrypt`/`BCryptDecrypt` arg 10, `NCryptEncrypt`/`NCryptDecrypt` arg 8 (`BCRYPT_PAD_OAEP|PKCS1|NONE`,
  `NCRYPT_PAD_OAEP_FLAG|PKCS1_FLAG`) -> EncryptionAlgorithm, and `BCryptSignHash` arg 8 / `BCryptVerifySignature` arg 7 /
  `NCryptSignHash` arg 8 / `NCryptVerifySignature` arg 7 (`BCRYPT_PAD_PSS|PKCS1`, `NCRYPT_PAD_PSS_FLAG|PKCS1_FLAG`) ->
  DigitalSignature (flags can be OR-ed: match `\b(BCRYPT_PAD_(?:OAEP|PKCS1|PSS|NONE)|NCRYPT_PAD_(?:OAEP|PKCS1|PSS)_FLAG)\b`);
  KeyLength `BCryptGenerateKeyPair` arg 3. CryptoAPI: `CryptGenKey` arg 2 `^CALG_(RSA)_(?:KEYX|SIGN)$` (KeyLength
  `^\(?(\d+)u?\s*<<\s*16\)?` on arg 3 or `RSA1024BIT_KEY` -> 1024); `CryptDecodeObjectEx` / `CryptEncodeObjectEx` arg 2
  `^(?:(RSA)_CSP_PUBLICKEYBLOB|PKCS_(RSA)_PRIVATE_KEY|CNG_(RSA)_PUBLIC_KEY_BLOB)$`; OIDs `szOID_RSA_RSA`,
  `szOID_RSAES_OAEP` (EncryptionAlgorithm), `szOID_RSA_SSA_PSS`, `szOID_RSA_(?:MD5|SHA1|SHA256|SHA384|SHA512)RSA`
  (DigitalSignature) as identifier references; `BLOBHEADER::aiKeyAlg = CALG_RSA_*` needs assignment matching.
  Never a bare `CALG_RSA_*` / `PROV_RSA_*` / `szOID_RSA_*` identifier rule.

## Compile-check status

Each sample was checked with `c++ -std=c++20 -fsyntax-only -Wall` (Apple clang 17):
- OpenSSL `rsa_evp_keygen.cpp`, `rsa_evp_encrypt.cpp`, `rsa_evp_sign.cpp`, `rsa_keyload.cpp`, `rsa_lowlevel_deprecated.cpp`,
  `not_rsa.cpp`: local Homebrew OpenSSL 3.5.2 headers - clean (`not_rsa.cpp` with `-Wno-deprecated-declarations`). The
  name rules (case-insensitivity, composite signature names, `RSA-PSS` failing as a signature/asym-cipher name) were also
  run against the local libcrypto 3.5.2 with a throwaway probe program.
- Everything else was compiled against upstream headers downloaded into a scratch directory (not installed):
  - `openssl/rsa_boringssl.cpp`: BoringSSL `main` `include/` - clean.
  - `cryptopp/*`: Crypto++ 8.9.0 headers - clean.
  - `botan/rsa_botan3.cpp`, `rsa_botan_ffi.cpp`, `not_rsa.cpp`: Botan 3.14.1 headers with a stub `botan/build.h` - clean
    except the expected deprecation warnings for `botan_privkey_create_rsa` and `botan_privkey_rsa_get_n`.
  - `botan/rsa_botan2_legacy.cpp`: Botan 2.19 headers, `-std=c++17`, stub `build.h` extended with the RNG macros - clean.
  - `mbedtls/rsa_mbedtls_legacy.cpp`, `rsa_mbedtls_pk.cpp`, `rsa_mbedtls_psa.cpp`, `not_rsa.cpp`: Mbed TLS 3.6.8 `include/`
    - clean.
  - `mbedtls/rsa_mbedtls4_pk.cpp`, `rsa_mbedtls_psa.cpp`: TF-PSA-Crypto 1.3.0 `include/` + `drivers/builtin/include/` -
    clean (confirmed `<mbedtls/rsa.h>` is not found there).
  - `windows/*`: syntax-checked with `clang++ --target=x86_64-w64-windows-gnu` against mingw-w64 `master` headers
    (`_mingw.h` generated from `_mingw.h.in`) with tiny stand-ins for `<vector>` / `<memory>` instead of a real Windows
    STL - clean apart from the ignored `#pragma comment`. Not checked against the Microsoft Windows SDK itself; identifier
    names match the SDK documentation.
- Nothing was linked or run except the OpenSSL probe. The `CMakeLists.txt` files were not exercised.

## Sources

- OpenSSL 3.5 headers `include/openssl/{rsa,evp,core_names,pem,decoder,ssl,obj_mac}.h` (local Homebrew 3.5.2);
  `openssl list -signature-algorithms | -asymcipher-algorithms | -key-managers | -kem-algorithms`;
  https://docs.openssl.org/3.5/man7/EVP_PKEY-RSA/ , https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-RSA/ ,
  https://docs.openssl.org/3.5/man7/EVP_ASYM_CIPHER-RSA/ , https://docs.openssl.org/3.5/man3/EVP_PKEY_CTX_ctrl/
- BoringSSL https://github.com/google/boringssl/blob/main/include/openssl/rsa.h and `.../evp.h`
- Crypto++ 8.9.0 https://github.com/weidai11/cryptopp/blob/CRYPTOPP_8_9_0/rsa.h , `pssr.h`, `oaep.h`, `pkcspad.h`, `rw.h`,
  `rabin.h`, `luc.h`; https://www.cryptopp.com/wiki/RSA_Encryption_Schemes , https://www.cryptopp.com/wiki/RSA_Signature_Schemes
- Botan 3.14.1 https://github.com/randombit/botan/tree/3.14.1/src/lib/pubkey (`rsa/rsa.h`, `pubkey.h`, `pk_algs.cpp`,
  `pk_options.h`, `pk_options_impl.cpp`), `src/lib/pk_pad/{enc_padding,sig_padding}/*.cpp`, `src/lib/ffi/ffi.h`;
  Botan 2.19.5 `src/lib/pk_pad/eme.cpp`, `emsa.cpp`; https://botan.randombit.net/handbook/api_ref/pubkey.html
- Mbed TLS 3.6 https://github.com/Mbed-TLS/mbedtls/blob/mbedtls-3.6/include/mbedtls/rsa.h , `pk.h`, `ssl.h`,
  `ssl_ciphersuites.h`, `include/psa/crypto_values.h`; TF-PSA-Crypto 1.3.0
  https://github.com/Mbed-TLS/TF-PSA-Crypto/blob/v1.3.0/include/mbedtls/pk.h
- Windows: mingw-w64 https://github.com/mingw-w64/mingw-w64/tree/master/mingw-w64-headers/include (`bcrypt.h`, `ncrypt.h`,
  `wincrypt.h`, `schannel.h`); https://learn.microsoft.com/windows/win32/seccng/cng-algorithm-identifiers ,
  https://learn.microsoft.com/windows/win32/api/bcrypt/nf-bcrypt-bcryptencrypt , https://learn.microsoft.com/windows/win32/api/wincrypt/nf-wincrypt-cryptgenkey
- Considered libraries: wolfSSL `wolfssl/wolfcrypt/rsa.h` (master), Nettle 4 / libgcrypt 1.12.2 (local Homebrew headers),
  Apple `Security.framework/Headers/SecKey.h` (local macOS SDK), Poco `Crypto/include/Poco/Crypto/{RSAKey,RSADigestEngine,Crypto}.h`
  (main), Qt `src/network/ssl/qssl.h` (dev).
- LIM parity: `src/Lim.Common/Resources/FrameworkUsagesExtractors/*Rsa*.json`, `FrameworkUsagesEnhancers/*Rsa*.json`,
  `src/Lim.Common.DotNET/Entities/FrameworkUsageProperties.cs`, `src/Lim.Common.DotNET/Utils/Frameworks/Crypto/CryptoStrengthDeriver.cs`.
