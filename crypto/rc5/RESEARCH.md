# RC5 in C++ - detection research for LIM `EncryptionAlgorithm` / `"algorithm": "RC5"`

## Summary

RC5 (Rivest, 1994; RFC 2040) is a parameterized block cipher written RC5-w/r/b: word size w (16, 32 or 64 bits; block
= 2w), rounds r (0..255) and key length b (0..255 bytes). The common variant is RC5-32/12/16 (64-bit block, 12 rounds,
128-bit key). Every variant and mode maps to the single LIM label `"algorithm": "RC5"`; the existing configs
(`Java.`, `Kotlin.`, `Scala.`, `Node.Rc5CryptographyAlgorithm.json`) set only `algorithm` - no `KeyLength` (RC5 has no
fixed key length), mode only through the Java `CryptoRecipe` / Node `Regexp` capture of `RC5[-mode]`. LIM has no
property for rounds or word size today (`Rounds`, `WordSize` appear in no config); the samples list them as properties
so the implementing agent can decide whether to add them.

RC5 is rare and mostly legacy in C++. Only five sources implement it, so all five are covered. How C++ code names RC5:
by function name (OpenSSL `EVP_rc5_32_12_16_cbc`, `RC5_32_set_key`; LibTomCrypt `rc5_setup`), by class/template argument
(Crypto++ `CBC_Mode<RC5>`, Botan 1.10 `Botan::RC5`), by string (OpenSSL `"RC5-CBC"`, LibTomCrypt `find_cipher("rc5")`,
Botan 1.10 `"RC5(12)/CBC/PKCS7"`), or only by a constant identifier (PKCS#11 `CKM_RC5_CBC`, `CKK_RC5`, `CK_RC5_CBC_PARAMS`;
OpenSSL `NID_rc5_cbc`; LibTomCrypt `rc5_desc`). Traps: RC2, RC4 and RC6 (all have their own labels or none), CRC-5 (`crc5`).

## Libraries chosen

GitHub code-search hit counts (`language:C++`, 2026-12-26; vendored copies of library headers inflate all of them):
`RC5_32_set_key` 724, `EVP_rc5_32_12_16_cbc` 55, `"RC5-CBC"` 124, `RC5Encryption` 1174 (mostly non-Crypto++ user classes),
`cryptopp/rc5.h` 161, `CryptoPP::RC5` 48, `CKM_RC5_CBC` 112, `rc5_setup` 42, `rc5_desc` 5, `Botan::RC5` 0.

| Library | Version checked | Headers (as LIM sees them) | Why chosen |
|---|---|---|---|
| OpenSSL | 3.5.2 local; master upstream; 1.1.1 `c_allc.c` | `openssl/evp`, `openssl/rc5`, `openssl/obj_mac`/`openssl/objects`, `openssl/core_names` | Most RC5 hits by far; the only mainstream TLS library that still has RC5 (opt-in `enable-rc5`) |
| Crypto++ | 8.9.0 | `cryptopp/rc5`, `cryptopp/modes`, `cryptopp/eax`, `cryptopp/cmac` | Most used native C++ crypto class library; RC5 since 1.0; packaged everywhere |
| PKCS#11 (NSS, OASIS/p11-kit/SoftHSM `pkcs11.h`) | NSS 3.125 local; p11-kit master | `pkcs11`, `pkcs11t`, `p11-kit/pkcs11`; NSS `pk11pub`, `secoid`, `smime`, `ciferfam` | Standard HSM/token API; RC5 mechanisms are still in the v3.x headers |
| LibTomCrypt | 1.18.2 (latest release), develop | `tomcrypt` | Popular embeddable C crypto library (Dropbear, many C++ projects); RC5 enabled by default |
| Botan | 1.10.17 (legacy, EOL) | `botan/rc5`, `botan/lookup`, `botan/botan`, `botan/cbc`, `botan/cmac` | Only Botan series with RC5 (removed in 1.11.32); legacy code still ships it |

Considered, not sampled (no RC5 implementation unless stated):
- LibreSSL: `opensslfeatures.h` hard-codes `OPENSSL_NO_RC5`; `evp.h` keeps only stale `EVP_CTRL_GET/SET_RC5_ROUNDS` and
  `EVP_RC5_32_12_16_KEY_SIZE`. BoringSSL: no RC5 at all. wolfSSL, Mbed TLS (2.x and 3.x), libgcrypt, Nettle, libsodium,
  Windows CNG, Apple CommonCrypto, Qt: no RC5.
- Windows CryptoAPI (`wincrypt.h`): `CALG_RC5` / `ALG_SID_RC5` and `szOID_RSA_RC5_CBCPad` ("1.2.840.113549.3.9") are
  defined, but no Microsoft CSP implements RC5; a `CALG_RC5` reference would still state intent (identifier rule).
- Apple CDSA (`Security/cssmtype`, `Security/oidsalg`): `CSSM_ALGID_RC5`, `CSSMOID_PKCS5_RC5_CBC` - deprecated since macOS
  10.7; 223 GitHub hits are mostly copies of Apple's headers.
- Poco::Crypto: `Poco::Crypto::CipherKey("rc5-cbc", ...)` passes OpenSSL cipher names, so the OpenSSL name regex applies.

## Detection facts per library

### OpenSSL

Samples: `openssl/rc5_evp.cpp`, `openssl/rc5_lowlevel.cpp`, `openssl/not_rc5.cpp`.

- **Build gate**: RC5 is in OpenSSL's default-disabled list (`Configure`: `"rc5" => "default"`), so every distro build
  (Debian `no-rc5`, Fedora, Homebrew) defines `OPENSSL_NO_RC5`. Real code wraps every RC5 use in `#ifndef OPENSSL_NO_RC5`
  (and `evp.h` hides the getters behind it). **Detection must look inside preprocessor-conditional blocks.**
- Only RC5-32 exists. Default rounds 12, settable to 8, 12 or 16 only; default key length 16 bytes, variable 0..255.
- EVP getters (`openssl/evp`), symbol names the algorithm and mode; not deprecated, but need the `legacy` provider in
  3.x: `EVP_rc5_32_12_16_cbc`, `EVP_rc5_32_12_16_ecb`, `EVP_rc5_32_12_16_cfb64`, `EVP_rc5_32_12_16_ofb`;
  `EVP_rc5_32_12_16_cfb` is a `#define` alias of `..._cfb64`. The `12` and `16` in the name are the DEFAULT rounds and key
  bytes, not fixed. Shapes: direct call, `auto`, member initializer, function pointer, `#define`, argument of
  `PEM_write_bio_PrivateKey`/`PKCS5_pbe2_set`.
- Rounds/key length at runtime: `EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_SET_RC5_ROUNDS, 8|12|16, NULL)` (still works in 3.x),
  `OSSL_CIPHER_PARAM_ROUNDS` ("rounds", uint) in `EVP_EncryptInit_ex2`/`EVP_CIPHER_CTX_set_params` params,
  `EVP_CIPHER_CTX_set_key_length(ctx, bytes)` / `OSSL_CIPHER_PARAM_KEYLEN`.
- By name: `EVP_CIPHER_fetch(libctx, name, props)` (3.x), `EVP_get_cipherbyname(name)` (all). Provider names (3.x
  `prov/names.h`): `RC5-ECB`, `RC5-CBC` (aliases `RC5`, OID `1.2.840.113549.3.8`), `RC5-OFB`, `RC5-CFB`. Legacy
  `OBJ_NAME` names (1.1.1 and 3.x `c_allc.c`/`obj_mac.h`): `RC5-CBC`/`rc5-cbc`, `RC5-ECB`/`rc5-ecb`, `RC5-CFB`/`rc5-cfb`,
  `RC5-OFB`/`rc5-ofb`, aliases `rc5` and `RC5` (= CBC). OpenSSL 3 lookups are case-insensitive; 1.1.1 is case-sensitive but
  registers exactly the upper- and lowercase forms above. `RC5-CFB` is 64-bit CFB. Regex (case-insensitive):
  `^rc5(?:-(cbc|ecb|cfb|ofb))?$` or OID `^1\.2\.840\.113549\.3\.8$`; mode defaults to CBC. Macros as arguments:
  `SN_rc5_cbc` "RC5-CBC", `LN_rc5_cbc` "rc5-cbc", `SN_rc5_ecb`/`LN_rc5_ecb`, `SN_rc5_cfb64` "RC5-CFB"/`LN_rc5_cfb64`
  "rc5-cfb", `SN_rc5_ofb64` "RC5-OFB"/`LN_rc5_ofb64` "rc5-ofb".
- By NID: `EVP_get_cipherbynid(NID_rc5_cbc|NID_rc5_ecb|NID_rc5_cfb64|NID_rc5_ofb64)` (120-123),
  `EVP_get_cipherbyobj(OBJ_nid2obj(NID_rc5_*))`. The `NID_rc5_*` identifier is the signal.
- Low-level (`openssl/rc5`), all `OSSL_DEPRECATEDIN_3_0`: `RC5_32_set_key(RC5_32_KEY*, int len_bytes, const unsigned char*,
  int rounds)` (rounds = `RC5_8_ROUNDS`/`RC5_12_ROUNDS`/`RC5_16_ROUNDS` or a literal 8/12/16), `RC5_32_ecb_encrypt` (ECB),
  `RC5_32_encrypt`/`RC5_32_decrypt` (raw block), `RC5_32_cbc_encrypt` (CBC), `RC5_32_cfb64_encrypt` (CFB),
  `RC5_32_ofb64_encrypt` (OFB); type `RC5_32_KEY` (`struct rc5_key_st`), `RC5_32_INT`; constants `RC5_ENCRYPT`,
  `RC5_DECRYPT`, `RC5_32_BLOCK`, `RC5_32_KEY_LENGTH`.
- Traps: `EVP_rc2_*`, `RC2_*`, `EVP_rc4*`, `RC4_*` (own labels); strings `RC2-CBC`, `RC4-40`, `RC6` (regex must be anchored
  and must not be `^RC\d`); RC2 OID `1.2.840.113549.3.2`; CRC-5 helpers (`crc5_usb`); RC5 names in log strings; the
  generic `EVP_CTRL_SET_RC5_ROUNDS` ctrl is only a property source. `OSSL_PROVIDER_load(.., "legacy")` is algorithm-agnostic.

### Crypto++

Samples: `cryptopp/rc5_cryptopp.cpp`, `cryptopp/not_rc5.cpp`.

- Header `cryptopp/rc5`; namespace `CryptoPP`. Class `CryptoPP::RC5` (info struct `RC5_Info`,
  `StaticAlgorithmName()` = "RC5", `RC5_WORD` = `word32`), nested `RC5::Encryption` / `RC5::Decryption`, typedefs
  `CryptoPP::RC5Encryption` / `CryptoPP::RC5Decryption`. RC5-32 only.
- **Default rounds are 16** (`VariableRounds<16>`, `RC5::DEFAULT_ROUNDS`), unlike OpenSSL/LibTomCrypt (12). Key length
  `VariableKeyLength<16, 0, 255>` (`RC5::DEFAULT_KEYLENGTH` 16, `MIN_KEYLENGTH` 0, `MAX_KEYLENGTH` 255), `RC5::BLOCKSIZE` 8.
- Usually a template argument of a cipher-agnostic mode (`cryptopp/modes`): `ECB_Mode<RC5>`, `CBC_Mode<RC5>`,
  `CBC_CTS_Mode<RC5>`, `CFB_Mode<RC5>`, `OFB_Mode<RC5>`, `CTR_Mode<RC5>` with `::Encryption`/`::Decryption`; AEAD
  `EAX<RC5>` (`cryptopp/eax`); MAC `CMAC<RC5>` (`cryptopp/cmac`). Also `RC5::Encryption` + `CBC_Mode_ExternalCipher`.
- Rounds at runtime: `RC5::Encryption(key, len, rounds)` (3-arg ctor), `SetKeyWithRounds(key, len, rounds)`,
  `SetKey(key, len, MakeParameters(Name::Rounds(), r))`. Key length: `SetKey`/`SetKeyWithIV`/ctor length (bytes).
  Mode = outer template name; padding = `StreamTransformationFilter`'s `BlockPaddingSchemeDef` (default PKCS for ECB/CBC).
- C++ shapes: `using Rc5Cbc = CBC_Mode<RC5>;`, `typedef OFB_Mode<RC5>::Decryption X;`, `auto`, `std::make_unique<CBC_Mode<RC5>::Decryption>()`,
  `std::unique_ptr<BlockCipher>(new RC5::Decryption(..))`, fully qualified `CryptoPP::CTR_Mode<CryptoPP::RC5>`.
- Traps: `CryptoPP::RC6` / `RC6Encryption` (`cryptopp/rc6`; RC6 is a different 128-bit-block algorithm), `RC2`
  (`cryptopp/rc2`), `Weak::ARC4` (`cryptopp/arc4`), `CRC32`/`CRC32C` (`cryptopp/crc`), user types containing `Rc5`.

### PKCS#11 (NSS and generic Cryptoki)

Samples: `pkcs11/rc5_nss.cpp`, `pkcs11/rc5_cryptoki.cpp`, `pkcs11/not_rc5.cpp`.

- RC5 is named only by constants/types from `pkcs11t.h` (included by every `pkcs11.h`: OASIS, NSS, SoftHSM, OpenSC,
  p11-kit `p11-kit/pkcs11.h`): mechanisms `CKM_RC5_KEY_GEN`, `CKM_RC5_ECB`, `CKM_RC5_CBC`, `CKM_RC5_MAC`,
  `CKM_RC5_MAC_GENERAL`, `CKM_RC5_CBC_PAD` (0x330-0x335); key type `CKK_RC5`; parameter structs `CK_RC5_PARAMS`
  {`ulWordsize`, `ulRounds`}, `CK_RC5_CBC_PARAMS` {`ulWordsize`, `ulRounds`, `pIv`, `ulIvLen`},
  `CK_RC5_MAC_GENERAL_PARAMS` {`ulWordsize`, `ulRounds`, `ulMacLength`} and their `*_PTR` typedefs.
- `ulWordsize` is in BYTES (4 = RC5-32, 8 = RC5-64) per the PKCS#11 spec and NSS's own `PK11_GetBlockSize`
  (`ulWordsize * 2`); NSS's header comment "wordsize in bits" is wrong. Rounds = `ulRounds`; key length = `CKA_VALUE_LEN`
  in the key template or the `keySize` argument of `PK11_KeyGen` (bytes). Mode/padding from the mechanism suffix
  (`_ECB`, `_CBC`, `_CBC_PAD` = CBC+PKCS#7, `_MAC*` = CBC-MAC).
- **The constants rarely sit in a call argument**: raw Cryptoki puts them in an aggregate initializer
  (`CK_MECHANISM mech = {CKM_RC5_CBC_PAD, &params, sizeof(params)}`), a member assignment (`mech.mechanism = CKM_RC5_MAC`),
  an attribute template (`CK_KEY_TYPE t = CKK_RC5`) or a static table; `C_EncryptInit(session, &mech, key)` itself is
  algorithm-agnostic and is called through a `CK_FUNCTION_LIST` pointer (`p11->C_EncryptInit`). NSS's PK11 wrappers do
  take the mechanism as a direct argument: `PK11_GetBestSlot(CKM_RC5_*, ..)`, `PK11_KeyGen(slot, CKM_RC5_KEY_GEN, ..)`,
  `PK11_CreateContextBySymKey(CKM_RC5_*, ..)`, `PK11_ImportSymKey(slot, CKM_RC5_*, ..)`, `PK11_GetBlockSize`,
  `PK11_DoesMechanism`; and `PK11_AlgtagToMechanism(SEC_OID_RC5_CBC_PAD)` (`secoidt.h`, OID 1.2.840.113549.3.9).
- NSS S/MIME policy constants (`ciferfam.h`): `SMIME_RC5PAD_64_16_40`, `SMIME_RC5PAD_64_16_64`, `SMIME_RC5PAD_64_16_128`
  (`<block bits>_<rounds>_<key bits>`) for `NSS_SMIMEUtil_EnableCipher`; NSS's `smimeutil.c` has no RC5 entry, so it fails
  at runtime, but the code states intent.
- NSS softoken compiles RC5 out (`#if NSS_SOFTOKEN_DOES_RC5`), so these calls succeed only against third-party tokens.
- Traps: `CKM_RC2_*`, `CK_RC2_*_PARAMS`, `CKK_RC2`, `CKM_RC4*`, `CKK_RC4`, `SEC_OID_RC2_CBC`, `SEC_OID_RC4`,
  `SMIME_RC2_CBC_*`; module flags `SECMOD_RC5_FLAG` / `PUBLIC_MECH_RC5_FLAG` (`secmod.h`/`utilmodt.h`) only say "module is
  the default for RC5" - match `CKM_RC5_*`, `CKK_RC5`, `CK_RC5_*`, `SEC_OID_RC5_*`, `SMIME_RC5PAD_*`, not `*_RC5_FLAG`.

### LibTomCrypt

Samples: `libtomcrypt/rc5_libtomcrypt.cpp`, `libtomcrypt/not_rc5.cpp`.

- Single include `tomcrypt` (C, `extern "C"`-guarded). `LTC_RC5` is on in the default `tomcrypt_custom.h`. RC5-32 only.
  Rounds 12..24, default 12 (`rc5_desc.default_rounds`; pass 0 for default); key 8..128 bytes.
- Direct functions (symbol names RC5, mode ECB): `rc5_setup(key, keylen_bytes, num_rounds, &skey)`, `rc5_ecb_encrypt`,
  `rc5_ecb_decrypt`, `rc5_done`, `rc5_keysize`, `rc5_test`; key state is the generic `symmetric_key` (union member
  `struct rc5_key rc5`). 1.18.2 takes `symmetric_key *`; develop takes `const symmetric_key *` for ECB - same names.
- Descriptor/registry: `extern const struct ltc_cipher_descriptor rc5_desc` (name field `"rc5"`); `register_cipher(&rc5_desc)`;
  `find_cipher("rc5")` (exact `strcmp`, lowercase only), `find_cipher_any("rc5", ..)`; `rc5_desc.setup(...)`,
  `cipher_descriptor[find_cipher("rc5")]`. The cipher-agnostic consumers take the returned int index: `ecb_start`,
  `cbc_start`, `cfb_start`, `ofb_start`, `ctr_start` (args: `(idx, [IV,] key, keylen, num_rounds, [ctr_mode,] &state)`),
  `omac_init`, `pmac_init`, `xcbc_init`, `eax_*`, `ocb_*`. Mode = the consuming function's name; rounds/keylen = its args.
  Usually the index flows through a variable (`int idx = find_cipher("rc5"); cbc_start(idx, ...)`).
- Traps: `rc6_desc`/`rc6_setup`/`find_cipher("rc6")`, `rc2_desc`/`rc2_setup`/`rc2_setup_ex`, `rc4_stream_*` and the
  PRNG `rc4_desc` (`register_prng(&rc4_desc)`), `register_all_ciphers()` (registers RC5 among all), `find_cipher("aes")`.
  `find_cipher("RC5")` returns -1 (case-sensitive) - judgement call whether to match it (sample lists it as NOT detected).

### Botan 1.10 (legacy)

Samples: `botan/rc5_botan110_legacy.cpp`, `botan/not_rc5.cpp`.

- RC5 was deprecated in Botan 1.11.26 and removed in 1.11.32 (GH #580). Botan 2.x/3.x code cannot use RC5, so an include
  of `botan/rc5` is 1.10-era code by definition.
- Class `Botan::RC5` (`botan/rc5`; `Block_Cipher_Fixed_Params<8, 1, 32>`: 64-bit block, key 1..32 bytes); constructor
  argument = rounds (8..32, multiple of 4, no default); `name()` = `"RC5(<rounds>)"`.
- By string (`botan/lookup`): `Botan::get_block_cipher(spec)`, `Botan::retrieve_block_cipher(spec)`,
  `Botan::get_cipher(spec, key, iv, dir)` / `(spec, key, dir)` / `(spec, dir)`, `Botan::get_mac("CMAC(RC5(12))")`,
  `Botan::have_block_cipher`. Spec: `RC5` (12 rounds) or `RC5(<rounds>)`, then `/<mode>[/<padding>]`: `ECB` (default
  `NoPadding`), `CBC` (default `PKCS7`; `CTS`, `NoPadding`, `OneAndZeros`, `X9.23`), `CTR-BE`, `OFB`, `CFB`, `CFB(<bits>)`,
  `EAX`, `EAX(<tag bits>)`. Exact, case-sensitive. Regex: `^RC5(?:\((\d+)\))?(?:/([A-Z0-9().-]+)(?:/([A-Za-z0-9.]+))?)?$`,
  plus `RC5(` inside `CMAC(...)`.
- Explicit composition: `Botan::CBC_Encryption(new Botan::RC5(12), new Botan::PKCS7_Padding, key, iv)` (`botan/cbc`),
  `Botan::CMAC(new Botan::RC5(12))` (`botan/cmac`).
- Traps: `Botan::RC6`/`"RC6"`, `Botan::RC2`/`"RC2"`, `Botan::ARC4`/`"ARC4"`, unanchored prefixes such as `"RC56/CBC"`,
  lowercase `"rc5"` (unknown to Botan; judgement call, listed as NOT detected).

## Suggested detection rules (LIM config terms, not a config)

- OpenSSL:
  - Methods `Import: openssl/evp` + `Name`: `EVP_rc5_32_12_16_cbc`, `EVP_rc5_32_12_16_ecb`, `EVP_rc5_32_12_16_cfb64`,
    `EVP_rc5_32_12_16_cfb`, `EVP_rc5_32_12_16_ofb` (mode from the suffix). Need to fire on calls AND on bare references
    (function pointer).
  - Methods `Import: openssl/rc5` + `Name`: `RC5_32_set_key`, `RC5_32_ecb_encrypt`, `RC5_32_encrypt`, `RC5_32_decrypt`,
    `RC5_32_cbc_encrypt`, `RC5_32_cfb64_encrypt`, `RC5_32_ofb64_encrypt`. Imports `openssl/rc5` alone is also safe
    (the header has nothing else), but the header is often included without use.
  - MethodsWithArguments `Import: openssl/evp`, `EVP_CIPHER_fetch` (arg 2) and `EVP_get_cipherbyname` (arg 1), Regexp
    case-insensitive `^rc5(?:-(cbc|ecb|cfb|ofb))?$|^1\.2\.840\.113549\.3\.8$`; plus the macro identifiers `SN_rc5_*`,
    `LN_rc5_*` and `NID_rc5_*` as arguments of `EVP_get_cipherbyname`/`EVP_get_cipherbynid`/`OBJ_nid2obj`.
- Crypto++: Imports `cryptopp/rc5` (header defines only RC5); Methods/Class `CryptoPP::RC5`, `CryptoPP::RC5Encryption`,
  `CryptoPP::RC5Decryption` including as a template argument of `CryptoPP::*_Mode<>`, `EAX<>`, `CMAC<>`; mode from the
  outer template name.
- PKCS#11: needs identifier-reference matching, not call matching: `CKM_RC5_KEY_GEN|ECB|CBC|MAC|MAC_GENERAL|CBC_PAD`,
  `CKK_RC5`, `CK_RC5_PARAMS`, `CK_RC5_CBC_PARAMS`, `CK_RC5_MAC_GENERAL_PARAMS`, `SEC_OID_RC5_CBC_PAD`,
  `SMIME_RC5PAD_64_16_*`, from imports `pkcs11`, `pkcs11t`, `p11-kit/pkcs11`, `pk11pub`, `secoid`, `ciferfam`. If only call
  arguments can be matched, MethodsWithArguments on NSS `PK11_GetBestSlot`, `PK11_KeyGen`, `PK11_CreateContextBySymKey`,
  `PK11_ImportSymKey`, `PK11_AlgtagToMechanism`, `PK11_DoesMechanism`, `PK11_GetBlockSize`, `NSS_SMIMEUtil_EnableCipher`
  and Cryptoki `C_GetMechanismInfo` cover `rc5_nss.cpp` but miss most of `rc5_cryptoki.cpp`.
- LibTomCrypt: Methods `Import: tomcrypt` + `Name`: `rc5_setup`, `rc5_ecb_encrypt`, `rc5_ecb_decrypt`, `rc5_done`,
  `rc5_keysize`, `rc5_test`; identifier `rc5_desc` (argument of `register_cipher`, or member access); MethodsWithArguments
  `find_cipher` / `find_cipher_any` arg 1 equal to `rc5`. Do not use Imports `tomcrypt` (umbrella header).
- Botan 1.10: Imports `botan/rc5`; Class `Botan::RC5` (constructor; rounds = arg 1); MethodsWithArguments `Import: botan/lookup`
  `get_block_cipher`/`retrieve_block_cipher`/`get_cipher`/`have_block_cipher` arg 1 with the RC5 regex above; `get_mac` arg 1
  regex `RC5(?:\(\d+\))?` inside `CMAC(...)`.
- Windows CryptoAPI (optional): identifier `CALG_RC5` (`wincrypt`). Apple CDSA (optional): `CSSM_ALGID_RC5`.

## Compile-check status

Each sample was checked with `c++ -std=c++20 -fsyntax-only -Wall` (Apple clang, macOS SDK):
- `openssl/*`: local Homebrew OpenSSL 3.5.2 headers, with a scratch copy of `openssl/configuration.h` that drops the
  `OPENSSL_NO_RC5` define placed first on the include path (Homebrew builds without RC5; without the shim the RC5 files
  compile to empty translation units). Clean; `OPENSSL_SUPPRESS_DEPRECATED` hides the expected `RC5_32_*` deprecation warnings.
- `pkcs11/*`: local Homebrew NSS 3.125 + NSPR headers (`rc5_cryptoki.cpp` uses NSS's `pkcs11.h`) - clean.
- Checked against upstream headers downloaded into a scratch directory (not installed):
  - `cryptopp/*`: Crypto++ 8.9.0 - clean.
  - `libtomcrypt/*`: LibTomCrypt 1.18.2 and `develop` `src/headers` - clean on both.
  - `botan/*`: Botan 1.10.17 headers flattened into `botan/` with a stub `botan/build.h` from `buildh.in` - clean with
    `-std=c++11`, `c++17` and `c++20`.
- Nothing was linked or run. The `CMakeLists.txt` files were not exercised (no Crypto++, LibTomCrypt or Botan 1.10
  package is installed; `botan-1.10` / `libtomcrypt` / `libcrypto++` pkg-config names are as distros ship them).

## Sources

- OpenSSL: local `/opt/homebrew/opt/openssl@3/include/openssl/{evp,rc5,obj_mac,core_names,configuration}.h`;
  https://github.com/openssl/openssl/blob/master/include/openssl/rc5.h ,
  https://github.com/openssl/openssl/blob/master/providers/implementations/include/prov/names.h ,
  https://github.com/openssl/openssl/blob/master/providers/implementations/ciphers/cipher_rc5.c ,
  https://github.com/openssl/openssl/blob/master/crypto/evp/c_allc.c , https://github.com/openssl/openssl/blob/master/Configure
- LibreSSL: https://github.com/libressl/openbsd/blob/master/src/lib/libcrypto/opensslfeatures.h ,
  https://github.com/libressl/openbsd/blob/master/src/lib/libcrypto/evp/evp.h ; BoringSSL: https://github.com/google/boringssl (tree has no rc5)
- Crypto++: https://github.com/weidai11/cryptopp/blob/CRYPTOPP_8_9_0/rc5.h , `seckey.h`, `rc6.h`, `rc2.h`, `arc4.h`
- PKCS#11 / NSS: local `/opt/homebrew/opt/nss/include/nss/{pkcs11t,pk11pub,secoidt,ciferfam,smime,secmod,utilmodt,blapit}.h`;
  https://github.com/nss-dev/nss/blob/master/lib/softoken/pkcs11.c , https://github.com/nss-dev/nss/blob/master/lib/pk11wrap/pk11mech.c ,
  https://github.com/nss-dev/nss/blob/master/lib/smime/smimeutil.c , https://github.com/p11-glue/p11-kit/blob/master/common/pkcs11.h
- LibTomCrypt: https://github.com/libtom/libtomcrypt/blob/develop/src/headers/tomcrypt_cipher.h ,
  https://github.com/libtom/libtomcrypt/blob/develop/src/ciphers/rc5.c , release v1.18.2 tarball
- Botan: https://github.com/randombit/botan/blob/1.10.17/src/block/rc5/rc5.h , `src/block/rc5/rc5.cpp`,
  `src/engine/core_engine/lookup_block.cpp`, `src/engine/core_engine/core_modes.cpp`, `src/libstate/lookup.h`;
  https://github.com/randombit/botan/blob/release-2/doc/old_news.rst (1.11.26 deprecation, 1.11.32 removal)
- Windows: https://github.com/mingw-w64/mingw-w64/blob/master/mingw-w64-headers/include/wincrypt.h
- Apple CDSA: local macOS SDK `Security.framework/Headers/{cssmtype,oidsalg}.h`
- RC5 parameters: RFC 2040 (https://www.rfc-editor.org/rfc/rfc2040)
