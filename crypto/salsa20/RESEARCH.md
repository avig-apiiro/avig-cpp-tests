# Salsa20 (incl. XSalsa20, Salsa20/12, Salsa20/8) from C++ - detection research

## Summary

Salsa20 is Bernstein's ARX stream cipher (eSTREAM profile 1): 20 rounds, 128- or 256-bit key, 64-bit nonce and a
64-bit block counter. The family variants map to the same LIM label, `"algorithm": "Salsa20"`. XSalsa20 uses a
192-bit nonce and a 256-bit key, with an HSalsa20 subkey. Salsa20/12 and Salsa20/8 are the reduced-round versions.
The only existing config is `Python.PyCryptoSalsa20CryptographyAlgorithm.json`. It matches the PyCryptodome module
import plus `Salsa20.new`. It sets no `KeyLength`, because PyCryptodome accepts 16- or 32-byte keys. It does not match
PyNaCl `SecretBox`.

ChaCha20 is the main sibling trap. It shares headers and documentation with Salsa20: libsodium, Crypto++ `chacha.h`
("variant of Salsa20"), Nettle and libgcrypt. ChaCha20 has its own label. Two other constructions contain Salsa20.
NaCl/libsodium `secretbox`/`box` use XSalsa20-Poly1305. scrypt uses the Salsa20/8 core. See [Decisions](#decisions).

Unlike ChaCha20, Salsa20 is **not in OpenSSL, LibreSSL, BoringSSL, wolfSSL, Mbed TLS, Windows CNG, Apple
CommonCrypto, Qt or Poco**. In C++ code it almost always comes from libsodium/NaCl. The variant and key size are in
the symbol name, so detection is mostly by symbol, with string names only for Botan and libgcrypt.

## Decisions

1. **XSalsa20-Poly1305 (`crypto_secretbox_*`, `crypto_box_*`) does NOT count as Salsa20.** This is consistent with
   how LIM treats AEAD constructions:
   - Every `*.ChaCha20CryptographyAlgorithm.json` (8 languages) excludes ChaCha20-Poly1305 and XChaCha20-Poly1305. Those
     have their own `ChaCha20-Poly1305` label. The AEAD is labelled as the construction, not as its stream cipher.
   - The existing Salsa20 config (Python) matches only the bare cipher, not PyNaCl `nacl.secret.SecretBox`.
   - `Python.PyNaClKeyAgreement.json` labels `crypto_box*` only `EC`/`X25519`. Nothing labels its XSalsa20 half.

   The owner approved a separate `XSalsa20-Poly1305` label (the same choice as ChaCha20-Poly1305) instead of widening
   Salsa20. Its research and samples are in [`crypto/xsalsa20-poly1305/`](../xsalsa20-poly1305/RESEARCH.md); box
   encrypt/decrypt calls get that label plus EC/X25519 there. The samples here keep all secretbox/box symbols in
   `not_salsa20.cpp`, because they must not get the Salsa20 label.
2. **scrypt does NOT count.** It is a password KDF that uses the Salsa20/8 core internally. Examples:
   `crypto_pwhash_scryptsalsa208sha256*`, `CryptoPP::Scrypt`, Botan `"Scrypt"`, `GCRY_KDF_SCRYPT`, `EVP_PBE_scrypt`,
   and `"SCRYPT"`. The libsodium name contains `salsa208`, so a substring rule would wrongly match it.
3. **Raw core functions do NOT count (recommended; open decision).** These compute one Salsa20 hash block, or the
   HSalsa20 subkey, with no stream or nonce, and are building blocks (scrypt, custom constructions). Examples:
   `crypto_core_salsa20`, `crypto_core_salsa2012`, `crypto_core_salsa208`, `crypto_core_hsalsa20`,
   `CryptoPP::Salsa20_Core`, `CryptoPP::NaCl::crypto_core_salsa20`, Botan 2 `Salsa20::salsa_core` / `hsalsa20`, and
   LibTomCrypt `xsalsa20_hsalsa20`. This mirrors the ChaCha20 research, which excluded `crypto_core_hchacha20`.
4. **Variants share the label.** XSalsa20, Salsa20/12 and Salsa20/8 are all `Salsa20`, as the task states. This
   matches Node counting `xchacha20`/`chacha8`/`chacha12` as ChaCha20. LIM has no `Rounds`/`Variant` property. The
   samples note `Rounds=`/`Variant=` as information only.
5. **KeyLength.** Set `KeyLength=256` statically only where the API fixes it: all libsodium/NaCl functions, Crypto++
   `XSalsa20`, Nettle `salsa20_256_set_key`, and the generic `crypto_stream`. Use `128` for Nettle
   `salsa20_128_set_key`. Elsewhere the key length is a runtime argument (16 or 32 bytes): Crypto++ `Salsa20`, Botan,
   libgcrypt, Nettle `salsa20_set_key`, LibTomCrypt `salsa20_setup`. Leave it unset or extract it from a literal,
   matching the Python config, which sets no KeyLength.

## Libraries chosen

| Library | Version checked | Header(s) | Why chosen |
|---|---|---|---|
| libsodium | 1.0.23-RELEASE (released); master 1.0.24-dev checked for removals | `sodium.h`; `sodium/crypto_stream_salsa20.h`, `crypto_stream_xsalsa20.h`, `crypto_stream_salsa2012.h`, `crypto_stream_salsa208.h`, `crypto_stream.h` | The way C/C++ code uses Salsa20/XSalsa20 today (NaCl API); packaged on every distro, vcpkg, Conan, Homebrew; by far the most GitHub hits |
| Crypto++ | 8.9.0 (master) | `cryptopp/salsa.h` (Debian: `crypto++/salsa.h`); `cryptopp/naclite.h` | Most used pure-C++ crypto library; template/typedef shapes (`Salsa20::Encryption`, `XSalsa20`) |
| Botan | 3.15.0 (master) and 2.x (`release-2`) | Botan 3: `botan/stream_cipher.h`, `botan/cipher_mode.h`, `botan/ffi.h`; Botan 2: `botan/salsa20.h` | Main modern C++ crypto library; the string-named shape (`"Salsa20"`) |
| libgcrypt | 1.12.2 (Homebrew local) | `gcrypt.h` | GnuPG's library, on every Linux distro; enum-named (`GCRY_CIPHER_SALSA20`, `GCRY_CIPHER_SALSA20R12`) |
| Nettle | 4.0 (Homebrew local) | `nettle/salsa20.h` | GnuTLS's crypto library, on every distro; plain C API with key size and rounds in the function name |

Facts only, no samples (API names verified against headers):
- NaCl / TweetNaCl: same names as libsodium.
- LibTomCrypt: smaller user base than the five above.
- OpenSSL: a negatives-only sample (`openssl/not_salsa20.cpp`), because OpenSSL has no Salsa20 but does have scrypt
  traps.

## Per-library detection facts

### libsodium

- Include: almost always the umbrella `sodium` (`#include <sodium.h>`); per-primitive headers
  `sodium/crypto_stream_salsa20`, `sodium/crypto_stream_xsalsa20`, `sodium/crypto_stream_salsa2012`,
  `sodium/crypto_stream_salsa208`, `sodium/crypto_stream` are also valid. The umbrella covers every primitive, so match
  functions, not the import.
- Named by symbol (C functions in the global namespace, all 32-byte key -> KeyLength=256):
  - Salsa20: `crypto_stream_salsa20(c, clen, n[8], k)`, `crypto_stream_salsa20_xor(c, m, mlen, n, k)`,
    `crypto_stream_salsa20_xor_ic(c, m, mlen, n, uint64_t ic, k)`, `crypto_stream_salsa20_keygen(k)`
  - XSalsa20: `crypto_stream_xsalsa20`, `crypto_stream_xsalsa20_xor`, `crypto_stream_xsalsa20_xor_ic`,
    `crypto_stream_xsalsa20_keygen` (24-byte nonce)
  - generic (= XSalsa20, `crypto_stream_PRIMITIVE "xsalsa20"`): `crypto_stream`, `crypto_stream_xor`,
    `crypto_stream_keygen`
  - Salsa20/12: `crypto_stream_salsa2012`, `crypto_stream_salsa2012_xor`, `crypto_stream_salsa2012_keygen` (no `_xor_ic`;
    not in `--enable-minimal` builds, `#ifndef SODIUM_LIBRARY_MINIMAL`)
  - Salsa20/8: `crypto_stream_salsa208`, `crypto_stream_salsa208_xor`, `crypto_stream_salsa208_keygen`, all
    `__attribute__((deprecated))` since 2017 (1.0.15). The header and functions are **removed on master after 1.0.23**,
    together with `crypto_core_salsa208`. Existing code still uses them, so keep detecting them.
  - Size queries and constants are not uses: `crypto_stream_salsa20_keybytes()`, `_noncebytes()`,
    `_messagebytes_max()`, `crypto_stream_salsa20_KEYBYTES`, `_NONCEBYTES`, `crypto_stream_KEYBYTES`, and the same for
    each variant. `crypto_stream_primitive()` is not a use either.
- Properties: only KeyLength=256; the variant is in the name.
- C++ shapes: a function pointer `&crypto_stream_xsalsa20_xor` stored in a member, and a `constexpr std::array` of
  `&crypto_stream_salsa20_xor` / `&crypto_stream_salsa2012_xor`. Both are references without a call.
- Traps:
  - `crypto_secretbox_*` and `crypto_secretbox_xsalsa20poly1305*` (incl. NaCl legacy `crypto_secretbox` /
    `crypto_secretbox_open`): `XSalsa20-Poly1305` label (`crypto/xsalsa20-poly1305`).
  - `crypto_box_*` and `crypto_box_curve25519xsalsa20poly1305_*`, `crypto_box_seal*`. These contain `xsalsa20`
    (`XSalsa20-Poly1305` + EC for encrypt/decrypt calls, EC only for keypair/beforenm).
  - `crypto_pwhash_scryptsalsa208sha256*` (contains `salsa208`).
  - `crypto_core_salsa20`, `crypto_core_salsa2012`, `crypto_core_salsa208`, `crypto_core_hsalsa20`.
  - `crypto_stream_chacha20*`, `crypto_stream_xchacha20*`.

  Safe name rule: `^crypto_stream(_x?salsa20(_xor(_ic)?|_keygen)?|_salsa20(12|8)(_xor|_keygen)?|_xor|_keygen)?$`.
  `crypto_stream` alone must match only as an exact name.

### NaCl / TweetNaCl (facts only)

- Original NaCl: includes `crypto_stream_salsa20`, `crypto_stream_xsalsa20`, `crypto_stream_salsa2012`,
  `crypto_stream_salsa208`, `crypto_stream`. The names match libsodium except `_xor_ic` and `_keygen`.
- TweetNaCl: one header `tweetnacl` (`#include "tweetnacl.h"`), which uses macros: `crypto_stream` ->
  `crypto_stream_xsalsa20` -> `crypto_stream_xsalsa20_tweet`, `crypto_stream_xor` -> `crypto_stream_xsalsa20_xor` ->
  `crypto_stream_xsalsa20_tweet_xor`, `crypto_stream_salsa20` -> `crypto_stream_salsa20_tweet`,
  `crypto_stream_salsa20_xor` -> `crypto_stream_salsa20_tweet_xor`. Source code shows the unexpanded names, the same
  as libsodium. The `*_tweet*` forms appear only if called directly. `crypto_core` -> `crypto_core_salsa20` (trap).
- Rule: same Methods as libsodium under Imports `tweetnacl` (and the NaCl per-primitive headers); add the `_tweet`
  spellings if wanted.

### Crypto++

- Include: `cryptopp/salsa` (vcpkg, Homebrew, upstream install), `crypto++/salsa` (Debian/Ubuntu), or bare `salsa`.
- Named by symbol (namespace `CryptoPP`):
  - `CryptoPP::Salsa20`: `VariableKeyLength<32,16,32,16,UNIQUE_IV,8>`, so the key is 16 or 32 bytes at runtime and the
    IV is 8 bytes. `StaticAlgorithmName()` returns `"Salsa20"`.
  - `CryptoPP::XSalsa20`: `FixedKeyLength<32,UNIQUE_IV,24>`, so KeyLength=256 and the IV is 24 bytes.
  - Each is used through its nested typedef `::Encryption` / `::Decryption` (same type, an additive stream cipher).
    Constructors: default or `(key, keylen, iv)`. Keying: `SetKeyWithIV(key, len, iv[, ivlen])`, `SetKey(key, len,
    params)`, or `SetKeyWithRounds(key, len, rounds)` plus `Resynchronize(iv, ivlen)`.
  - Rounds: 20 by default. Rounds 12 or 8 come only from `Name::Rounds()` in the `NameValuePairs`: `SetKey(key, len,
    MakeParameters(Name::Rounds(), 12)(Name::IV(), ConstByteArrayParameter(iv, 8)))` or `SetKeyWithRounds(key, len, 8)`.
    Any other value throws `InvalidRounds`. There are no Salsa20/12 or Salsa20/8 class names, so Salsa20/12 is only
    visible as an argument (optional extraction).
- NaCl lite (`cryptopp/naclite`, namespace `CryptoPP::NaCl`, since 6.0): `crypto_stream`, `crypto_stream_xor`
  (XSalsa20), `crypto_stream_salsa20`, `crypto_stream_salsa20_xor` (Salsa20); all take a 32-byte key. Traps in the same
  header: `crypto_secretbox`, `crypto_secretbox_open`, `crypto_box*`, `crypto_core_salsa20`, `crypto_core_hsalsa20`.
- C++ shapes:
  - `using NonceStream = CryptoPP::XSalsa20; NonceStream::Encryption e;`
  - `std::make_unique<CryptoPP::Salsa20::Encryption>()`
  - a template argument `StreamEnvelope<CryptoPP::Salsa20>` with `typename CIPHER::Encryption` inside
  - `auto dec = CryptoPP::XSalsa20::Decryption(...)`
  - the cipher passed to `StreamTransformationFilter`
- Traps:
  - `CryptoPP::Salsa20_Core(word32*, rounds)`, a free function in `salsa.h` used by scrypt.
  - `CryptoPP::Scrypt` (`cryptopp/scrypt`).
  - `CryptoPP::ChaCha`, `ChaChaTLS`, `XChaCha20` (`cryptopp/chacha`).
  - `Salsa20::StaticAlgorithmName()` and `XSalsa20::IV_LENGTH` (queries).
  - Class names: match `Salsa20` and `XSalsa20` exactly. `Salsa20_Info`, `Salsa20_Policy` and `XSalsa20_Policy` are
    implementation details.

### Botan

- Botan 3: the `Salsa20` class header is internal. Salsa20 is **only named by a string**:
  - `Botan::StreamCipher::create(spec, provider = "")`, `Botan::StreamCipher::create_or_throw(spec, provider = "")`.
    Include `botan/stream_cipher`.
  - `Botan::Cipher_Mode::create(spec, Botan::Cipher_Dir::Encryption|Decryption)` and `create_or_throw(...)`. Include
    `botan/cipher_mode`. A spec without `/` is forwarded to `StreamCipher::create`.
  - C FFI `botan_cipher_init(&c, "Salsa20", BOTAN_CIPHER_INIT_FLAG_ENCRYPT|DECRYPT)`. Include `botan/ffi`.
- Accepted spec: exactly `"Salsa20"`, an exact case-sensitive `algo_spec == "Salsa20"` in `stream_cipher.cpp`. Botan
  has no `"XSalsa20"`, `"Salsa20(12)"` or `"Salsa20/8"`, and `create` returns `nullptr` for them. Regex: `^Salsa20$`.
- XSalsa20 is the same object with a 24-byte IV (`valid_iv_length`: 0, 8, 24). It is visible only at runtime.
- Always 20 rounds. Key: `Key_Length_Specification(16, 32, 16)`, a runtime `set_key` size.
- Botan 2: `#include <botan/salsa20.h>`. `Botan::Salsa20` is a public class with an implicit default constructor:
  `Botan::Salsa20 s;`, `std::make_unique<Botan::Salsa20>()`, `new Botan::Salsa20`, or a data member. The factory uses
  `req.algo_name() == "Salsa20"`, so Botan 2 also accepts `"Salsa20(12)"` and silently builds 20-round Salsa20.
  `Botan::Salsa20::salsa_core(out, in, rounds)` and `Botan::Salsa20::hsalsa20(...)` are public static helpers (traps).
  A rule on Class `Botan::Salsa20` must match the constructor or type use, not these statics.
- Traps:
  - `PasswordHashFamily::create("Scrypt")` / `create_or_throw("Scrypt")` (`botan/pwdhash`).
  - `Botan::Scrypt`, `Botan::Scrypt_Family`, and the deprecated free function `Botan::scrypt(...)` (`botan/scrypt`).
  - FFI `botan_pwdhash("Scrypt", ...)` and the deprecated `botan_scrypt(...)`.
  - `"ChaCha20"` / `"ChaCha(20)"`.

### libgcrypt

- Include: `gcrypt`.
- Named by an enum argument: `gcry_cipher_open(&h, GCRY_CIPHER_SALSA20 /*313*/, GCRY_CIPHER_MODE_STREAM, flags)` and
  `GCRY_CIPHER_SALSA20R12 /*314*/` (Salsa20/12). A stream cipher works only with `GCRY_CIPHER_MODE_STREAM`, so the
  algorithm constant alone identifies the use.
- Named by a string: `gcry_cipher_map_name("SALSA20")` / `"SALSA20R12"`. The lookup uses `stricmp`, so it is
  case-insensitive, with no aliases and no OIDs. Regex `(?i)^SALSA20(R12)?$`.
- Properties: key is 16 or 32 bytes from the `gcry_cipher_setkey` keylen argument (runtime); IV is 8 bytes. No XSalsa20,
  no Salsa20/8.
- Traps:
  - `gcry_kdf_derive(..., GCRY_KDF_SCRYPT, ...)`.
  - `GCRY_CIPHER_CHACHA20`, which uses the same mode constant.
  - `gcry_cipher_get_algo_keylen(GCRY_CIPHER_SALSA20)`, `gcry_cipher_algo_name(...)`. These are metadata queries
    without a handle. Match the constant only as an argument of `gcry_cipher_open` (or a constant that flows into it).

### Nettle

- Include: `nettle/salsa20`.
- Named by symbol (C functions; each public name is a `#define` to a `nettle_`-prefixed symbol, so code may spell
  either form). The C++ extractor sees the unexpanded name in source.
  - `salsa20_128_set_key(ctx, key)` -> KeyLength=128; `salsa20_256_set_key(ctx, key)` -> KeyLength=256;
    `salsa20_set_key(ctx, length, key)` -> length 16/32 at runtime (`SALSA20_128_KEY_SIZE` /
    `SALSA20_256_KEY_SIZE` / `SALSA20_KEY_SIZE` macros when literal).
  - `salsa20_set_nonce(ctx, nonce[8])`, `salsa20_crypt(ctx, len, dst, src)` (20 rounds),
    `salsa20r12_crypt(ctx, len, dst, src)` (Salsa20/12). The context type is `struct salsa20_ctx`.
- No XSalsa20, no Salsa20/8, and no `nettle_cipher` meta object for Salsa20 in `nettle-meta.h`. Nettle has no scrypt.
- C++ shapes: a function pointer `&salsa20_crypt` stored in a member.
- Traps: `chacha_*` in `nettle/chacha` (same layout); a `salsa20_ctx` declared but never keyed.

### LibTomCrypt (facts only)

- Include: `tomcrypt` (umbrella). Guarded by `LTC_SALSA20` / `LTC_XSALSA20`.
- `salsa20_setup(salsa20_state*, key, keylen /*16|32*/, int rounds /*0 => 20; even*/)`,
  `salsa20_ivctr64(st, iv[8], ivlen, counter)`, `salsa20_crypt(st, in, inlen, out)`, `salsa20_keystream`,
  `salsa20_done`.
- One-shot `salsa20_memory(key, keylen, rounds, iv, ivlen, counter, in, inlen, out)`.
- XSalsa20: `xsalsa20_setup(st, key, keylen /*32*/, nonce, noncelen /*24*/, rounds)`, `xsalsa20_memory(...)`.
- Rounds are a runtime argument, often a literal (8/12/20).
- Traps: `xsalsa20_hsalsa20` (HSalsa20), and the self-tests `salsa20_test` / `xsalsa20_test`.
- `salsa20_crypt` is also a Nettle name (a macro), with a different signature. Both are Salsa20, so the clash is
  harmless, but scope the Methods by Import.

### Not implemented (verified)

- OpenSSL 3.5.2 / LibreSSL / BoringSSL: no Salsa20 symbol, NID or provider name. `EVP_CIPHER_fetch(NULL, "Salsa20",
  NULL)` returns NULL. scrypt traps: `EVP_PBE_scrypt`, `EVP_KDF_fetch(..., "SCRYPT")` / `OSSL_KDF_NAME_SCRYPT`,
  `EVP_PKEY_SCRYPT`, `EVP_PKEY_CTX_set1_scrypt_salt`.
- wolfSSL: no Salsa20 cipher. Only `wc_scrypt` in `wolfcrypt/src/pwdbased.c` (trap).
- Mbed TLS / TF-PSA-Crypto: none.
- Windows CNG / CryptoAPI, Apple CommonCrypto, Qt, Poco::Crypto, Monocypher: none.

## Cross-library traps (must NOT match Salsa20)

- XSalsa20-Poly1305 secretbox/box (decision 1): the `XSalsa20-Poly1305` label, see `crypto/xsalsa20-poly1305/`.
- scrypt everywhere (decision 2), including `crypto_pwhash_scryptsalsa208sha256`, which contains `salsa208`.
- Core functions: `crypto_core_salsa20*`, `crypto_core_hsalsa20`, `Salsa20_Core`, Botan `salsa_core`/`hsalsa20`,
  `xsalsa20_hsalsa20` (decision 3).
- The whole ChaCha20 family: `crypto_stream_chacha20*`, `CryptoPP::ChaCha*`, `"ChaCha20"`, `GCRY_CIPHER_CHACHA20`,
  `chacha_*`, `EVP_chacha20`.
- Size and name queries: `*_KEYBYTES`, `*_keybytes()`, `crypto_stream_primitive()`, `StaticAlgorithmName()`,
  `gcry_cipher_get_algo_keylen`.
- Unanchored substrings: `salsa20` appears in `crypto_box_curve25519xsalsa20poly1305`,
  `crypto_secretbox_xsalsa20poly1305`, `scryptsalsa208sha256`, and in user identifiers (`salsa20_state`,
  `salsa20_like_mix`). Never use a `(?i)salsa` substring rule.

## Suggested detection rules (sketch, not a config)

- Language `CPlusPlus`; Types `["EncryptionAlgorithm"]`; `AdditionalProperties: {"algorithm": "Salsa20"}`. Add
  `"KeyLength": "256"` only in a config that contains nothing but fixed-256 APIs (the libsodium/NaCl config), or
  extract it per call.
- Use `Imports` alone only for headers that hold nothing but Salsa20-family stream functions:
  - `sodium/crypto_stream_salsa20`, `sodium/crypto_stream_xsalsa20`, `sodium/crypto_stream_salsa2012`,
    `sodium/crypto_stream_salsa208`, `sodium/crypto_stream`
  - `cryptopp/salsa` and `crypto++/salsa` (these also declare `Salsa20_Core`, which is harmless as an import hit)
  - `nettle/salsa20`
  - Botan 2 `botan/salsa20`
- Never import-match `sodium`, `tweetnacl`, `cryptopp/naclite`, `botan/stream_cipher`, `botan/cipher_mode`,
  `botan/ffi`, `gcrypt` or `tomcrypt`.

| Library | Methods (Import + Class + Name) | Arguments (string/enum named) |
|---|---|---|
| libsodium | `sodium` (+ per-primitive headers above) + the 17 functions: `crypto_stream_salsa20`, `_salsa20_xor`, `_salsa20_xor_ic`, `_salsa20_keygen`, `crypto_stream_xsalsa20`, `_xsalsa20_xor`, `_xsalsa20_xor_ic`, `_xsalsa20_keygen`, `crypto_stream`, `crypto_stream_xor`, `crypto_stream_keygen`, `crypto_stream_salsa2012`, `_salsa2012_xor`, `_salsa2012_keygen`, `crypto_stream_salsa208`, `_salsa208_xor`, `_salsa208_keygen` (call or address-of) | - |
| TweetNaCl / NaCl | `tweetnacl` (and NaCl `crypto_stream_*` headers) + `crypto_stream`, `crypto_stream_xor`, `crypto_stream_salsa20`, `crypto_stream_salsa20_xor`, `crypto_stream_xsalsa20`, `crypto_stream_xsalsa20_xor` (+ `_tweet` spellings) | - |
| Crypto++ | `cryptopp/salsa` (+ `crypto++/salsa`, `salsa`) + Class `CryptoPP::Salsa20` / `CryptoPP::XSalsa20`, Name `Encryption` / `Decryption`; also bare type references (template args, `using`, `make_unique`). `cryptopp/naclite` + Class/namespace `CryptoPP::NaCl` Names `crypto_stream`, `crypto_stream_xor`, `crypto_stream_salsa20`, `crypto_stream_salsa20_xor` | optional: `Name::Rounds()` value / `SetKeyWithRounds` arg 3 -> rounds |
| Botan 3 | `botan/stream_cipher` + Class `Botan::StreamCipher` Names `create`, `create_or_throw`; `botan/cipher_mode` + Class `Botan::Cipher_Mode` same Names; `botan/ffi` + `botan_cipher_init` | arg 1 (FFI: arg 2) matching `^Salsa20$` (case-sensitive) |
| Botan 2 | `botan/salsa20` + Class `Botan::Salsa20` constructor / type use (not `salsa_core`, `hsalsa20`) | - |
| libgcrypt | `gcrypt` + `gcry_cipher_open` | arg 2 identifier `GCRY_CIPHER_SALSA20` or `GCRY_CIPHER_SALSA20R12`; `gcry_cipher_map_name` arg 1 matching `(?i)^SALSA20(R12)?$` |
| Nettle | `nettle/salsa20` + `salsa20_set_key`, `salsa20_128_set_key`, `salsa20_256_set_key`, `salsa20_crypt`, `salsa20r12_crypt` (and `nettle_` spellings; `salsa20_set_nonce` optional) | `salsa20_set_key` arg 2 literal `16`/`32`/`SALSA20_128_KEY_SIZE`/`SALSA20_256_KEY_SIZE` -> KeyLength; `_128_`/`_256_` in the name -> KeyLength |
| LibTomCrypt | `tomcrypt` + `salsa20_setup`, `salsa20_memory`, `xsalsa20_setup`, `xsalsa20_memory` (+ `salsa20_crypt`, `salsa20_keystream`) | `salsa20_setup` arg 3 literal 16/32 -> KeyLength |

Notes for the C++ extractor:

- Most hits are C free functions included through an umbrella header (`sodium.h`). The Methods `Import` must accept
  every header a user may include for the same function.
- Some shapes reference the symbol without calling it:
  - function pointers: `&crypto_stream_xsalsa20_xor` in a member, a `constexpr std::array` of `&crypto_stream_*_xor`,
    `&salsa20_crypt`
  - template arguments: `StreamEnvelope<CryptoPP::Salsa20>`
  - `using` aliases
- Nettle names are macros, so the source shows `salsa20_crypt` while the linked symbol is `nettle_salsa20_crypt`.
  Match both.
- Constant propagation cases, marked "stretch" in the samples:
  - `constexpr const char *kStreamAlgo = "Salsa20"; StreamCipher::create_or_throw(kStreamAlgo)` (Botan)
  - `constexpr int kStreamAlgo = GCRY_CIPHER_SALSA20; gcry_cipher_open(&h, kStreamAlgo, ...)` (libgcrypt)
- XSalsa20 in Botan (24-byte IV) and Salsa20/12 / Salsa20/8 in Crypto++ (`Name::Rounds()`) are visible only through
  runtime arguments. The label is the same, so this only matters if a variant property is ever added.

## Files and compile checks

All checked with `c++ -std=c++20 -fsyntax-only -Wall`. The checks fall into three groups.

- Real installed headers:
  - `libgcrypt/salsa20_gcrypt.cpp`, `libgcrypt/not_salsa20.cpp` (libgcrypt 1.12.2, Homebrew)
  - `nettle/salsa20_nettle.cpp`, `nettle/not_salsa20.cpp` (Nettle 4.0, Homebrew)
  - `openssl/not_salsa20.cpp` (OpenSSL 3.5.2, Homebrew)
- Real upstream headers from shallow clones in a scratch dir (headers only, nothing built or installed):
  - `libsodium/salsa20_sodium.cpp`, `libsodium/not_salsa20.cpp`: libsodium `1.0.23-RELEASE`, with `version.h`
    generated by hand from `version.h.in`. `salsa20_sodium.cpp` fails against master (1.0.24-dev) because
    `crypto_stream_salsa208*` was removed there; that is expected.
  - `cryptopp/salsa20_cryptopp.cpp`, `cryptopp/salsa20_naclite.cpp`, `cryptopp/not_salsa20.cpp`: Crypto++ master 8.9.0.
- Hand-written stubs transcribed from upstream declarations (signatures only), because Botan headers need a
  configure-generated `build.h`:
  - all of `botan/*`
  - stubs for `stream_cipher.h`, `cipher_mode.h`, `ffi.h` (+ `botan_pwdhash`, `botan_scrypt`), `pwdhash.h`,
    `scrypt.h`, and Botan 2 `salsa20.h`
  - `botan/not_salsa20.cpp` mixes Botan 2 (`botan/salsa20.h` statics) and Botan 3 traps, so it compiles against no
    single real Botan version.

The `CMakeLists.txt` files were not run.

## Sources

- libsodium:
  - https://github.com/jedisct1/libsodium/tree/1.0.23-RELEASE/src/libsodium/include/sodium (`crypto_stream_salsa20.h`,
    `crypto_stream_xsalsa20.h`, `crypto_stream_salsa2012.h`, `crypto_stream_salsa208.h`, `crypto_stream.h`,
    `crypto_secretbox*.h`, `crypto_box*.h`, `crypto_core_*salsa*.h`, `crypto_pwhash_scryptsalsa208sha256.h`, `sodium.h`)
  - master `src/libsodium/include/sodium.h` (salsa208 removed)
  - ChangeLog
  - commit 91233a0143 "Tag salsa208 as deprecated"
- TweetNaCl: https://tweetnacl.cr.yp.to/20140427/tweetnacl.h ; NaCl: https://nacl.cr.yp.to/stream.html
- Crypto++: https://github.com/weidai11/cryptopp/blob/master/salsa.h , salsa.cpp (`CipherSetKey` rounds check),
  naclite.h, scrypt.h/.cpp, argnames.h, cryptlib.h (`SetKeyWithRounds`)
- Botan:
  - https://github.com/randombit/botan/blob/master/src/lib/stream/stream_cipher.cpp
  - src/lib/stream/salsa20/{salsa20.h,salsa20.cpp,info.txt}
  - src/lib/modes/cipher_mode.cpp
  - src/lib/pbkdf/{pwdhash.h,scrypt/scrypt.h}
  - src/lib/ffi/ffi.h
  - `release-2` branch: src/lib/stream/{stream_cipher.cpp,salsa20/salsa20.h}, src/lib/pbkdf/scrypt/scrypt.h
- libgcrypt: `/opt/homebrew/include/gcrypt.h` (1.12.2); https://github.com/gpg/libgcrypt/blob/master/cipher/salsa20.c ,
  cipher/cipher.c (`stricmp` name lookup)
- Nettle: `/opt/homebrew/include/nettle/salsa20.h`, `nettle-meta.h` (4.0)
- LibTomCrypt: https://github.com/libtom/libtomcrypt/blob/develop/src/headers/tomcrypt_cipher.h ,
  src/stream/salsa20/{salsa20_setup.c,xsalsa20_setup.c}
- OpenSSL: `/opt/homebrew/opt/openssl@3/include/openssl/{evp,kdf,core_names}.h` (3.5.2)
- wolfSSL: GitHub code search `salsa repo:wolfSSL/wolfssl` -> only `wolfcrypt/src/pwdbased.c`
- LIM parity: `src/Lim.Common/Resources/FrameworkUsagesExtractors/Python.PyCryptoSalsa20CryptographyAlgorithm.json`,
  `*.ChaCha20CryptographyAlgorithm.json`, `*.ChaCha20Poly1305CryptographyAlgorithm.json`,
  `Python.PyNaClKeyAgreement.json`
