# XSalsa20-Poly1305 (NaCl secretbox / box) from C++ - detection research

## Summary

XSalsa20-Poly1305 is the authenticated encryption of Bernstein's NaCl: the XSalsa20 stream cipher (Salsa20 with a
192-bit nonce and an HSalsa20 subkey) plus a Poly1305 one-time MAC keyed from the first keystream block. Key is 256
bits, nonce 192 bits, tag 128 bits. It is what `crypto_secretbox` means in NaCl, TweetNaCl, libsodium, Crypto++'s
`CryptoPP::NaCl` and Botan's `Botan::Sodium` (`crypto_secretbox_PRIMITIVE` = `"xsalsa20poly1305"`). `crypto_box`
(`crypto_box_PRIMITIVE` = `"curve25519xsalsa20poly1305"`) is X25519 key agreement, an HSalsa20 key derivation, and the
same XSalsa20-Poly1305 on the payload.

It maps to the new LIM label **`XSalsa20-Poly1305`** (`"algorithm": "XSalsa20-Poly1305"`, `KeyLength=256`), approved by
the owner. No config in any language uses it yet. The Salsa20 research (`crypto/salsa20/RESEARCH.md`, decision 1)
decided that secretbox is not `Salsa20`, by analogy with `ChaCha20` vs `ChaCha20-Poly1305`: an AEAD is labelled as the
construction, not as its stream cipher. It proposed this label. This directory is the research for it.

The algorithm exists only in the NaCl family of APIs. Every shape is a **C-style free function named by symbol**. No
library selects it by a string or enum argument, and no library has a class or template for it. Detection is a list
of function names gated by include.

## Decisions

1. **secretbox counts, in every spelling.** That covers the generic `crypto_secretbox_*` names, the explicit
   `crypto_secretbox_xsalsa20poly1305*` names, the NaCl padding API (`crypto_secretbox` / `crypto_secretbox_open`),
   the libsodium `_easy` / `_detached` API, and `_keygen`. The generic name is fixed to XSalsa20-Poly1305 in every
   library listed (a `#define` or inline forward in libsodium, TweetNaCl, NaCl and Botan; a direct implementation in
   Crypto++).
2. **box: report both labels on the calls that encrypt or decrypt; key-only calls are EC only.**
   - Encrypting/decrypting calls get `XSalsa20-Poly1305` here and `EC` (`Curve=X25519`) from the EC config
     (`crypto/ec/RESEARCH.md`, libsodium section). The calls are `crypto_box`, `crypto_box_open`, `_easy`,
     `_open_easy`, `_detached`, `_open_detached`, all `_afternm` forms, `crypto_box_seal` / `_seal_open`, and the
     explicit `crypto_box_curve25519xsalsa20poly1305` / `_open` / `_afternm` / `_open_afternm`.
   - `crypto_box_keypair`, `crypto_box_seed_keypair`, `crypto_box_beforenm` and their explicit
     `crypto_box_curve25519xsalsa20poly1305_*` names get only EC. They make X25519 keys or the HSalsa20-derived
     shared key, and encrypt nothing.
   - Why both labels: libsodium's `crypto_box_easy.c` implements every box encrypt/decrypt as `crypto_box_beforenm` +
     `crypto_secretbox_detached` / `crypto_secretbox_open_detached`. A CBOM that lists only X25519 for
     `crypto_box_easy` hides the symmetric cipher that actually protects the data.
   - `Python.PyNaClKeyAgreement.json` labels the box functions EC only because no symmetric label existed. The
     Salsa20 research noted that "nothing labels its XSalsa20 half". It is a gap, not a decision against.
   - Parity: the owner confirmed that `crypto_box_curve25519xchacha20poly1305_*` counts as ChaCha20-Poly1305, and the
     EC research counts the same functions as EC. That is the same two-label treatment.
   - A LIM config carries one `algorithm`, so this needs two configs that list the same function: the EC one and
     this one. Check that the C++ extractor reports a usage per matching config. `Cpp.libsodium.json` (Imports
     `sodium`, type `Encryption`) already coexists with other configs on the same include, which suggests it does.
   - Inconsistency to resolve: `crypto/chacha20-poly1305/libsodium/secretstream_secretbox_box.cpp` lists
     `crypto_box_curve25519xchacha20poly1305_keypair` as an expected ChaCha20-Poly1305 usage. Under this decision a
     keypair call is EC only. Align the two labels one way or the other; the recommendation is to drop `_keypair`
     (and `_seed_keypair`, `_beforenm`) from the AEAD label in both.
3. **Sealed box counts.** `crypto_box_seal` / `crypto_box_seal_open` (libsodium only) add an ephemeral X25519 key and a
   BLAKE2b-derived nonce around `crypto_box_easy` / `crypto_box_open_easy` (`crypto_box_seal.c`).
4. **Not this label** (owner-confirmed where noted):
   - `crypto_secretbox_xchacha20poly1305_*` and `crypto_box_curve25519xchacha20poly1305_*` are ChaCha20-Poly1305
     (owner-confirmed).
   - `crypto_secretstream_xchacha20poly1305_*` is ChaCha20-Poly1305.
   - The bare XSalsa20 stream (`crypto_stream_xsalsa20*`, generic `crypto_stream`, `crypto_stream_xor`) is Salsa20.
   - Bare Poly1305 (`crypto_onetimeauth*`) is a MAC, not encryption.
   - The HSalsa20 core (`crypto_core_hsalsa20`) is a building block.
   - A hand-composed XSalsa20 stream plus a Poly1305 MAC (Crypto++ `XSalsa20` + `Poly1305TLS`, Botan `"Salsa20"` +
     `"Poly1305"`) names no construction. It gets Salsa20 from the stream cipher and is a known miss for this label.
5. **KeyLength=256 is static.** Every API takes a fixed 32-byte key: `crypto_secretbox_KEYBYTES` = 32, and
   `crypto_box_BEFORENMBYTES` = 32 for the derived box key. Put `"KeyLength": "256"` in `AdditionalProperties`.
6. **CryptoFunction (optional, for CBOM).** The function name gives it statically:
   - `encrypt`: `crypto_secretbox`, `*_easy`, `*_detached`, `*_afternm`, `crypto_box`, `crypto_box_seal`,
     `crypto_*_xsalsa20poly1305`
   - `decrypt`: every `*_open*`
   - `keygen`: `crypto_secretbox_keygen`, `crypto_secretbox_xsalsa20poly1305_keygen`

   Other languages add it with a `*CryptoFunctionEnhancer.json` (`MethodToValue` + `FixedValue`). The samples note it
   per line.

## Libraries chosen

Only NaCl-family APIs implement XSalsa20-Poly1305, so this is every C/C++ library that has it, plus one trap library.

| Library | Version checked | Header(s) | Why chosen |
|---|---|---|---|
| libsodium | 1.0.23-RELEASE (headers), master `sodium.h` | `sodium.h`; `sodium/crypto_secretbox.h`, `sodium/crypto_secretbox_xsalsa20poly1305.h`, `sodium/crypto_box.h`, `sodium/crypto_box_curve25519xsalsa20poly1305.h` | The way C/C++ code uses secretbox/box today; on every distro, vcpkg, Conan and Homebrew; by far the most GitHub hits |
| NaCl / TweetNaCl | nacl-20110221 (`PROTOTYPES.c`, `PROTOTYPES.cpp`, `MACROS`); TweetNaCl 20140427 | NaCl: `crypto_secretbox.h`, `crypto_box.h` (Debian `libnacl-dev`: `nacl/crypto_box.h`); `tweetnacl.h` | The original API, the only one with a **C++ `std::string` interface**; TweetNaCl is widely vendored as one `.c`/`.h` pair |
| Crypto++ | 8.9.0 | `cryptopp/naclite.h` (Debian `crypto++/naclite.h`) | Most used pure-C++ library; ships the TweetNaCl API in namespace `CryptoPP::NaCl` |
| Botan | 3.14.1 headers (master 3.15.0-dev checked), API since 2.11 | `botan/sodium.h` | Main modern C++ library; its `Botan::Sodium` namespace re-implements the libsodium secretbox/box API |
| Monocypher | 4.0.3, 3.1.3, 2.0.6, 1.x, 0.x | `monocypher.h` | **Trap only.** NaCl-like API and naming, but XChaCha20-Poly1305 and no Salsa20 at all |

Facts only, no samples: HACL* (`Hacl_NaCl.h`). See [Other libraries](#other-libraries).

## Per-library detection facts

### libsodium

- Include: almost always the umbrella `sodium` (`#include <sodium.h>`). The per-primitive headers
  `sodium/crypto_secretbox`, `sodium/crypto_secretbox_xsalsa20poly1305`, `sodium/crypto_box` and
  `sodium/crypto_box_curve25519xsalsa20poly1305` are valid but rare. The umbrella covers everything, so match
  functions, not the import.
- All C functions in the global namespace (`extern "C"`), named by symbol, `KeyLength=256`.
- secretbox (`crypto_secretbox.h`; generic names fixed to xsalsa20poly1305):
  - `crypto_secretbox_easy(c, m, mlen, n[24], k[32])`, `crypto_secretbox_open_easy(m, c, clen, n, k)`
  - `crypto_secretbox_detached(c, mac[16], m, mlen, n, k)`,
    `crypto_secretbox_open_detached(m, c, mac, clen, n, k)`
  - `crypto_secretbox_keygen(k)`
  - NaCl padding API: `crypto_secretbox(c, m, mlen, n, k)`, `crypto_secretbox_open(m, c, clen, n, k)`
- secretbox, explicit (`crypto_secretbox_xsalsa20poly1305.h`): `crypto_secretbox_xsalsa20poly1305`,
  `crypto_secretbox_xsalsa20poly1305_open` (NaCl padding API), and `crypto_secretbox_xsalsa20poly1305_keygen`. There
  are no explicit `_easy` / `_detached` names.
- box, encrypt/decrypt (`crypto_box.h`), XSalsa20-Poly1305 + EC:
  - `crypto_box_easy(c, m, mlen, n, pk, sk)`, `crypto_box_open_easy`
  - `crypto_box_detached`, `crypto_box_open_detached`
  - `crypto_box_easy_afternm(c, m, mlen, n, k)`, `crypto_box_open_easy_afternm`, `crypto_box_detached_afternm`,
    `crypto_box_open_detached_afternm`
  - `crypto_box_seal(c, m, mlen, pk)`, `crypto_box_seal_open(m, c, clen, pk, sk)`
  - NaCl padding API: `crypto_box`, `crypto_box_open`, `crypto_box_afternm`, `crypto_box_open_afternm`
- box, explicit (`crypto_box_curve25519xsalsa20poly1305.h`), XSalsa20-Poly1305 + EC:
  `crypto_box_curve25519xsalsa20poly1305`, `_open`, `_afternm`, `_open_afternm`.
- EC only (not this label): `crypto_box_keypair`, `crypto_box_seed_keypair`, `crypto_box_beforenm`,
  `crypto_box_curve25519xsalsa20poly1305_keypair`, `_seed_keypair`, `_beforenm`.
- Not uses:
  - size macros and getters: `*_KEYBYTES`, `*_NONCEBYTES`, `*_MACBYTES`, `*_ZEROBYTES`, `*_BOXZEROBYTES`,
    `*_BEFORENMBYTES`, `*_SEALBYTES`, `*_MESSAGEBYTES_MAX`, and the `*bytes()` / `*_messagebytes_max()` functions
  - the name queries `crypto_secretbox_primitive()` and `crypto_box_primitive()`
- Availability: secretbox and box (xsalsa) are in every build, including `--enable-minimal`. Only the xchacha
  variants are behind `SODIUM_LIBRARY_MINIMAL`. Nothing here is deprecated in 1.0.23 or removed on master.
- C++ shapes in the samples:
  - calls inside a RAII class (constructor calls `_keygen`, members call `_easy` / `_open_easy`, `std::optional`
    result)
  - function pointers with no call (`static const SealFn kSeal = &crypto_secretbox_easy;`, and `= crypto_secretbox_open_easy;`
    without `&`)
  - an address inside a `constexpr std::array`
  - a call inside a static member of a policy struct that is used as a template argument (`Sealer<SecretBoxPolicy>`)
  - `&crypto_box_seal` stored in a function pointer
- Safe name rule (anchored):
  - `^crypto_secretbox(_xsalsa20poly1305)?(_open)?$`
  - `^crypto_secretbox_(open_)?(easy|detached)$`
  - `^crypto_secretbox(_xsalsa20poly1305)?_keygen$`
  - `^crypto_box_(open_)?(easy|detached)(_afternm)?$`
  - `^crypto_box(_curve25519xsalsa20poly1305)?(_open)?(_afternm)?$`
  - `^crypto_box_seal(_open)?$`

  Never use a `xsalsa20poly1305` or `secretbox` substring: `crypto_secretbox_xchacha20poly1305_*` contains
  `secretbox`, and the size getters contain both.

### NaCl (original) and TweetNaCl

- Original NaCl, C interface: the same names as libsodium's NaCl API. The full list is `crypto_secretbox`,
  `crypto_secretbox_open`, `crypto_box`, `crypto_box_open`, `crypto_box_keypair`, `crypto_box_beforenm`,
  `crypto_box_afternm` and `crypto_box_open_afternm` (`PROTOTYPES.c`, `MACROS`). It has no `_easy`, `_detached`,
  `_keygen` or seal.
- Original NaCl, **C++ interface** (`PROTOTYPES.cpp`). These are overloads with the same names, in the same headers:
  - `std::string crypto_secretbox(const std::string &m, const std::string &n, const std::string &k)`
  - `std::string crypto_secretbox_open(const std::string &c, const std::string &n, const std::string &k)`
  - `std::string crypto_box(const std::string &m, const std::string &n, const std::string &pk, const std::string &sk)`
  - `std::string crypto_box_open(c, n, pk, sk)`
  - `std::string crypto_box_keypair(std::string *sk)`, which returns pk and is EC only

  Failures throw: the samples catch `const char *`. The name rule covers both overloads, so no C++-specific rule is
  needed. `crypto_stream_xor(const std::string&, ...)` (Salsa20 label) and `crypto_onetimeauth` (MAC) are neighbours.
- Includes:
  - upstream NaCl installs nothing system-wide. Code includes the generated `crypto_secretbox.h` / `crypto_box.h`
    by bare name, so the include is `crypto_secretbox` / `crypto_box`, plus the explicit `crypto_secretbox_xsalsa20poly1305`
    / `crypto_box_curve25519xsalsa20poly1305`.
  - Debian `libnacl-dev` installs them under `/usr/include/nacl/`, so the include is `nacl/crypto_box`,
    `nacl/crypto_secretbox` and the explicit forms (verified in the bookworm file list).
- TweetNaCl: one header, `tweetnacl` (`#include "tweetnacl.h"`), built only from macros:
  - `crypto_secretbox` -> `crypto_secretbox_xsalsa20poly1305` -> `crypto_secretbox_xsalsa20poly1305_tweet`
  - `crypto_secretbox_open` -> ... -> `crypto_secretbox_xsalsa20poly1305_tweet_open`
  - `crypto_box`, `_open`, `_keypair`, `_beforenm`, `_afternm`, `_open_afternm` -> `crypto_box_curve25519xsalsa20poly1305*`
    -> `crypto_box_curve25519xsalsa20poly1305_tweet*`

  Source code normally shows the unexpanded generic name. Add the `_tweet` spellings to the rule only if direct calls
  matter. The header also defines `crypto_secretbox_PRIMITIVE` / `crypto_box_PRIMITIVE`, which are strings and not
  uses.

### Crypto++

- Include: `cryptopp/naclite` (vcpkg, Homebrew, upstream), `crypto++/naclite` (Debian/Ubuntu), or bare `naclite`.
  Namespace `CryptoPP::NaCl`, since Crypto++ 6.0. The whole header is compiled out under `CRYPTOPP_DISABLE_NACL`
  (`NO_OS_DEPENDENCE` or no OS RNG).
- Named by symbol: these are TweetNaCl functions renamed into a namespace, with the NaCl padding API only. Arguments
  use `byte` and `word64`.
  - XSalsa20-Poly1305 only: `CryptoPP::NaCl::crypto_secretbox(c, m, d, n, k)`,
    `CryptoPP::NaCl::crypto_secretbox_open(m, c, d, n, k)`
  - XSalsa20-Poly1305 + EC: `crypto_box(c, m, d, n, y, x)`, `crypto_box_open`, `crypto_box_afternm(c, m, d, n, k)`,
    `crypto_box_open_afternm`
  - XSalsa20-Poly1305 + EC, without the small-order point check (Crypto++ only, for interop with old peers):
    `crypto_box_unchecked`, `crypto_box_open_unchecked`
  - EC only: `crypto_box_keypair`, `crypto_box_beforenm`, `crypto_box_beforenm_unchecked`
- Constants are `CRYPTOPP_CONSTANT` enums (`crypto_secretbox_KEYBYTES = 32`, `crypto_box_ZEROBYTES`, ...), not uses.
- C++ shapes: fully qualified `CryptoPP::NaCl::f`, a namespace alias (`namespace nacl = CryptoPP::NaCl; nacl::f`), and
  unqualified calls after `using namespace CryptoPP::NaCl;` inside a function.
- There is no XSalsa20-Poly1305 class, typedef, template or `AlgorithmName()` string.
  `CryptoPP::XSalsa20::Encryption` + `CryptoPP::Poly1305TLS` composed by hand is decision 4 (Salsa20, known miss here).
- Name clash: the same bare names exist in libsodium and TweetNaCl. Scope Methods by Import, and accept the namespace
  as `Class`, or no class when `using namespace` drops it.

### Botan

- Include: `botan/sodium` (`#include <botan/sodium.h>`), namespace `Botan::Sodium`. The module is `compat/sodium`
  (`BOTAN_HAS_SODIUM_API`), described as a "partial compatibility implementation of the libsodium API". It is in
  Botan 2.11+ and 3.x, built by default, and all `BOTAN_PUBLIC_API(2, 11)`.
- Named by symbol. The functions are the libsodium names with `uint8_t[]` and `size_t` arguments:
  - XSalsa20-Poly1305 only:
    - `crypto_secretbox_easy`, `crypto_secretbox_open_easy` (inline)
    - `crypto_secretbox_detached`, `crypto_secretbox_open_detached`
    - `crypto_secretbox_keygen` (inline)
    - `crypto_secretbox`, `crypto_secretbox_open` (inline forwards to the explicit names)
    - `crypto_secretbox_xsalsa20poly1305`, `crypto_secretbox_xsalsa20poly1305_open`
    - `crypto_secretbox_xsalsa20poly1305_keygen` (inline)
  - XSalsa20-Poly1305 + EC:
    - `crypto_box_easy`, `crypto_box_open_easy`, `crypto_box_detached`, `crypto_box_open_detached`
    - `crypto_box_easy_afternm`, `crypto_box_open_easy_afternm`, `crypto_box_detached_afternm`,
      `crypto_box_open_detached_afternm`
    - `crypto_box`, `crypto_box_open`, `crypto_box_afternm`, `crypto_box_open_afternm`
    - `crypto_box_curve25519xsalsa20poly1305`, `_open`, `_afternm`, `_open_afternm`
  - EC only: `crypto_box_keypair`, `crypto_box_seed_keypair`, `crypto_box_beforenm`, and the explicit
    `crypto_box_curve25519xsalsa20poly1305_keypair`, `_seed_keypair`, `_beforenm`.
  - Missing in Botan: `crypto_box_seal*`, every xchacha secretbox/box, and secretstream.
- Implementation: `sodium_secretbox.cpp` runs `StreamCipher::create_or_throw("Salsa20")` with the 24-byte nonce
  (XSalsa20) and Poly1305. That string is internal, not user code.
- C++ shapes: fully qualified `Botan::Sodium::f`, the alias `namespace sodium = Botan::Sodium;`, and
  `using namespace Botan::Sodium;`.
- Nothing else in Botan is XSalsa20-Poly1305: `AEAD_Mode::create` / `Cipher_Mode::create` / FFI `botan_cipher_init`
  know only `"ChaCha20Poly1305"` among the Poly1305 AEADs.
- Traps:
  - `Botan::CryptoBox::encrypt` / `decrypt` / `decrypt_bin` (`botan/cryptobox`, deprecated). This is passphrase
    encryption with Serpent/CTR + HMAC(SHA-512) + PBKDF2; only the name says "box".
  - Hand composition: `StreamCipher::create_or_throw("Salsa20")` + `MessageAuthenticationCode::create_or_throw("Poly1305")`
    (decision 4).
  - The same namespace has `Botan::Sodium::crypto_stream_xsalsa20*` / `crypto_stream_salsa20*` / `crypto_stream_xor`
    (Salsa20 label), `crypto_aead_*chacha20poly1305*` (ChaCha20-Poly1305), and `crypto_onetimeauth*` (MAC).

### Monocypher (trap)

- Include `monocypher`. Monocypher has never had Salsa20, XSalsa20 or a NaCl box. Checked: 0.7, 0.8, 1.0.1, 1.1.0,
  2.0.6, 3.1.3 and 4.0.3.
- 4.x: `crypto_aead_lock` / `crypto_aead_unlock` are XChaCha20-Poly1305. `crypto_aead_init_x` / `_djb` / `_ietf` plus
  `crypto_aead_write` / `crypto_aead_read` are the stream interface. All of these are ChaCha20-Poly1305 (see
  `crypto/chacha20-poly1305`).
- 1.x-3.x: `crypto_lock` / `crypto_unlock` / `crypto_lock_aead` / `crypto_unlock_aead` are XChaCha20-Poly1305.
  `crypto_key_exchange` (X25519 + HChaCha20) is the box-like key step: EC.
- Any rule written as "lock = secretbox" would be wrong. A libsodium name list scoped to `sodium` never matches
  Monocypher, because the names differ.

### Other libraries

- **HACL\*** (`Hacl_NaCl.h`, hacl-star `dist/gcc-compatible`, also in hacl-packages). Facts only. These are verified
  XSalsa20-Poly1305 functions, named by symbol, with `uint32_t` lengths:
  - secretbox: `Hacl_NaCl_crypto_secretbox_easy`, `_open_easy`, `_detached`, `_open_detached`
  - box: `Hacl_NaCl_crypto_box_easy`, `_open_easy`, `_detached`, `_open_detached`, `_easy_afternm`,
    `_open_easy_afternm`, `_detached_afternm`, `_open_detached_afternm` (+ EC)
  - EC only: `Hacl_NaCl_crypto_box_beforenm`

  HACL* is rarely called directly from application C++, mostly through NSS or vendored code. Add it only if cheap:
  the `Hacl_NaCl_` prefix is unique, so `Import: Hacl_NaCl` plus the names is safe.
- **Not implemented** (verified):
  - OpenSSL 3.5.2 (local headers), BoringSSL main and AWS-LC (clones): no secretbox, xsalsa20poly1305 or Salsa20
    symbol.
  - wolfSSL: none (`xsalsa20poly1305` search in wolfSSL/wolfssl returns 0; the clone has no Salsa20).
  - libgcrypt 1.12.2 and Nettle 4.0: none (local headers; both have Salsa20, but no XSalsa20 and no NaCl AEAD).
  - LibTomCrypt develop: has `xsalsa20_*` streams but no Poly1305 construction on it (`tomcrypt_cipher.h`,
    `tomcrypt_mac.h`).
  - Mbed TLS / TF-PSA-Crypto, Windows CNG, Apple CommonCrypto, Qt, Poco: no Salsa20 at all (salsa20 research), so no
    XSalsa20-Poly1305.

## Cross-library traps (must NOT match XSalsa20-Poly1305)

- XChaCha20 relatives with the same API shape:
  - `crypto_secretbox_xchacha20poly1305_*`, `crypto_box_curve25519xchacha20poly1305_*`,
    `crypto_secretstream_xchacha20poly1305_*` and `crypto_aead_xchacha20poly1305_ietf_*` are ChaCha20-Poly1305.
    `secretbox` and `box` are substrings of the first two.
  - Monocypher `crypto_lock` / `crypto_aead_lock` are XChaCha20-Poly1305.
- Bare XSalsa20 / Salsa20 stream: `crypto_stream`, `crypto_stream_xor`, `crypto_stream_xsalsa20*` and
  `crypto_stream_salsa20*` (libsodium, TweetNaCl, NaCl C++, `CryptoPP::NaCl`, `Botan::Sodium`) are the Salsa20 label.
- Bare Poly1305: `crypto_onetimeauth*`, `crypto_onetimeauth_poly1305*`, Crypto++ `Poly1305TLS`, Botan `"Poly1305"`.
- Cores: `crypto_core_hsalsa20`, `crypto_core_salsa20`.
- Key-only box calls, which are EC only: `*_keypair`, `*_seed_keypair`, `*_beforenm`, `crypto_box_beforenm_unchecked`,
  `crypto_scalarmult*`, `crypto_kx_*`.
- scrypt: `crypto_pwhash_scryptsalsa208sha256*` contains `salsa`.
- Name-only things: the size macros and getters (`crypto_secretbox_xsalsa20poly1305_MACBYTES` contains the full
  algorithm name), `crypto_*_primitive()`, `crypto_*_PRIMITIVE`.
- `Botan::CryptoBox` (Serpent/CTR + HMAC), and any user identifier containing `box` / `secretbox`.

## Suggested detection rules (sketch, not a config)

- Language `CPlusPlus`. Types `["EncryptionAlgorithm"]`.
  `AdditionalProperties: {"algorithm": "XSalsa20-Poly1305", "KeyLength": "256"}`. FrameworkName per convention, e.g.
  `"XSalsa20-Poly1305 Cryptography Cpp"`.
- `Imports` alone: the only headers that declare nothing but this construction are libsodium's
  `sodium/crypto_secretbox_xsalsa20poly1305` and NaCl's `crypto_secretbox_xsalsa20poly1305` /
  `nacl/crypto_secretbox_xsalsa20poly1305`.
  - libsodium's `sodium/crypto_secretbox` is also safe: it has no xchacha names, which live in their own header.
  - Do not import-match the box headers alone, because `*_keypair` / `*_beforenm` are declared there too.
  - Never import-match `sodium`, `tweetnacl`, `cryptopp/naclite`, `botan/sodium` or `monocypher`.

| Library | Methods (Import + Class + Name) | Notes |
|---|---|---|
| libsodium | Import `sodium` (+ `sodium/crypto_secretbox`, `sodium/crypto_secretbox_xsalsa20poly1305`, `sodium/crypto_box`, `sodium/crypto_box_curve25519xsalsa20poly1305`), no Class. Names: `crypto_secretbox`, `crypto_secretbox_open`, `crypto_secretbox_easy`, `crypto_secretbox_open_easy`, `crypto_secretbox_detached`, `crypto_secretbox_open_detached`, `crypto_secretbox_keygen`, `crypto_secretbox_xsalsa20poly1305`, `crypto_secretbox_xsalsa20poly1305_open`, `crypto_secretbox_xsalsa20poly1305_keygen`, `crypto_box`, `crypto_box_open`, `crypto_box_easy`, `crypto_box_open_easy`, `crypto_box_detached`, `crypto_box_open_detached`, `crypto_box_afternm`, `crypto_box_open_afternm`, `crypto_box_easy_afternm`, `crypto_box_open_easy_afternm`, `crypto_box_detached_afternm`, `crypto_box_open_detached_afternm`, `crypto_box_seal`, `crypto_box_seal_open`, `crypto_box_curve25519xsalsa20poly1305`, `crypto_box_curve25519xsalsa20poly1305_open`, `crypto_box_curve25519xsalsa20poly1305_afternm`, `crypto_box_curve25519xsalsa20poly1305_open_afternm` (28 names) | match calls and bare references (function pointers) |
| NaCl / TweetNaCl | Imports `crypto_secretbox`, `crypto_box`, `crypto_secretbox_xsalsa20poly1305`, `crypto_box_curve25519xsalsa20poly1305`, `nacl/crypto_secretbox`, `nacl/crypto_box`, `tweetnacl`. Names: `crypto_secretbox`, `crypto_secretbox_open`, `crypto_box`, `crypto_box_open`, `crypto_box_afternm`, `crypto_box_open_afternm`, `crypto_secretbox_xsalsa20poly1305`, `crypto_secretbox_xsalsa20poly1305_open`, `crypto_box_curve25519xsalsa20poly1305`, `crypto_box_curve25519xsalsa20poly1305_open`, `crypto_box_curve25519xsalsa20poly1305_afternm`, `crypto_box_curve25519xsalsa20poly1305_open_afternm` (+ optional `_tweet` spellings) | NaCl C++ `std::string` overloads share the names |
| Crypto++ | Import `cryptopp/naclite` (+ `crypto++/naclite`, `naclite`), Class `CryptoPP::NaCl` (namespace; also accept none), Names `crypto_secretbox`, `crypto_secretbox_open`, `crypto_box`, `crypto_box_open`, `crypto_box_afternm`, `crypto_box_open_afternm`, `crypto_box_unchecked`, `crypto_box_open_unchecked` | namespace alias / `using namespace` drop the qualifier |
| Botan | Import `botan/sodium`, Class `Botan::Sodium` (namespace; also accept none), Names = the libsodium list minus `crypto_box_seal`, `crypto_box_seal_open` | `crypto_secretbox_keygen` / `_xsalsa20poly1305_keygen` are inline but still named in user code |
| HACL* (optional) | Import `Hacl_NaCl`, Names `Hacl_NaCl_crypto_secretbox_{easy,open_easy,detached,open_detached}`, `Hacl_NaCl_crypto_box_{easy,open_easy,detached,open_detached}{,_afternm}` | facts only |
| Monocypher | none | trap only |

There are no `MethodsWithArguments`: nothing is selected by a string or enum.

The EC config for the same libraries must keep listing the box encrypt/decrypt functions, so they get both labels
(decision 2), plus the key-only functions, which get EC only. `crypto/ec/RESEARCH.md` already lists them for
libsodium. For Crypto++ `CryptoPP::NaCl::crypto_box*`, Botan `Botan::Sodium::crypto_box*` and NaCl/TweetNaCl, check
that the EC configs include them too.

Notes for the C++ extractor:

- Every hit is a free function, often reached through an umbrella include. The Import must accept each header a user
  may include for the same function.
- Shapes with no call: `&crypto_secretbox_easy` / `crypto_secretbox_open_easy` stored in a function pointer, an
  address in a `constexpr std::array`, and `&crypto_box_seal`.
- Calls inside a template-argument policy struct's static member are ordinary calls in that struct
  (`libsodium/secretbox_sodium.cpp`, `SecretBoxPolicy`).
- TweetNaCl / NaCl names are macros. Match the name as written in source, not the expanded `_tweet` / `_ref` symbol.

## LIM-side registration for the new label (implementation notes)

The label is new, so besides the configs it must be registered in LIM. This was checked read-only in
`/Users/avig/work/lim`; the last step was a grep for `chacha20-poly1305` / `salsa20` in `*.cs`.

1. `src/Lim.Common.DotNET/Utils/Frameworks/Crypto/CryptoStrengthDeriver.cs`, `FamilyOf` (line ~198):
   - Add `"xsalsa20-poly1305"` to the `Family.Symmetric` arm, next to `"chacha20-poly1305"` and `"salsa20"`. The
     switch is on `algorithm.Trim().ToLowerInvariant()`, so the label `XSalsa20-Poly1305` arrives lowercased.
   - Without this entry `FamilyOf` throws `ArgumentOutOfRangeException` ("Unrecognized cryptographic algorithm;
     classify it in CryptoStrengthDeriver.FamilyOf").
   - The guard test `tests/UnitTests/Lim.Common.DotNET.Tests/Utils/Frameworks/Crypto/CryptoStrengthDeriverTests.cs`
     `FamilyOf_ClassifiesEveryShippedEncryptionAlgorithm` scans every non-Java `EncryptionAlgorithm` config in
     `FrameworkUsagesExtractors/` and fails on it.
   - With `KeyLength=256`, `Family.Symmetric` gives `ClassicalStrength=256` (`SymmetricClassicalStrength(k) => k`),
     the matching NIST equivalent, and quantum resistance from `SymmetricQuantumResistance(256)`. That is the same
     result as ChaCha20-Poly1305.
2. `src/Lim.Common.DotNET/Utils/Sbom/CycloneDxCbomGenerator.cs`, `EncryptionPrimitive` (line ~470):
   - Add `"xsalsa20-poly1305" => "ae"`, next to `"chacha20-poly1305" => "ae"`. The switch is on
     `algorithm.ToLowerInvariant()`.
   - Without it the label silently falls to `_ => Other` (`"other"`): no exception and no failing test, so this one
     is easy to miss.
   - Consider adding a row to the CBOM test theory in
     `tests/UnitTests/Lim.Common.DotNET.Tests/Utils/Sbom/CycloneDxCbomGeneratorTests.cs`, like the existing
     `"ChaCha20"` -> `stream-cipher` row, expecting `"primitive":"ae"`.
3. Nothing else registers algorithm labels. The grep found:
   - `Utils/Frameworks/Tls/OpenSslTlsNames.cs`: TLS cipher-suite names, unrelated.
   - `Entities/Enums/CryptographicWeakness.cs`: only weak algorithms such as RC4; XSalsa20-Poly1305 is not weak.
   - No algorithm list in `src/Lim.API/Lim.web`, and no other `.cs` / `.ts` / `.json` use outside the extractor and
     enhancer resources.
4. Optional:
   - A `Cpp.*CryptoFunctionEnhancer.json` for `CryptoFunction` (decision 6), modelled on
     `Rust.ChaCha20Poly1305CryptoFunctionEnhancer.json` (`MethodToValue`, `FixedValue` `encrypt` / `decrypt` /
     `keygen`). The CBOM reads it through `CapturedFunctions`.
   - A soft-revision bump for C++ framework usage, if C++ crypto ships with soft revisions.
5. Parity follow-up, outside C++: nothing in other languages emits this label. The obvious additions are:
   - PyNaCl `nacl.secret.SecretBox` / `nacl.bindings.crypto_secretbox*`
   - Node `tweetnacl` `nacl.secretbox` / `nacl.box` and `libsodium-wrappers` `crypto_secretbox_easy` / `crypto_box_easy`
   - Go `golang.org/x/crypto/nacl/secretbox` / `nacl/box`
   - Rust `crypto_secretbox` / `crypto_box` / `xsalsa20poly1305` crates

   The new C++ config alone is enough to need items 1 and 2.

## Files and compile checks

All were checked with `c++ -std=c++20 -fsyntax-only -Wall -Wextra` (Apple clang), clean except for one expected
warning.

- Real upstream headers (shallow clones / downloads in a scratch dir; headers only, nothing built or installed):
  - `libsodium/secretbox_sodium.cpp`, `libsodium/box_sodium.cpp`, `libsodium/not_xsalsa20poly1305.cpp`: libsodium
    `1.0.23-RELEASE` `include/` (with `version.h` generated by hand).
  - `nacl/secretbox_box_tweetnacl.cpp`, `nacl/not_xsalsa20poly1305.cpp`: TweetNaCl `tweetnacl.h` 20140427.
  - `cryptopp/naclite_cryptopp.cpp`, `cryptopp/not_xsalsa20poly1305.cpp`: Crypto++ 8.9.0 (preprocessor output
    checked, so `CRYPTOPP_DISABLE_NACL` is not set).
  - `botan/sodium_compat_botan.cpp`, `botan/not_xsalsa20poly1305.cpp`: real Botan 3.14.1 public headers with a
    hand-written minimal `build.h`. `not_xsalsa20poly1305.cpp` gives the expected "this header is deprecated" warning
    for `cryptobox.h`.
  - `monocypher/not_xsalsa20poly1305.cpp`: Monocypher 4.0.3 `monocypher.h`.
  - `monocypher/not_xsalsa20poly1305_v3.cpp`: Monocypher 3.1.3 `monocypher.h`.
- Stub headers transcribed from upstream declarations:
  - `nacl/secretbox_box_nacl_cpp.cpp`: original NaCl generates its headers at build time, so `crypto_secretbox.h`,
    `crypto_box.h`, `crypto_stream.h` and `crypto_onetimeauth.h` were rebuilt from nacl-20110221 `PROTOTYPES.c`,
    `PROTOTYPES.cpp` and the primitives' `api.h` sizes.
  - The exception type thrown by the NaCl C++ API (`const char *`) is not visible in the prototypes; the sample
    assumes it.

The `CMakeLists.txt` files were not run.

## Sources

- libsodium 1.0.23-RELEASE:
  - https://github.com/jedisct1/libsodium/tree/1.0.23-RELEASE/src/libsodium/include/sodium (`crypto_secretbox.h`,
    `crypto_secretbox_xsalsa20poly1305.h`, `crypto_box.h`, `crypto_box_curve25519xsalsa20poly1305.h`)
  - `src/libsodium/crypto_box/crypto_box_easy.c` and `crypto_box_seal.c` (box = beforenm + secretbox_detached; seal
    wraps box_easy)
  - `src/libsodium/crypto_secretbox/crypto_secretbox_easy.c`
  - master `src/libsodium/include/sodium.h` (`SODIUM_LIBRARY_MINIMAL` guards only the xchacha variants)
- NaCl:
  - https://nacl.cr.yp.to/secretbox.html , https://nacl.cr.yp.to/box.html (C and C++ interfaces, selected primitive)
  - https://hyperelliptic.org/nacl/nacl-20110221.tar.bz2 (`PROTOTYPES.c`, `PROTOTYPES.cpp`, `MACROS`, `api.h`)
  - Debian `libnacl-dev` file list: https://packages.debian.org/bookworm/amd64/libnacl-dev/filelist
- TweetNaCl: https://tweetnacl.cr.yp.to/20140427/tweetnacl.h
- Crypto++: https://github.com/weidai11/cryptopp/blob/master/naclite.h (8.9.0), `salsa.h`, `poly1305.h`,
  `chachapoly.h`
- Botan:
  - https://github.com/randombit/botan/tree/master/src/lib/compat/sodium (`sodium.h`, `info.txt`,
    `sodium_secretbox.cpp`, `sodium_box.cpp`)
  - `src/lib/modes/aead/aead.cpp`
  - `src/lib/misc/cryptobox/{cryptobox.h,info.txt}`
  - `news.rst`
- Monocypher: https://github.com/LoupVaillant/Monocypher/blob/master/src/monocypher.h (4.0.3) and tags 3.1.3, 2.0.6,
  1.1.0, 1.0.1, 0.8, 0.7
- HACL*: https://github.com/hacl-star/hacl-star/blob/main/dist/gcc-compatible/Hacl_NaCl.h
- LibTomCrypt: https://github.com/libtom/libtomcrypt/tree/develop/src/headers (`tomcrypt_cipher.h`, `tomcrypt_mac.h`)
- LIM (read-only):
  - `src/Lim.Common/Resources/FrameworkUsagesExtractors/Python.PyNaClKeyAgreement.json`,
    `*ChaCha20Poly1305CryptographyAlgorithm.json`, `Python.PyCryptoSalsa20CryptographyAlgorithm.json`,
    `Cpp.libsodium.json`
  - `src/Lim.Common.DotNET/Utils/Frameworks/Crypto/CryptoStrengthDeriver.cs`,
    `src/Lim.Common.DotNET/Utils/Sbom/CycloneDxCbomGenerator.cs`, and their tests
- Sibling research: `crypto/salsa20/RESEARCH.md`, `crypto/chacha20-poly1305/RESEARCH.md`, `crypto/ec/RESEARCH.md`
