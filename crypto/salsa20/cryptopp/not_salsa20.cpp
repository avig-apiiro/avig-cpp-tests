// Crypto++ 8.9.0. Salsa20-related symbols that must NOT get the Salsa20 label.
//
// Expected EncryptionAlgorithm usages:
//   (none with label Salsa20)
// Expected NOT detected:
//   CryptoPP::Scrypt (cryptopp/scrypt.h) DeriveKey                   | scrypt KDF; uses Salsa20/8 core internally, not encryption
//   CryptoPP::Salsa20_Core (cryptopp/salsa.h)                         | raw Salsa20 core permutation, building block (scrypt uses it); open decision in RESEARCH.md
//   CryptoPP::Salsa20::StaticAlgorithmName() / XSalsa20::IV_LENGTH    | name/size query, no cipher object
//   CryptoPP::ChaCha::Encryption / CryptoPP::XChaCha20::Encryption    | ChaCha20 family, different algorithm (same "Salsa family" docs)
//   CryptoPP::NaCl::crypto_secretbox / crypto_secretbox_open          | XSalsa20-Poly1305 AEAD construction: XSalsa20-Poly1305 label (crypto/xsalsa20-poly1305)
//   CryptoPP::NaCl::crypto_box / crypto_box_beforenm / crypto_box_afternm | X25519 + XSalsa20-Poly1305 box: XSalsa20-Poly1305 + EC (keypair/beforenm EC only), see crypto/xsalsa20-poly1305
//   CryptoPP::NaCl::crypto_core_salsa20 / crypto_core_hsalsa20        | Salsa20 core / HSalsa20 subkey derivation, not encryption
//   user identifiers salsa20_state / mySalsa20Helper                  | substring only

#include <cryptopp/chacha.h>
#include <cryptopp/naclite.h>
#include <cryptopp/salsa.h>
#include <cryptopp/scrypt.h>
#include <cryptopp/secblock.h>

#include <string>
#include <vector>

using CryptoPP::byte;
using CryptoPP::SecByteBlock;

SecByteBlock derive_with_scrypt(const std::string &password, const SecByteBlock &salt)
{
    SecByteBlock derived(32);
    CryptoPP::Scrypt scrypt;
    scrypt.DeriveKey(derived, derived.size(), reinterpret_cast<const byte *>(password.data()), password.size(), salt,
                     salt.size(), 1 << 14, 8, 1);
    return derived;
}

void salsa_core_only(CryptoPP::word32 (&block)[16])
{
    CryptoPP::Salsa20_Core(block, 8);
}

std::string names_and_sizes()
{
    return CryptoPP::Salsa20::StaticAlgorithmName() + std::to_string(CryptoPP::XSalsa20::IV_LENGTH);
}

void chacha_traps(const SecByteBlock &key, const SecByteBlock &iv8, const SecByteBlock &iv24)
{
    CryptoPP::ChaCha::Encryption chacha(key, key.size(), iv8);
    CryptoPP::XChaCha20::Encryption xchacha(key, key.size(), iv24);
}

int nacl_secretbox_traps(std::vector<byte> &c, const std::vector<byte> &padded_m, const byte *nonce, const byte *key)
{
    c.resize(padded_m.size());
    if (CryptoPP::NaCl::crypto_secretbox(c.data(), padded_m.data(), padded_m.size(), nonce, key) != 0)
    {
        return -1;
    }
    std::vector<byte> back(c.size());
    return CryptoPP::NaCl::crypto_secretbox_open(back.data(), c.data(), c.size(), nonce, key);
}

int nacl_box_traps(std::vector<byte> &c, const std::vector<byte> &padded_m, const byte *nonce)
{
    byte pk[CryptoPP::NaCl::crypto_box_PUBLICKEYBYTES];
    byte sk[CryptoPP::NaCl::crypto_box_SECRETKEYBYTES];
    byte shared[CryptoPP::NaCl::crypto_box_BEFORENMBYTES];
    CryptoPP::NaCl::crypto_box_keypair(pk, sk);
    c.resize(padded_m.size());
    if (CryptoPP::NaCl::crypto_box(c.data(), padded_m.data(), padded_m.size(), nonce, pk, sk) != 0)
    {
        return -1;
    }
    CryptoPP::NaCl::crypto_box_beforenm(shared, pk, sk);
    return CryptoPP::NaCl::crypto_box_afternm(c.data(), padded_m.data(), padded_m.size(), nonce, shared);
}

void nacl_core_traps(byte out[64], const byte in[16], const byte k[32], const byte c[16])
{
    CryptoPP::NaCl::crypto_core_salsa20(out, in, k, c);
    CryptoPP::NaCl::crypto_core_hsalsa20(out, in, k, c);
}

struct salsa20_state
{
    int counter = 0;
};

int mySalsa20Helper(salsa20_state &state)
{
    return ++state.counter;
}
