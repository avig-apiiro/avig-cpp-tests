// Crypto++ 8.9.0 NaCl-compatible free functions, header cryptopp/naclite.h, namespace CryptoPP::NaCl (since 6.0).
// crypto_stream / crypto_stream_xor are XSalsa20 (24-byte nonce); crypto_stream_salsa20 / _xor are Salsa20
// (8-byte nonce). All take a 32-byte key. Same names as libsodium, but inside the CryptoPP::NaCl namespace.
//
// Expected EncryptionAlgorithm usages:
//   Salsa20 | nacl_xsalsa20_keystream | CryptoPP::NaCl::crypto_stream            | KeyLength=256 Variant=XSalsa20
//   Salsa20 | nacl_xsalsa20_xor       | CryptoPP::NaCl::crypto_stream_xor        | KeyLength=256 Variant=XSalsa20
//   Salsa20 | nacl_salsa20_keystream  | CryptoPP::NaCl::crypto_stream_salsa20    | KeyLength=256
//   Salsa20 | nacl_salsa20_xor        | crypto_stream_salsa20_xor (after using namespace CryptoPP::NaCl) | KeyLength=256
// Expected NOT detected:
//   CryptoPP::NaCl::crypto_stream_KEYBYTES / crypto_stream_NONCEBYTES | size constants only

#include <cryptopp/naclite.h>

#include <vector>

using Bytes = std::vector<CryptoPP::byte>;

Bytes nacl_xsalsa20_keystream(const CryptoPP::byte nonce[CryptoPP::NaCl::crypto_stream_NONCEBYTES],
                              const CryptoPP::byte key[CryptoPP::NaCl::crypto_stream_KEYBYTES], size_t len)
{
    Bytes out(len);
    CryptoPP::NaCl::crypto_stream(out.data(), out.size(), nonce, key);
    return out;
}

Bytes nacl_xsalsa20_xor(const Bytes &msg, const CryptoPP::byte *nonce, const CryptoPP::byte *key)
{
    Bytes out(msg.size());
    CryptoPP::NaCl::crypto_stream_xor(out.data(), msg.data(), msg.size(), nonce, key);
    return out;
}

Bytes nacl_salsa20_keystream(const CryptoPP::byte nonce[8], const CryptoPP::byte key[32], size_t len)
{
    Bytes out(len);
    CryptoPP::NaCl::crypto_stream_salsa20(out.data(), out.size(), nonce, key);
    return out;
}

Bytes nacl_salsa20_xor(const Bytes &msg, const CryptoPP::byte nonce[8], const CryptoPP::byte key[32])
{
    using namespace CryptoPP::NaCl;
    Bytes out(msg.size());
    crypto_stream_salsa20_xor(out.data(), msg.data(), msg.size(), nonce, key);
    return out;
}
