// Expected EncryptionAlgorithm usages:
//   (none for ChaCha20-Poly1305)
// Expected NOT detected:
//   CryptoPP::ChaCha::Encryption                 | plain ChaCha20 (original, 64-bit nonce) stream cipher, label "ChaCha20"
//   CryptoPP::ChaChaTLS::Encryption              | plain ChaCha20 (IETF, 96-bit nonce) stream cipher, label "ChaCha20"
//   CryptoPP::XChaCha20::Encryption              | plain XChaCha20 stream cipher, label "ChaCha20"
//   CryptoPP::Poly1305TLS                         | standalone Poly1305 MAC (cryptopp/poly1305.h)
//   CryptoPP::GCM<CryptoPP::AES>::Encryption     | AES-GCM
// The include cryptopp/chacha alone must not imply ChaCha20-Poly1305; cryptopp/chachapoly does.

#include <cryptopp/aes.h>
#include <cryptopp/chacha.h>
#include <cryptopp/gcm.h>
#include <cryptopp/poly1305.h>
#include <cryptopp/secblock.h>

void PlainChaCha(const CryptoPP::SecByteBlock& key, const CryptoPP::byte iv8[8], const CryptoPP::byte iv12[12],
                 const CryptoPP::byte iv24[24])
{
    CryptoPP::ChaCha::Encryption original;
    original.SetKeyWithIV(key, key.size(), iv8, 8);

    CryptoPP::ChaChaTLS::Encryption ietf;
    ietf.SetKeyWithIV(key, key.size(), iv12, 12);

    CryptoPP::XChaCha20::Encryption extended;
    extended.SetKeyWithIV(key, key.size(), iv24, 24);
}

void Poly1305Only(const CryptoPP::SecByteBlock& key, const CryptoPP::byte* data, size_t len, CryptoPP::byte mac[16])
{
    CryptoPP::Poly1305TLS poly(key, key.size());
    poly.Update(data, len);
    poly.Final(mac);
}

void AesGcm(const CryptoPP::SecByteBlock& key, const CryptoPP::byte iv[12])
{
    CryptoPP::GCM<CryptoPP::AES>::Encryption enc;
    enc.SetKeyWithIV(key, key.size(), iv, 12);
}
