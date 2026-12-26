// Expected EncryptionAlgorithm usages:
//   ChaCha20-Poly1305 | EncryptOneShot        | CryptoPP::ChaCha20Poly1305::Encryption           | KeyLength=256 NonceLength=96
//   ChaCha20-Poly1305 | DecryptOneShot        | CryptoPP::ChaCha20Poly1305::Decryption           | KeyLength=256 NonceLength=96
//   ChaCha20-Poly1305 | EncryptWithFilter     | ChaCha20Poly1305::Encryption (via using namespace CryptoPP) | KeyLength=256
//   ChaCha20-Poly1305 | DecryptWithFilter     | ChaCha20Poly1305::Decryption (via using namespace CryptoPP) | KeyLength=256
//   ChaCha20-Poly1305 | EncryptX              | CryptoPP::XChaCha20Poly1305::Encryption          | KeyLength=256 Variant=XChaCha20-Poly1305 NonceLength=192
//   ChaCha20-Poly1305 | DecryptX              | CryptoPP::XChaCha20Poly1305::Decryption          | KeyLength=256 Variant=XChaCha20-Poly1305
//   ChaCha20-Poly1305 | AeadEnc alias         | using AeadEnc = CryptoPP::ChaCha20Poly1305::Encryption | KeyLength=256
//   ChaCha20-Poly1305 | MakeHeapEncryptor     | std::make_unique<CryptoPP::XChaCha20Poly1305::Encryption> | KeyLength=256 Variant=XChaCha20-Poly1305
//   ChaCha20-Poly1305 | SealWith<Scheme>      | SealWith<CryptoPP::ChaCha20Poly1305>             | KeyLength=256 (scheme as template argument)
//   ChaCha20-Poly1305 | FinalTemplateDirect   | CryptoPP::ChaCha20Poly1305_Final<true>           | KeyLength=256 (rare: the typedef target)
// Expected NOT detected:
//   CryptoPP::AuthenticatedEncryptionFilter / AuthenticatedDecryptionFilter | generic, the algorithm is the wrapped cipher object
//   AlgorithmName() returning "ChaCha20/Poly1305"                         | runtime value, not a call site

#include <cryptopp/chachapoly.h>
#include <cryptopp/filters.h>
#include <cryptopp/osrng.h>
#include <cryptopp/secblock.h>

#include <memory>
#include <string>

using AeadEnc = CryptoPP::ChaCha20Poly1305::Encryption;

std::string EncryptOneShot(const CryptoPP::SecByteBlock& key, const CryptoPP::byte nonce[12], const std::string& aad,
                           const std::string& plain, CryptoPP::byte tag[16])
{
    CryptoPP::ChaCha20Poly1305::Encryption enc;
    enc.SetKeyWithIV(key, key.size(), nonce, 12);
    std::string out(plain.size(), '\0');
    enc.EncryptAndAuthenticate(reinterpret_cast<CryptoPP::byte*>(&out[0]), tag, 16, nonce, 12,
                               reinterpret_cast<const CryptoPP::byte*>(aad.data()), aad.size(),
                               reinterpret_cast<const CryptoPP::byte*>(plain.data()), plain.size());
    return out;
}

bool DecryptOneShot(const CryptoPP::SecByteBlock& key, const CryptoPP::byte nonce[12], const std::string& cipherText,
                    const CryptoPP::byte tag[16], std::string& plain)
{
    CryptoPP::ChaCha20Poly1305::Decryption dec;
    dec.SetKeyWithIV(key, key.size(), nonce, 12);
    plain.resize(cipherText.size());
    return dec.DecryptAndVerify(reinterpret_cast<CryptoPP::byte*>(&plain[0]), tag, 16, nonce, 12, nullptr, 0,
                                reinterpret_cast<const CryptoPP::byte*>(cipherText.data()), cipherText.size());
}

namespace filters {

using namespace CryptoPP;

std::string EncryptWithFilter(const SecByteBlock& key, const byte nonce[12], const std::string& plain)
{
    ChaCha20Poly1305::Encryption enc;
    enc.SetKeyWithIV(key, key.size(), nonce, 12);
    std::string out;
    StringSource ss(plain, true, new AuthenticatedEncryptionFilter(enc, new StringSink(out)));
    return out;
}

std::string DecryptWithFilter(const SecByteBlock& key, const byte nonce[12], const std::string& sealed)
{
    ChaCha20Poly1305::Decryption dec;
    dec.SetKeyWithIV(key, key.size(), nonce, 12);
    std::string out;
    StringSource ss(sealed, true,
                    new AuthenticatedDecryptionFilter(dec, new StringSink(out),
                                                      AuthenticatedDecryptionFilter::THROW_EXCEPTION));
    return out;
}

}  // namespace filters

std::string EncryptX(const std::string& plain, CryptoPP::byte tag[16])
{
    CryptoPP::AutoSeededRandomPool prng;
    CryptoPP::SecByteBlock key(32);
    CryptoPP::byte nonce[24];
    prng.GenerateBlock(key, key.size());
    prng.GenerateBlock(nonce, sizeof(nonce));

    CryptoPP::XChaCha20Poly1305::Encryption enc;
    enc.SetKeyWithIV(key, key.size(), nonce, sizeof(nonce));
    std::string out(plain.size(), '\0');
    enc.EncryptAndAuthenticate(reinterpret_cast<CryptoPP::byte*>(&out[0]), tag, 16, nonce, sizeof(nonce), nullptr, 0,
                               reinterpret_cast<const CryptoPP::byte*>(plain.data()), plain.size());
    return out;
}

bool DecryptX(const CryptoPP::SecByteBlock& key, const CryptoPP::byte nonce[24], const std::string& cipherText,
              const CryptoPP::byte tag[16], std::string& plain)
{
    auto dec = CryptoPP::XChaCha20Poly1305::Decryption();
    dec.SetKeyWithIV(key, key.size(), nonce, 24);
    plain.resize(cipherText.size());
    return dec.DecryptAndVerify(reinterpret_cast<CryptoPP::byte*>(&plain[0]), tag, 16, nonce, 24, nullptr, 0,
                                reinterpret_cast<const CryptoPP::byte*>(cipherText.data()), cipherText.size());
}

std::string EncryptViaAlias(const CryptoPP::SecByteBlock& key, const CryptoPP::byte nonce[12], const std::string& plain)
{
    AeadEnc enc;
    enc.SetKeyWithIV(key, key.size(), nonce, 12);
    std::string out;
    CryptoPP::StringSource ss(plain, true,
                              new CryptoPP::AuthenticatedEncryptionFilter(enc, new CryptoPP::StringSink(out)));
    return out;
}

std::unique_ptr<CryptoPP::AuthenticatedSymmetricCipher> MakeHeapEncryptor(const CryptoPP::SecByteBlock& key,
                                                                          const CryptoPP::byte nonce[24])
{
    auto enc = std::make_unique<CryptoPP::XChaCha20Poly1305::Encryption>();
    enc->SetKeyWithIV(key, key.size(), nonce, 24);
    return enc;
}

template <typename Scheme>
std::string SealWith(const CryptoPP::SecByteBlock& key, const CryptoPP::byte* nonce, size_t nonceLen,
                     const std::string& plain)
{
    typename Scheme::Encryption enc;
    enc.SetKeyWithIV(key, key.size(), nonce, nonceLen);
    std::string out;
    CryptoPP::StringSource ss(plain, true,
                              new CryptoPP::AuthenticatedEncryptionFilter(enc, new CryptoPP::StringSink(out)));
    return out;
}

std::string SealWithTemplateArgument(const CryptoPP::SecByteBlock& key, const CryptoPP::byte nonce[12],
                                     const std::string& plain)
{
    return SealWith<CryptoPP::ChaCha20Poly1305>(key, nonce, 12, plain);
}

void FinalTemplateDirect(const CryptoPP::SecByteBlock& key, const CryptoPP::byte nonce[12])
{
    CryptoPP::ChaCha20Poly1305_Final<true> enc;
    enc.SetKeyWithIV(key, key.size(), nonce, 12);
}
