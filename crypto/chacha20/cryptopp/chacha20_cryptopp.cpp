// Expected EncryptionAlgorithm usages:
//   ChaCha20 | bernstein_encrypt         | CryptoPP::ChaCha::Encryption              | KeyLength=256 (default 20 rounds, 8-byte IV)
//   ChaCha20 | bernstein_decrypt         | CryptoPP::ChaCha::Decryption              | KeyLength=256
//   ChaCha20 | bernstein_128bit_key      | CryptoPP::ChaCha::Encryption              | KeyLength=128 (runtime: 16-byte key)
//   ChaCha20 | reduced_rounds            | CryptoPP::ChaCha::Encryption + Name::Rounds()=12 | KeyLength=256 Rounds=12 (ChaCha12 - see RESEARCH.md decision)
//   ChaCha20 | ietf_encrypt              | CryptoPP::ChaChaTLS::Encryption           | KeyLength=256 (RFC 8439, 12-byte IV)
//   ChaCha20 | ietf_decrypt_with_using   | CryptoPP::ChaChaTLS::Decryption (via using alias) | KeyLength=256
//   ChaCha20 | xchacha_encrypt           | CryptoPP::XChaCha20::Encryption           | KeyLength=256 (24-byte IV)
//   ChaCha20 | xchacha_unique_ptr        | CryptoPP::XChaCha20::Encryption (std::make_unique) | KeyLength=256
//   ChaCha20 | filter_pipeline           | CryptoPP::ChaChaTLS::Encryption (with StreamTransformationFilter) | KeyLength=256
//   ChaCha20 | Envelope<CryptoPP::ChaCha> | CryptoPP::ChaCha as a template argument  | KeyLength=256
// Expected NOT detected:
//   CryptoPP::StreamTransformationFilter / StringSource / AutoSeededRandomPool | algorithm-agnostic plumbing

#include <cryptopp/chacha.h>
#include <cryptopp/filters.h>
#include <cryptopp/osrng.h>
#include <cryptopp/secblock.h>

#include <memory>
#include <string>

using CryptoPP::byte;
using CryptoPP::SecByteBlock;

std::string bernstein_encrypt(const SecByteBlock &key, const SecByteBlock &iv, const std::string &plain)
{
    CryptoPP::ChaCha::Encryption enc;
    enc.SetKeyWithIV(key, key.size(), iv, iv.size());
    std::string out(plain.size(), '\0');
    enc.ProcessData(reinterpret_cast<byte *>(&out[0]), reinterpret_cast<const byte *>(plain.data()), plain.size());
    return out;
}

std::string bernstein_decrypt(const SecByteBlock &key, const SecByteBlock &iv, const std::string &cipher)
{
    CryptoPP::ChaCha::Decryption dec(key, key.size(), iv);
    std::string out(cipher.size(), '\0');
    dec.ProcessData(reinterpret_cast<byte *>(&out[0]), reinterpret_cast<const byte *>(cipher.data()), cipher.size());
    return out;
}

void bernstein_128bit_key(byte *buf, size_t len)
{
    CryptoPP::AutoSeededRandomPool prng;
    SecByteBlock key(16), iv(CryptoPP::ChaCha::IV_LENGTH);
    prng.GenerateBlock(key, key.size());
    prng.GenerateBlock(iv, iv.size());
    CryptoPP::ChaCha::Encryption enc;
    enc.SetKeyWithIV(key, key.size(), iv, iv.size());
    enc.ProcessData(buf, buf, len);
}

void reduced_rounds(const SecByteBlock &key, const SecByteBlock &iv, byte *buf, size_t len)
{
    CryptoPP::ChaCha::Encryption enc;
    const CryptoPP::AlgorithmParameters params =
        CryptoPP::MakeParameters(CryptoPP::Name::Rounds(), 12)(CryptoPP::Name::IV(), CryptoPP::ConstByteArrayParameter(iv, false));
    enc.SetKey(key, key.size(), params);
    enc.ProcessData(buf, buf, len);
}

void ietf_encrypt(const byte key[32], const byte iv[12], byte *buf, size_t len)
{
    CryptoPP::ChaChaTLS::Encryption enc;
    enc.SetKeyWithIV(key, 32, iv, 12);
    enc.ProcessData(buf, buf, len);
}

using IetfChaCha = CryptoPP::ChaChaTLS;

void ietf_decrypt_with_using(const byte key[32], const byte iv[12], byte *buf, size_t len)
{
    IetfChaCha::Decryption dec;
    dec.SetKeyWithIV(key, 32, iv, 12);
    dec.ProcessData(buf, buf, len);
}

void xchacha_encrypt(const SecByteBlock &key, const byte iv[24], byte *buf, size_t len)
{
    CryptoPP::XChaCha20::Encryption enc;
    enc.SetKeyWithIV(key, key.size(), iv, CryptoPP::XChaCha20::IV_LENGTH);
    enc.ProcessData(buf, buf, len);
}

std::unique_ptr<CryptoPP::SymmetricCipher> xchacha_unique_ptr(const SecByteBlock &key, const SecByteBlock &iv)
{
    auto enc = std::make_unique<CryptoPP::XChaCha20::Encryption>();
    enc->SetKeyWithIV(key, key.size(), iv, iv.size());
    return enc;
}

std::string filter_pipeline(const SecByteBlock &key, const SecByteBlock &iv, const std::string &plain)
{
    std::string out;
    CryptoPP::ChaChaTLS::Encryption enc(key, key.size(), iv);
    CryptoPP::StringSource ss(plain, true, new CryptoPP::StreamTransformationFilter(enc, new CryptoPP::StringSink(out)));
    return out;
}

template <class CIPHER>
class Envelope {
public:
    Envelope(const SecByteBlock &key, const SecByteBlock &iv) : enc_(key, key.size(), iv) {}

    void seal(byte *buf, size_t len)
    {
        enc_.ProcessData(buf, buf, len);
    }

private:
    typename CIPHER::Encryption enc_;
};

void use_envelope(const SecByteBlock &key, const SecByteBlock &iv, byte *buf, size_t len)
{
    Envelope<CryptoPP::ChaCha> env(key, iv);
    env.seal(buf, len);
}
