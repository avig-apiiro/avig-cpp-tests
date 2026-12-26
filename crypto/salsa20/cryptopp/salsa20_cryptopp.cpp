// Crypto++ 8.9.0, header cryptopp/salsa.h (Debian/Ubuntu also install crypto++/salsa.h). Two algorithm classes:
// CryptoPP::Salsa20 (16- or 32-byte key, 8-byte IV) and CryptoPP::XSalsa20 (32-byte key, 24-byte IV). Both are used
// through their nested typedef ::Encryption / ::Decryption (the same type). Rounds default to 20 and are set to 12 or 8
// only through the NameValuePairs argument Name::Rounds() (SetKey / SetKeyWithRounds); there are no Salsa20_12 or
// Salsa20_8 classes. KeyLength comes from the runtime key length argument. Rounds/Variant are informational only.
//
// Expected EncryptionAlgorithm usages:
//   Salsa20 | encrypt_salsa20_ctor       | CryptoPP::Salsa20::Encryption (ctor key, len, iv)          | KeyLength=256 (32-byte key)
//   Salsa20 | decrypt_salsa20_128        | CryptoPP::Salsa20::Decryption + SetKeyWithIV                | KeyLength=128 (16-byte key)
//   Salsa20 | encrypt_salsa20_12         | CryptoPP::Salsa20::Encryption + SetKey(MakeParameters(Name::Rounds(), 12)) | KeyLength=256 Rounds=12 (Salsa20/12)
//   Salsa20 | encrypt_salsa20_8          | CryptoPP::Salsa20::Encryption + SetKeyWithRounds(key, len, 8) | KeyLength=256 Rounds=8 (Salsa20/8)
//   Salsa20 | encrypt_xsalsa20           | CryptoPP::XSalsa20::Encryption                              | KeyLength=256 Variant=XSalsa20
//   Salsa20 | decrypt_xsalsa20_filter    | CryptoPP::XSalsa20::Decryption inside a StreamTransformationFilter pipeline | KeyLength=256 Variant=XSalsa20
//   Salsa20 | NonceStream alias          | using NonceStream = CryptoPP::XSalsa20 then NonceStream::Encryption | KeyLength=256 Variant=XSalsa20
//   Salsa20 | make_salsa20_unique        | std::make_unique<CryptoPP::Salsa20::Encryption>()          | KeyLength=runtime
//   Salsa20 | StreamEnvelope<CryptoPP::Salsa20> | template argument; typename CIPHER::Encryption inside | KeyLength=runtime
//   Salsa20 | auto_xsalsa20              | auto dec = CryptoPP::XSalsa20::Decryption(...)              | KeyLength=256 Variant=XSalsa20
// Expected NOT detected:
//   CryptoPP::StreamTransformationFilter / StringSource / StringSink | generic pipeline plumbing
//   CryptoPP::AutoSeededRandomPool                                    | RNG

#include <cryptopp/algparam.h>
#include <cryptopp/argnames.h>
#include <cryptopp/filters.h>
#include <cryptopp/osrng.h>
#include <cryptopp/salsa.h>
#include <cryptopp/secblock.h>

#include <memory>
#include <string>

using CryptoPP::byte;
using CryptoPP::SecByteBlock;

std::string encrypt_salsa20_ctor(const SecByteBlock &key, const byte iv[8], const std::string &plain)
{
    CryptoPP::Salsa20::Encryption enc(key, key.size(), iv);
    std::string out(plain.size(), '\0');
    enc.ProcessData(reinterpret_cast<byte *>(out.data()), reinterpret_cast<const byte *>(plain.data()), plain.size());
    return out;
}

std::string decrypt_salsa20_128(const byte (&key)[16], const byte (&iv)[CryptoPP::Salsa20::IV_LENGTH], const std::string &cipher)
{
    CryptoPP::Salsa20::Decryption dec;
    dec.SetKeyWithIV(key, sizeof key, iv, sizeof iv);
    std::string out(cipher.size(), '\0');
    dec.ProcessData(reinterpret_cast<byte *>(out.data()), reinterpret_cast<const byte *>(cipher.data()), cipher.size());
    return out;
}

std::string encrypt_salsa20_12(const SecByteBlock &key, const byte iv[8], const std::string &plain)
{
    CryptoPP::Salsa20::Encryption enc;
    enc.SetKey(key, key.size(),
               CryptoPP::MakeParameters(CryptoPP::Name::Rounds(), 12)(CryptoPP::Name::IV(), CryptoPP::ConstByteArrayParameter(iv, 8)));
    std::string out(plain.size(), '\0');
    enc.ProcessData(reinterpret_cast<byte *>(out.data()), reinterpret_cast<const byte *>(plain.data()), plain.size());
    return out;
}

std::string encrypt_salsa20_8(const byte (&key)[32], const byte (&iv)[8], const std::string &plain)
{
    CryptoPP::Salsa20::Encryption enc;
    enc.SetKeyWithRounds(key, sizeof key, 8);
    enc.Resynchronize(iv, sizeof iv);
    std::string out(plain.size(), '\0');
    enc.ProcessData(reinterpret_cast<byte *>(out.data()), reinterpret_cast<const byte *>(plain.data()), plain.size());
    return out;
}

std::string encrypt_xsalsa20(const SecByteBlock &key, const SecByteBlock &nonce24, const std::string &plain)
{
    CryptoPP::XSalsa20::Encryption enc;
    enc.SetKeyWithIV(key, key.size(), nonce24, nonce24.size());
    std::string out(plain.size(), '\0');
    enc.ProcessData(reinterpret_cast<byte *>(out.data()), reinterpret_cast<const byte *>(plain.data()), plain.size());
    return out;
}

std::string decrypt_xsalsa20_filter(const SecByteBlock &key, const byte (&nonce)[CryptoPP::XSalsa20::IV_LENGTH],
                                    const std::string &cipher)
{
    CryptoPP::XSalsa20::Decryption dec(key, key.size(), nonce);
    std::string recovered;
    CryptoPP::StringSource source(cipher, true,
                                  new CryptoPP::StreamTransformationFilter(dec, new CryptoPP::StringSink(recovered)));
    return recovered;
}

using NonceStream = CryptoPP::XSalsa20;

class SessionCipher
{
public:
    SessionCipher(const SecByteBlock &key, const SecByteBlock &nonce)
    {
        enc_.SetKeyWithIV(key, key.size(), nonce, nonce.size());
    }

    void apply(std::string &buffer)
    {
        enc_.ProcessString(reinterpret_cast<byte *>(buffer.data()), buffer.size());
    }

private:
    NonceStream::Encryption enc_;
};

std::unique_ptr<CryptoPP::SymmetricCipher> make_salsa20_unique(const SecByteBlock &key, const SecByteBlock &iv)
{
    auto cipher = std::make_unique<CryptoPP::Salsa20::Encryption>();
    cipher->SetKeyWithIV(key, key.size(), iv, iv.size());
    return cipher;
}

template <typename CIPHER>
class StreamEnvelope
{
public:
    StreamEnvelope(const SecByteBlock &key, const SecByteBlock &iv)
        : enc_(key, key.size(), iv)
    {
    }

    std::string seal(const std::string &plain)
    {
        std::string out;
        CryptoPP::StringSource source(plain, true, new CryptoPP::StreamTransformationFilter(enc_, new CryptoPP::StringSink(out)));
        return out;
    }

private:
    typename CIPHER::Encryption enc_;
};

std::string seal_with_envelope(const SecByteBlock &key, const SecByteBlock &iv, const std::string &plain)
{
    StreamEnvelope<CryptoPP::Salsa20> envelope(key, iv);
    return envelope.seal(plain);
}

std::string auto_xsalsa20(const byte (&key)[32], const byte (&nonce)[24], std::string data)
{
    auto dec = CryptoPP::XSalsa20::Decryption(key, sizeof key, nonce);
    dec.ProcessString(reinterpret_cast<byte *>(data.data()), data.size());
    return data;
}

std::string roundtrip()
{
    CryptoPP::AutoSeededRandomPool rng;
    SecByteBlock key(32);
    SecByteBlock nonce(24);
    rng.GenerateBlock(key, key.size());
    rng.GenerateBlock(nonce, nonce.size());
    SessionCipher session(key, nonce);
    std::string text = "payload";
    session.apply(text);
    return text;
}
