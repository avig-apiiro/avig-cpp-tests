// Crypto++ (8.9.0) ARC4 with the recommended CRYPTOPP_ENABLE_NAMESPACE_WEAK define. The class is declared as
// CryptoPP::Weak1::ARC4 in <cryptopp/arc4.h>; with the define set to >= 1 it is reached as CryptoPP::Weak::ARC4
// (namespace Weak { using namespace Weak1; }). ARC4 is a typedef of SymmetricCipherFinal<ARC4_Base>; ARC4::Encryption
// and ARC4::Decryption are the same type. MARC4 is ARC4 that drops the first 256 keystream bytes (RC4-drop[256]).
// ARC4 is also a RandomNumberGenerator, so it is used as a (weak) RNG too - still an RC4 use.
// Key length is a runtime argument (SetKey / constructor length, bytes, 1..256, default 16).
//
// Expected EncryptionAlgorithm usages:
//   RC4 | encrypt_in_place             | CryptoPP::Weak::ARC4 (ctor with key)                 | KeyLength=128 (16-byte key)
//   RC4 | encrypt_with_filter          | CryptoPP::Weak1::ARC4::Encryption + SetKey           | KeyLength=runtime
//   RC4 | decrypt_with_filter          | CryptoPP::Weak::ARC4::Decryption                     | KeyLength=runtime
//   RC4 | marc4_stream                 | CryptoPP::Weak::MARC4                                | Variant=MARC4 (drop-256)
//   RC4 | Rc4Cipher alias use          | Rc4Cipher (using alias of CryptoPP::Weak::ARC4)       | KeyLength=runtime
//   RC4 | make_polymorphic_rc4         | std::make_unique<W::ARC4> (namespace alias W = CryptoPP::Weak) | KeyLength=40 (5-byte key)
//   RC4 | rc4_rng                      | CryptoPP::Weak::ARC4 used as RandomNumberGenerator   |
//   RC4 | run_stream<CryptoPP::Weak::ARC4> | template argument                                 |
// Expected NOT detected:
//   CryptoPP::StreamTransformationFilter / StringSource / StringSink | generic pipeline plumbing
//   CRYPTOPP_ENABLE_NAMESPACE_WEAK          | macro shared with MD4/MD5/PanamaHash/DES-weak users

#define CRYPTOPP_ENABLE_NAMESPACE_WEAK 1
#include <cryptopp/arc4.h>
#include <cryptopp/filters.h>
#include <cryptopp/secblock.h>

#include <memory>
#include <string>

using Rc4Cipher = CryptoPP::Weak::ARC4;
namespace W = CryptoPP::Weak;

void encrypt_in_place(const CryptoPP::byte (&key)[16], CryptoPP::byte *data, size_t len)
{
    CryptoPP::Weak::ARC4 cipher(key, sizeof(key));
    cipher.ProcessData(data, data, len);
}

std::string encrypt_with_filter(const CryptoPP::SecByteBlock &key, const std::string &plain)
{
    CryptoPP::Weak1::ARC4::Encryption enc;
    enc.SetKey(key, key.size());
    std::string cipher;
    CryptoPP::StringSource source(plain, true,
                                  new CryptoPP::StreamTransformationFilter(enc, new CryptoPP::StringSink(cipher)));
    return cipher;
}

std::string decrypt_with_filter(const CryptoPP::SecByteBlock &key, const std::string &cipher)
{
    CryptoPP::Weak::ARC4::Decryption dec(key, key.size());
    std::string plain;
    CryptoPP::StringSource source(cipher, true,
                                  new CryptoPP::StreamTransformationFilter(dec, new CryptoPP::StringSink(plain)));
    return plain;
}

void marc4_stream(const CryptoPP::SecByteBlock &key, CryptoPP::byte *data, size_t len)
{
    CryptoPP::Weak::MARC4 cipher(key, key.size());
    cipher.ProcessData(data, data, len);
}

void alias_use(const CryptoPP::SecByteBlock &key, CryptoPP::byte *data, size_t len)
{
    Rc4Cipher cipher;
    cipher.SetKey(key, key.size());
    cipher.ProcessData(data, data, len);
}

std::unique_ptr<CryptoPP::SymmetricCipher> make_polymorphic_rc4(const CryptoPP::byte (&key)[5])
{
    return std::make_unique<W::ARC4>(key, sizeof(key));
}

void rc4_rng(const CryptoPP::byte *seed, size_t seed_len, CryptoPP::byte *out, size_t out_len)
{
    CryptoPP::Weak::ARC4 rng(seed, seed_len);
    rng.GenerateBlock(out, out_len);
}

template <class StreamCipher>
void run_stream(const CryptoPP::SecByteBlock &key, CryptoPP::byte *data, size_t len)
{
    typename StreamCipher::Encryption cipher(key, key.size());
    cipher.ProcessData(data, data, len);
}

void templated_rc4(const CryptoPP::SecByteBlock &key, CryptoPP::byte *data, size_t len)
{
    run_stream<CryptoPP::Weak::ARC4>(key, data, len);
}
