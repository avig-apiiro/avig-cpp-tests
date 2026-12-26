// Crypto++ 8.x authenticated modes over AES: GCM, CCM, EAX. AES is the first template argument; the tag size is a
// template argument for CCM (default 16) and a runtime argument (filter macSize / EncryptAndAuthenticate) for GCM/EAX.
// Crypto++ has no OCB, SIV, GCM-SIV or AES key-wrap.
// Expected EncryptionAlgorithm usages:
//   AES | gcm_seal                | CryptoPP::GCM<CryptoPP::AES>::Encryption      | Mode=GCM KeyLength=256 (32-byte key literal)
//   AES | gcm_open                | CryptoPP::GCM<CryptoPP::AES>::Decryption      | Mode=GCM
//   AES | gcm_64k_tables          | GCM<AES, GCM_64K_Tables>::Encryption          | Mode=GCM (second template argument is a table-size option)
//   AES | AesGcm typedef / gcm_typedef | GCM<AES>::Encryption via typedef AesGcm | Mode=GCM
//   AES | ccm_seal                | CCM<AES, 12>::Encryption                      | Mode=CCM TagLength=12
//   AES | ccm_seal (default tag)  | CCM<AES>::Decryption                          | Mode=CCM TagLength=16
//   AES | eax_seal                | EAX<AES>::Encryption                          | Mode=EAX
//   AES | AesGcmCodec (member)    | GCM<AES>::Encryption member + GCM<AES>::Decryption member | Mode=GCM (class members, template alias)
// Expected NOT detected:
//   AuthenticatedEncryptionFilter / AuthenticatedDecryptionFilter | cipher-agnostic filters
//   GCM_64K_Tables | table option enum, not an algorithm

#include <cryptopp/aes.h>
#include <cryptopp/ccm.h>
#include <cryptopp/eax.h>
#include <cryptopp/filters.h>
#include <cryptopp/gcm.h>

#include <string>

typedef CryptoPP::GCM<CryptoPP::AES> AesGcm;

template <class Mode>
using EncryptorOf = typename Mode::Encryption;

std::string gcm_seal(const CryptoPP::byte key[32], const CryptoPP::byte iv[12], const std::string& plain)
{
    CryptoPP::GCM<CryptoPP::AES>::Encryption e;
    e.SetKeyWithIV(key, 32, iv, 12);
    std::string cipher;
    CryptoPP::StringSource ss(plain, true,
                              new CryptoPP::AuthenticatedEncryptionFilter(e, new CryptoPP::StringSink(cipher), false, 16));
    return cipher;
}

bool gcm_open(const CryptoPP::byte* key, size_t keyLen, const CryptoPP::byte iv[12], const std::string& cipher,
              std::string& plain)
{
    CryptoPP::GCM<CryptoPP::AES>::Decryption d;
    d.SetKeyWithIV(key, keyLen, iv, 12);
    CryptoPP::AuthenticatedDecryptionFilter df(d, new CryptoPP::StringSink(plain));
    CryptoPP::StringSource ss(cipher, true, new CryptoPP::Redirector(df));
    return df.GetLastResult();
}

void gcm_64k_tables(const CryptoPP::byte key[16], const CryptoPP::byte iv[12], const CryptoPP::byte* msg, size_t n,
                    CryptoPP::byte* out, CryptoPP::byte tag[16])
{
    CryptoPP::GCM<CryptoPP::AES, CryptoPP::GCM_64K_Tables>::Encryption e;
    e.SetKeyWithIV(key, 16, iv, 12);
    e.EncryptAndAuthenticate(out, tag, 16, iv, 12, nullptr, 0, msg, n);
}

void gcm_typedef(const CryptoPP::byte key[16], const CryptoPP::byte iv[12], const CryptoPP::byte* msg, size_t n,
                 CryptoPP::byte* out, CryptoPP::byte tag[16])
{
    EncryptorOf<AesGcm> e;
    e.SetKeyWithIV(key, 16, iv, 12);
    e.EncryptAndAuthenticate(out, tag, 16, iv, 12, nullptr, 0, msg, n);
}

void ccm_seal(const CryptoPP::byte key[16], const CryptoPP::byte nonce[12], const CryptoPP::byte* msg, size_t n,
              CryptoPP::byte* out, CryptoPP::byte* tag)
{
    CryptoPP::CCM<CryptoPP::AES, 12>::Encryption e;
    e.SetKeyWithIV(key, 16, nonce, 12);
    e.SpecifyDataLengths(0, n, 0);
    e.EncryptAndAuthenticate(out, tag, 12, nonce, 12, nullptr, 0, msg, n);

    CryptoPP::CCM<CryptoPP::AES>::Decryption d;
    d.SetKeyWithIV(key, 16, nonce, 12);
}

void eax_seal(const CryptoPP::byte key[16], const CryptoPP::byte nonce[16], const CryptoPP::byte* msg, size_t n,
              CryptoPP::byte* out, CryptoPP::byte tag[16])
{
    CryptoPP::EAX<CryptoPP::AES>::Encryption e;
    e.SetKeyWithIV(key, 16, nonce, 16);
    e.EncryptAndAuthenticate(out, tag, 16, nonce, 16, nullptr, 0, msg, n);
}

class AesGcmCodec {
public:
    AesGcmCodec(const CryptoPP::byte* key, size_t keyLen, const CryptoPP::byte iv[12])
    {
        enc_.SetKeyWithIV(key, keyLen, iv, 12);
        dec_.SetKeyWithIV(key, keyLen, iv, 12);
    }

private:
    CryptoPP::GCM<CryptoPP::AES>::Encryption enc_;
    CryptoPP::GCM<CryptoPP::AES>::Decryption dec_;
};
