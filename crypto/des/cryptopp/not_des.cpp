// Expected EncryptionAlgorithm usages:
//   (none for DES)
// Expected NOT detected:
//   CryptoPP::DES_EDE2::Encryption / CryptoPP::DES_EDE2_Encryption | 2-key 3DES (DESede label); "DES" is a prefix of the class name
//   CryptoPP::DES_EDE3::Encryption / CryptoPP::DES_EDE3_Decryption | 3-key 3DES (DESede label)
//   CryptoPP::CBC_Mode<CryptoPP::DES_EDE3>::Encryption           | 3DES as template argument
//   CryptoPP::CBC_MAC<CryptoPP::DES_EDE3>                        | 3DES CBC-MAC
//   CryptoPP::DES::CorrectKeyParityBits (on a 3DES key)          | key utility on 3DES key material
//   DESCRIPTION / Describe (user code)                           | substring "DES"

#include <cryptopp/cbcmac.h>
#include <cryptopp/des.h>
#include <cryptopp/filters.h>
#include <cryptopp/modes.h>
#include <cryptopp/secblock.h>

#include <string>

#define DESCRIPTION "legacy cipher wrapper"

void triple_des_two_key(const CryptoPP::byte key[16], CryptoPP::byte block[8])
{
    CryptoPP::DES_EDE2::Encryption enc(key, CryptoPP::DES_EDE2::KEYLENGTH);
    enc.ProcessBlock(block);
    CryptoPP::DES_EDE2_Encryption enc2(key);
    enc2.ProcessBlock(block);
}

std::string triple_des_three_key(const CryptoPP::SecByteBlock &key, const CryptoPP::byte iv[8], const std::string &plain)
{
    std::string out;
    CryptoPP::CBC_Mode<CryptoPP::DES_EDE3>::Encryption enc(key, key.size(), iv);
    CryptoPP::StringSource ss(plain, true, new CryptoPP::StreamTransformationFilter(enc, new CryptoPP::StringSink(out)));
    CryptoPP::DES_EDE3::Encryption raw(key, key.size());
    CryptoPP::DES_EDE3_Decryption raw_dec(key, key.size());
    return out;
}

void triple_des_mac(const CryptoPP::byte key[24], const CryptoPP::byte *msg, size_t len, CryptoPP::byte mac[8])
{
    CryptoPP::CBC_MAC<CryptoPP::DES_EDE3> cbcMac(key, 24);
    cbcMac.CalculateDigest(mac, msg, len);
}

void fix_triple_des_key_parity(CryptoPP::byte key[24])
{
    for (int i = 0; i < 3; ++i) {
        CryptoPP::DES::CorrectKeyParityBits(key + 8 * i);
    }
}

std::string Describe()
{
    return DESCRIPTION;
}
