// False-positive traps for DESede in Crypto++ code. All of these live in the SAME header (<cryptopp/des.h>) as
// DES_EDE2/DES_EDE3, so the include alone must never be the signal. Class matching must be exact: "DES" is a prefix
// of "DES_EDE3" and "DES_XEX3".
// Expected EncryptionAlgorithm usages:
//   DES (not DESede) | single_des_cbc   | CryptoPP::CBC_Mode<CryptoPP::DES>::Encryption | single DES
//   DES (not DESede) | single_des_block | CryptoPP::DESEncryption (typedef of DES::Encryption) | single DES
// Expected NOT detected (as DESede):
//   CryptoPP::DES_XEX3 / CryptoPP::DES_XEX3_Encryption        | DESX (DES-XEX3), a different construction
//   CryptoPP::DES::CorrectKeyParityBits / CheckKeyParityBits   | static parity helpers on the single-DES class, shared by 3DES keys
//   CryptoPP::CBC_Mode<CryptoPP::AES>::Encryption              | different algorithm
//   CryptoPP::DefaultEncryptor                                 | AES since Crypto++ 6.0
//   des_ede3_key / tripleDesEnabled                            | user identifiers containing the substring

#include <cryptopp/aes.h>
#include <cryptopp/default.h>
#include <cryptopp/des.h>
#include <cryptopp/filters.h>
#include <cryptopp/modes.h>

#include <string>

void single_des_cbc(const CryptoPP::byte key[8], const CryptoPP::byte iv[8])
{
    CryptoPP::CBC_Mode<CryptoPP::DES>::Encryption enc(key, 8, iv);
    (void)enc;
}

void single_des_block(const CryptoPP::byte key[8], CryptoPP::byte block[8])
{
    CryptoPP::DESEncryption des(key, 8);
    des.ProcessBlock(block);
}

void desx(const CryptoPP::byte key[24], CryptoPP::byte block[8])
{
    CryptoPP::DES_XEX3::Encryption a(key, 24);
    a.ProcessBlock(block);
    CryptoPP::DES_XEX3_Encryption b(key, 24);
    b.ProcessBlock(block);
}

void parity(CryptoPP::byte des_ede3_key[24])
{
    for (int i = 0; i < 3; ++i) {
        CryptoPP::DES::CorrectKeyParityBits(des_ede3_key + 8 * i);
    }
}

void unrelated(const CryptoPP::byte key[16], const CryptoPP::byte iv[16], const char *password)
{
    CryptoPP::CBC_Mode<CryptoPP::AES>::Encryption aes(key, 16, iv);
    std::string out;
    CryptoPP::StringSource ss("x", true, new CryptoPP::DefaultEncryptor(password, new CryptoPP::StringSink(out)));
}

static bool tripleDesEnabled = false;

bool triple_des_flag()
{
    return tripleDesEnabled;
}
