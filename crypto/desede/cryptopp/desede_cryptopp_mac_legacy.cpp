// Crypto++ 3DES used as a MAC, and the password-based Legacy* data encryptors from <cryptopp/default.h>, whose
// block cipher is `typedef DES_EDE2 LegacyBlockCipher` (Crypto++ 5.6.5 and earlier called these Default*; since 6.0
// Default* uses AES and the 3DES ones are Legacy*). The 3DES is NOT visible in the symbol name of Legacy*.
// Expected EncryptionAlgorithm usages:
//   DESede | cmac_3des               | CryptoPP::CMAC<CryptoPP::DES_EDE3>               | KeyLength=168 CryptoFunction=mac
//   DESede | cbc_mac_2key            | CryptoPP::CBC_MAC<CryptoPP::DES_EDE2>            | KeyLength=112 CryptoFunction=mac
//   DESede | legacy_encrypt          | CryptoPP::LegacyEncryptor                        | KeyLength=112 Mode=CBC
//   DESede | legacy_decrypt          | CryptoPP::LegacyDecryptor                        | KeyLength=112 Mode=CBC
//   DESede | legacy_encrypt_with_mac | CryptoPP::LegacyEncryptorWithMAC                 | KeyLength=112 Mode=CBC
//   DESede | legacy_decrypt_with_mac | CryptoPP::LegacyDecryptorWithMAC                 | KeyLength=112 Mode=CBC
// Expected NOT detected:
//   CryptoPP::DefaultEncryptor / DefaultEncryptorWithMAC | AES-128 since Crypto++ 6.0 (DES-EDE2 only in <= 5.6.5)
//   CryptoPP::HMAC<CryptoPP::SHA1>                       | hash MAC, unrelated

#include <cryptopp/cbcmac.h>
#include <cryptopp/cmac.h>
#include <cryptopp/default.h>
#include <cryptopp/des.h>
#include <cryptopp/filters.h>
#include <cryptopp/hmac.h>
#include <cryptopp/sha.h>

#include <string>

std::string cmac_3des(const CryptoPP::byte key[24], const std::string &msg)
{
    CryptoPP::CMAC<CryptoPP::DES_EDE3> mac(key, 24);
    std::string tag;
    CryptoPP::StringSource ss(msg, true, new CryptoPP::HashFilter(mac, new CryptoPP::StringSink(tag)));
    return tag;
}

std::string cbc_mac_2key(const CryptoPP::byte key[16], const std::string &msg)
{
    CryptoPP::CBC_MAC<CryptoPP::DES_EDE2> mac(key, 16);
    std::string tag;
    CryptoPP::StringSource ss(msg, true, new CryptoPP::HashFilter(mac, new CryptoPP::StringSink(tag)));
    return tag;
}

std::string legacy_encrypt(const char *password, const std::string &plain)
{
    std::string out;
    CryptoPP::StringSource ss(plain, true, new CryptoPP::LegacyEncryptor(password, new CryptoPP::StringSink(out)));
    return out;
}

std::string legacy_decrypt(const char *password, const std::string &cipher)
{
    std::string out;
    CryptoPP::StringSource ss(cipher, true, new CryptoPP::LegacyDecryptor(password, new CryptoPP::StringSink(out)));
    return out;
}

std::string legacy_encrypt_with_mac(const char *password, const std::string &plain)
{
    std::string out;
    CryptoPP::StringSource ss(plain, true,
                              new CryptoPP::LegacyEncryptorWithMAC(password, new CryptoPP::StringSink(out)));
    return out;
}

std::string legacy_decrypt_with_mac(const char *password, const std::string &cipher)
{
    std::string out;
    CryptoPP::StringSource ss(cipher, true,
                              new CryptoPP::LegacyDecryptorWithMAC(password, new CryptoPP::StringSink(out)));
    return out;
}

std::string modern_default(const char *password, const std::string &plain)
{
    std::string out;
    CryptoPP::StringSource ss(plain, true, new CryptoPP::DefaultEncryptorWithMAC(password, new CryptoPP::StringSink(out)));
    CryptoPP::HMAC<CryptoPP::SHA1> hmac;
    (void)hmac;
    return out;
}
