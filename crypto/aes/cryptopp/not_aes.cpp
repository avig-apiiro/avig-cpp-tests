// False-positive traps for AES detection in Crypto++ code: the mode templates are cipher-agnostic.
// Expected EncryptionAlgorithm usages:
//   (none for AES in this file)
// Expected NOT detected:
//   GCM<Twofish> / CBC_Mode<Serpent> / CTR_Mode<ARIA> / EAX<Camellia> / CCM<SM4> | AES-candidate or other block ciphers inside the same mode templates
//   CMAC<DES_EDE3> | CMAC over a non-AES cipher
//   LegacyEncryptor / LegacyDecryptor | DES_EDE2 based (LegacyBlockCipher)
//   ChaCha20Poly1305::Encryption | different AEAD
//   HasAESNI / HasAES | CPU feature probes; the name contains AES but no encryption happens
//   AESNI_ENABLED_FLAG | user constant whose name contains AES

#include <cryptopp/aria.h>
#include <cryptopp/camellia.h>
#include <cryptopp/ccm.h>
#include <cryptopp/chachapoly.h>
#include <cryptopp/cmac.h>
#include <cryptopp/cpu.h>
#include <cryptopp/default.h>
#include <cryptopp/des.h>
#include <cryptopp/eax.h>
#include <cryptopp/filters.h>
#include <cryptopp/gcm.h>
#include <cryptopp/modes.h>
#include <cryptopp/serpent.h>
#include <cryptopp/sm4.h>
#include <cryptopp/twofish.h>

#include <string>

constexpr bool AESNI_ENABLED_FLAG = true;

void other_block_ciphers(const CryptoPP::byte key[16], const CryptoPP::byte iv[16])
{
    CryptoPP::GCM<CryptoPP::Twofish>::Encryption gcm;
    gcm.SetKeyWithIV(key, 16, iv, 12);
    CryptoPP::CBC_Mode<CryptoPP::Serpent>::Encryption cbc(key, 16, iv);
    CryptoPP::CTR_Mode<CryptoPP::ARIA>::Encryption ctr(key, 16, iv);
    CryptoPP::EAX<CryptoPP::Camellia>::Encryption eax;
    eax.SetKeyWithIV(key, 16, iv, 16);
    CryptoPP::CCM<CryptoPP::SM4>::Encryption ccm;
    ccm.SetKeyWithIV(key, 16, iv, 12);
}

std::string cmac_3des(const CryptoPP::byte key[24], const std::string& msg)
{
    CryptoPP::CMAC<CryptoPP::DES_EDE3> mac(key, 24);
    std::string tag;
    CryptoPP::StringSource ss(msg, true, new CryptoPP::HashFilter(mac, new CryptoPP::StringSink(tag)));
    return tag;
}

std::string legacy_box(const std::string& password, const std::string& plain)
{
    std::string cipher;
    CryptoPP::StringSource ss(plain, true, new CryptoPP::LegacyEncryptor(password.c_str(), new CryptoPP::StringSink(cipher)));
    return cipher;
}

void chacha_poly(const CryptoPP::byte key[32], const CryptoPP::byte nonce[12])
{
    CryptoPP::ChaCha20Poly1305::Encryption e;
    e.SetKeyWithIV(key, 32, nonce, 12);
}

bool cpu_has_aes()
{
#if (CRYPTOPP_BOOL_X86 || CRYPTOPP_BOOL_X32 || CRYPTOPP_BOOL_X64)
    return AESNI_ENABLED_FLAG && CryptoPP::HasAESNI();
#elif (CRYPTOPP_BOOL_ARM32 || CRYPTOPP_BOOL_ARMV8)
    return AESNI_ENABLED_FLAG && CryptoPP::HasAES();
#else
    return false;
#endif
}
