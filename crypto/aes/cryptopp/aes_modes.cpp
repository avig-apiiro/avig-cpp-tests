// Crypto++ 8.x: AES is named by the class CryptoPP::AES (a typedef of CryptoPP::Rijndael), almost always as a template
// argument of a mode template. Key length is NOT in the type: it is the runtime length passed to SetKey/SetKeyWithIV or the
// mode constructor (16/24/32 bytes; AES::DEFAULT_KEYLENGTH=16, AES::MAX_KEYLENGTH=32).
// Expected EncryptionAlgorithm usages:
//   AES | raw_block               | CryptoPP::AES::Encryption                 | Mode=ECB (raw block cipher) KeyLength=128 (AES::DEFAULT_KEYLENGTH)
//   AES | raw_block               | CryptoPP::AESDecryption                   | Mode=ECB (typedef of RijndaelDecryption)
//   AES | ecb_encrypt             | CryptoPP::ECB_Mode<CryptoPP::AES>::Encryption | Mode=ECB Padding=PKCS7 (StreamTransformationFilter default)
//   AES | cbc_encrypt             | CBC_Mode<AES>::Encryption (using namespace)   | Mode=CBC KeyLength=256 (AES::MAX_KEYLENGTH)
//   AES | cbc_decrypt_nopad       | CBC_Mode<AES>::Decryption                 | Mode=CBC Padding=None (NO_PADDING)
//   AES | cbc_cts                 | CBC_CTS_Mode<AES>::Encryption             | Mode=CBC Padding=CTS
//   AES | cfb_variants            | CFB_Mode<AES>::Encryption                 | Mode=CFB
//   AES | cfb_variants            | CFB_FIPS_Mode<AES>::Encryption            | Mode=CFB
//   AES | ofb_stream              | OFB_Mode<AES>::Encryption                 | Mode=OFB
//   AES | AesCtr alias            | CTR_Mode<AES>::Encryption                 | Mode=CTR (using alias, used in ctr_stream)
//   AES | xts_sector              | XTS_Mode<AES>::Encryption                 | Mode=XTS KeyLength=256 (64-byte key = 2 x AES-256)
//   AES | xts_sector              | XTS<AES>::Decryption                      | Mode=XTS (XTS_Mode is a macro for XTS)
//   AES | rijndael_spelling       | CryptoPP::Rijndael::Encryption            | Mode=ECB (Rijndael == AES in Crypto++)
//   AES | rijndael_spelling       | CBC_Mode<Rijndael>::Encryption            | Mode=CBC
//   AES | external_cipher         | AES::Encryption + CBC_Mode_ExternalCipher::Encryption | Mode=CBC (AES object passed by reference)
//   AES | unique_ptr_mode         | std::make_unique<CTR_Mode<AES>::Encryption> | Mode=CTR (auto + unique_ptr)
//   AES | cmac_tag                | CMAC<AES>                                 | CryptoFunction=MAC (AES-CMAC)
//   AES | password_box            | DefaultEncryptorWithMAC                   | Mode=CBC KeyLength=128 (typedef over DefaultBlockCipher = AES, HMAC-SHA256, PBKDF)
//   AES | password_box            | DefaultDecryptorWithMAC                   | Mode=CBC KeyLength=128
//   AES | x917_rng                | AutoSeededX917RNG<AES>                    | CryptoFunction=RNG (AES is the X9.17 generator primitive)
// Expected NOT detected:
//   StreamTransformationFilter / StringSource / StringSink / ArraySink | cipher-agnostic pipeline classes
//   AutoSeededRandomPool | RNG (internally AES-based since 5.5, but AES is not named in user code)
//   SecByteBlock | key storage

#include <cryptopp/aes.h>
#include <cryptopp/cmac.h>
#include <cryptopp/default.h>
#include <cryptopp/filters.h>
#include <cryptopp/modes.h>
#include <cryptopp/osrng.h>
#include <cryptopp/rijndael.h>
#include <cryptopp/xts.h>

#include <memory>
#include <string>

using AesCtr = CryptoPP::CTR_Mode<CryptoPP::AES>::Encryption;

std::string raw_block(const CryptoPP::byte* key, const CryptoPP::byte block[16])
{
    CryptoPP::AES::Encryption enc(key, CryptoPP::AES::DEFAULT_KEYLENGTH);
    CryptoPP::byte out[CryptoPP::AES::BLOCKSIZE];
    enc.ProcessBlock(block, out);

    CryptoPP::AESDecryption dec(key, CryptoPP::AES::DEFAULT_KEYLENGTH);
    dec.ProcessBlock(out);
    return std::string(reinterpret_cast<const char*>(out), sizeof(out));
}

std::string ecb_encrypt(const CryptoPP::SecByteBlock& key, const std::string& plain)
{
    CryptoPP::ECB_Mode<CryptoPP::AES>::Encryption e;
    e.SetKey(key, key.size());
    std::string cipher;
    CryptoPP::StringSource ss(plain, true,
                              new CryptoPP::StreamTransformationFilter(e, new CryptoPP::StringSink(cipher)));
    return cipher;
}

using namespace CryptoPP;

std::string cbc_encrypt(const SecByteBlock& key, const byte iv[AES::BLOCKSIZE], const std::string& plain)
{
    CBC_Mode<AES>::Encryption e;
    e.SetKeyWithIV(key, AES::MAX_KEYLENGTH, iv);
    std::string cipher;
    StringSource ss(plain, true, new StreamTransformationFilter(e, new StringSink(cipher)));
    return cipher;
}

std::string cbc_decrypt_nopad(const SecByteBlock& key, const byte iv[16], const std::string& cipher)
{
    CBC_Mode<AES>::Decryption d(key, key.size(), iv);
    std::string plain;
    StringSource ss(cipher, true,
                    new StreamTransformationFilter(d, new StringSink(plain), StreamTransformationFilter::NO_PADDING));
    return plain;
}

std::string cbc_cts(const SecByteBlock& key, const byte iv[16], const std::string& plain)
{
    CBC_CTS_Mode<AES>::Encryption e(key, key.size(), iv);
    std::string cipher;
    StringSource ss(plain, true, new StreamTransformationFilter(e, new StringSink(cipher)));
    return cipher;
}

void cfb_variants(const SecByteBlock& key, const byte iv[16], byte* buf, size_t n)
{
    CFB_Mode<AES>::Encryption cfb(key, key.size(), iv);
    cfb.ProcessData(buf, buf, n);

    CFB_FIPS_Mode<AES>::Encryption fips(key, key.size(), iv);
    fips.ProcessData(buf, buf, n);
}

void ofb_stream(const SecByteBlock& key, const byte iv[16], byte* buf, size_t n)
{
    OFB_Mode<AES>::Encryption ofb;
    ofb.SetKeyWithIV(key, key.size(), iv, AES::BLOCKSIZE);
    ofb.ProcessData(buf, buf, n);
}

void ctr_stream(const SecByteBlock& key, const byte iv[16], byte* buf, size_t n)
{
    AesCtr ctr(key, key.size(), iv);
    ctr.ProcessData(buf, buf, n);
}

void xts_sector(const byte key[64], const byte tweak[16], byte* sector, size_t n)
{
    XTS_Mode<AES>::Encryption enc;
    enc.SetKeyWithIV(key, 64, tweak);
    enc.ProcessData(sector, sector, n);

    XTS<AES>::Decryption dec(key, 64, tweak);
    dec.ProcessData(sector, sector, n);
}

void rijndael_spelling(const byte key[16], const byte iv[16], byte* buf, size_t n)
{
    Rijndael::Encryption block(key, 16);
    block.ProcessBlock(buf);

    CBC_Mode<Rijndael>::Encryption cbc(key, 16, iv);
    cbc.ProcessData(buf, buf, n);
}

void external_cipher(const byte key[32], const byte iv[16], byte* buf, size_t n)
{
    AES::Encryption aes(key, 32);
    CBC_Mode_ExternalCipher::Encryption cbc(aes, iv);
    cbc.ProcessData(buf, buf, n);
}

std::unique_ptr<SymmetricCipher> unique_ptr_mode(const SecByteBlock& key, const byte iv[16])
{
    auto ctr = std::make_unique<CTR_Mode<AES>::Encryption>(key, key.size(), iv);
    return ctr;
}

std::string cmac_tag(const SecByteBlock& key, const std::string& msg)
{
    CMAC<AES> mac(key, key.size());
    std::string tag;
    StringSource ss(msg, true, new HashFilter(mac, new StringSink(tag)));
    return tag;
}

std::string password_box(const std::string& password, const std::string& plain)
{
    std::string cipher;
    StringSource ss(plain, true, new DefaultEncryptorWithMAC(password.c_str(), new StringSink(cipher)));
    std::string back;
    StringSource ds(cipher, true, new DefaultDecryptorWithMAC(password.c_str(), new StringSink(back)));
    return cipher;
}

void x917_rng(byte* out, size_t n)
{
    AutoSeededX917RNG<AES> rng;
    rng.GenerateBlock(out, n);
    AutoSeededRandomPool pool;
    pool.GenerateBlock(out, n);
}
