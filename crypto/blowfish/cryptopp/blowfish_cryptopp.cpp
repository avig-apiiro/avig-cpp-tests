// Crypto++ Blowfish (cryptopp/blowfish.h). Blowfish is named only by the class CryptoPP::Blowfish (or the typedefs
// BlowfishEncryption / BlowfishDecryption), usually as the template argument of a cipher-agnostic mode template.
// Key length is a runtime argument (SetKey / SetKeyWithIV length, 4..56 bytes, default Blowfish::DEFAULT_KEYLENGTH=16).
//
// Expected EncryptionAlgorithm usages:
//   Blowfish | cbc_pkcs_pipeline            | CryptoPP::CBC_Mode<CryptoPP::Blowfish>::Encryption     | Mode=CBC Padding=PKCS (StreamTransformationFilter default) KeyLength=128
//   Blowfish | cbc_decrypt_no_padding       | CBC_Mode<Blowfish>::Decryption                         | Mode=CBC Padding=NONE
//   Blowfish | ecb_mode                     | ECB_Mode<Blowfish>::Encryption                         | Mode=ECB
//   Blowfish | cts_mode                     | CBC_CTS_Mode<Blowfish>::Encryption                     | Mode=CBC-CTS
//   Blowfish | cfb_ofb_ctr                  | CFB_Mode<Blowfish>::Encryption                         | Mode=CFB
//   Blowfish | cfb_ofb_ctr                  | OFB_Mode<Blowfish>::Encryption                         | Mode=OFB
//   Blowfish | cfb_ofb_ctr                  | CTR_Mode<Blowfish>::Encryption                         | Mode=CTR
//   Blowfish | eax_aead                     | EAX<Blowfish>::Encryption                              | Mode=EAX
//   Blowfish | cmac_tag                     | CMAC<Blowfish>                                         | CryptoFunction=MAC
//   Blowfish | raw_block                    | CryptoPP::BlowfishEncryption (typedef of Blowfish::Encryption) | KeyLength=448 (Blowfish::MAX_KEYLENGTH)
//   Blowfish | raw_block                    | CryptoPP::BlowfishDecryption                           | KeyLength=448
//   Blowfish | external_cipher_cbc          | Blowfish::Encryption + CBC_Mode_ExternalCipher::Encryption | Mode=CBC
//   Blowfish | BfCbc alias (using)          | CBC_Mode<Blowfish> via `using BfCbc = ...`             | Mode=CBC
//   Blowfish | make_unique_cipher           | std::unique_ptr<SymmetricCipher> = std::make_unique<CFB_Mode<Blowfish>::Encryption> | Mode=CFB
//   Blowfish | algorithm_name               | Blowfish::StaticAlgorithmName()                        | (reference only)
// Expected NOT detected:
//   StreamTransformationFilter / StringSource / StringSink | cipher-agnostic plumbing
//   AutoSeededRandomPool / SecByteBlock                    | RNG / buffer

#include <cryptopp/blowfish.h>
#include <cryptopp/cmac.h>
#include <cryptopp/eax.h>
#include <cryptopp/filters.h>
#include <cryptopp/modes.h>
#include <cryptopp/osrng.h>
#include <cryptopp/secblock.h>

#include <memory>
#include <string>

using namespace CryptoPP;

std::string cbc_pkcs_pipeline(const std::string &plain)
{
    AutoSeededRandomPool rng;
    SecByteBlock key(Blowfish::DEFAULT_KEYLENGTH);
    byte iv[Blowfish::BLOCKSIZE];
    rng.GenerateBlock(key, key.size());
    rng.GenerateBlock(iv, sizeof(iv));

    std::string cipher;
    CryptoPP::CBC_Mode<CryptoPP::Blowfish>::Encryption enc;
    enc.SetKeyWithIV(key, key.size(), iv);
    StringSource ss(plain, true, new StreamTransformationFilter(enc, new StringSink(cipher)));
    return cipher;
}

std::string cbc_decrypt_no_padding(const SecByteBlock &key, const byte *iv, const std::string &cipher)
{
    std::string plain;
    CBC_Mode<Blowfish>::Decryption dec(key, key.size(), iv);
    StringSource ss(cipher, true,
                    new StreamTransformationFilter(dec, new StringSink(plain),
                                                   BlockPaddingSchemeDef::NO_PADDING));
    return plain;
}

std::string ecb_mode(const SecByteBlock &key, const std::string &plain)
{
    std::string out;
    ECB_Mode<Blowfish>::Encryption enc(key, key.size());
    StringSource ss(plain, true, new StreamTransformationFilter(enc, new StringSink(out)));
    return out;
}

std::string cts_mode(const SecByteBlock &key, const byte *iv, const std::string &plain)
{
    std::string out;
    CBC_CTS_Mode<Blowfish>::Encryption enc(key, key.size(), iv);
    StringSource ss(plain, true, new StreamTransformationFilter(enc, new StringSink(out)));
    return out;
}

void cfb_ofb_ctr(const SecByteBlock &key, const byte *iv, byte *buf, size_t len)
{
    CFB_Mode<Blowfish>::Encryption cfb(key, key.size(), iv);
    cfb.ProcessData(buf, buf, len);

    OFB_Mode<Blowfish>::Encryption ofb(key, key.size(), iv);
    ofb.ProcessData(buf, buf, len);

    CTR_Mode<Blowfish>::Encryption ctr;
    ctr.SetKeyWithIV(key, key.size(), iv);
    ctr.ProcessData(buf, buf, len);
}

std::string eax_aead(const SecByteBlock &key, const byte *nonce, size_t nonceLen, const std::string &plain)
{
    std::string out;
    EAX<Blowfish>::Encryption enc;
    enc.SetKeyWithIV(key, key.size(), nonce, nonceLen);
    StringSource ss(plain, true, new AuthenticatedEncryptionFilter(enc, new StringSink(out)));
    return out;
}

std::string cmac_tag(const SecByteBlock &key, const std::string &msg)
{
    std::string mac;
    CMAC<Blowfish> cmac(key, key.size());
    StringSource ss(msg, true, new HashFilter(cmac, new StringSink(mac)));
    return mac;
}

void raw_block(const byte key[Blowfish::MAX_KEYLENGTH], byte block[Blowfish::BLOCKSIZE])
{
    BlowfishEncryption e(key, Blowfish::MAX_KEYLENGTH);
    e.ProcessBlock(block);
    CryptoPP::BlowfishDecryption d(key, Blowfish::MAX_KEYLENGTH);
    d.ProcessBlock(block);
}

std::string external_cipher_cbc(const SecByteBlock &key, const byte *iv, const std::string &plain)
{
    Blowfish::Encryption block(key, key.size());
    CBC_Mode_ExternalCipher::Encryption cbc(block, iv);
    std::string out;
    StringSource ss(plain, true, new StreamTransformationFilter(cbc, new StringSink(out)));
    return out;
}

using BfCbc = CBC_Mode<Blowfish>;

class BfCbcBox {
public:
    BfCbcBox(const SecByteBlock &key, const byte *iv)
        : enc_(key, key.size(), iv)
    {
    }

    std::string seal(const std::string &plain)
    {
        std::string out;
        StringSource ss(plain, true, new StreamTransformationFilter(enc_, new StringSink(out)));
        return out;
    }

private:
    BfCbc::Encryption enc_;
};

std::unique_ptr<SymmetricCipher> make_unique_cipher(const SecByteBlock &key, const byte *iv)
{
    auto cipher = std::make_unique<CFB_Mode<Blowfish>::Encryption>(key, key.size(), iv);
    return cipher;
}

std::string algorithm_name()
{
    return Blowfish::StaticAlgorithmName();
}
