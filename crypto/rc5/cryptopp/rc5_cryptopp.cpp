// Crypto++ RC5 (cryptopp/rc5.h). Crypto++ implements RC5-32 only (32-bit words, 64-bit block) with DEFAULT 16 rounds
// (RC5::DEFAULT_ROUNDS) - not 12 like OpenSSL/LibTomCrypt. Key length 0..255 bytes, default 16.
// The algorithm is named by the class CryptoPP::RC5 (usually a template argument of a cipher-agnostic mode) or by the
// typedefs CryptoPP::RC5Encryption / CryptoPP::RC5Decryption.
//
// Expected EncryptionAlgorithm usages:
//   RC5 | cbc_encrypt               | CBC_Mode<RC5>::Encryption                          | Mode=CBC Padding=PKCS (default) KeyLength=runtime Rounds=16 (default)
//   RC5 | cbc_decrypt               | CBC_Mode<RC5>::Decryption                          | Mode=CBC
//   RC5 | ecb_no_padding            | ECB_Mode<RC5>::Encryption                          | Mode=ECB Padding=None
//   RC5 | cfb_ofb_ctr_cts           | CFB_Mode<RC5>::Encryption                          | Mode=CFB
//   RC5 | cfb_ofb_ctr_cts           | OFB_Mode<RC5>::Encryption                          | Mode=OFB
//   RC5 | cfb_ofb_ctr_cts           | CryptoPP::CTR_Mode<CryptoPP::RC5>::Encryption      | Mode=CTR (fully qualified, no using)
//   RC5 | cfb_ofb_ctr_cts           | CBC_CTS_Mode<RC5>::Encryption                      | Mode=CBC-CTS
//   RC5 | block_with_rounds         | RC5::Encryption(key, 16, 12)                       | Rounds=12 KeyLength=128 (ctor args)
//   RC5 | block_typedefs            | RC5Encryption / RC5Decryption                      | (typedefs of RC5::Encryption/Decryption)
//   RC5 | external_cipher_cbc       | RC5::Encryption + CBC_Mode_ExternalCipher::Encryption | Mode=CBC
//   RC5 | alias_and_auto            | using Rc5Cbc = CBC_Mode<RC5>; Rc5Cbc::Encryption, auto | Mode=CBC
//   RC5 | typedef_ofb               | typedef OFB_Mode<RC5>::Decryption Rc5OfbDec        | Mode=OFB
//   RC5 | unique_ptr_block          | std::unique_ptr<BlockCipher>(new RC5::Decryption(...)) | -
//   RC5 | make_unique_mode          | std::make_unique<CBC_Mode<RC5>::Decryption>()      | Mode=CBC
//   RC5 | set_key_with_rounds_param | CBC_Mode<RC5>::Encryption + MakeParameters(Name::Rounds(), 20) | Mode=CBC Rounds=20 (NameValuePairs)
//   RC5 | eax_aead                  | EAX<RC5>::Encryption                               | Mode=EAX
//   RC5 | cmac_tag                  | CMAC<RC5>                                          | MAC over RC5
//   RC5 | Rc5Box member             | RC5::Encryption member + RC5::DEFAULT_KEYLENGTH/BLOCKSIZE/DEFAULT_ROUNDS | -
// Expected NOT detected:
//   (none in this file; see not_rc5.cpp)

#include <cryptopp/argnames.h>
#include <cryptopp/cmac.h>
#include <cryptopp/eax.h>
#include <cryptopp/filters.h>
#include <cryptopp/modes.h>
#include <cryptopp/rc5.h>
#include <cryptopp/secblock.h>

#include <memory>
#include <string>

using namespace CryptoPP;

std::string cbc_encrypt(const SecByteBlock &key, const byte *iv, const std::string &plain)
{
    std::string out;
    CBC_Mode<RC5>::Encryption enc;
    enc.SetKeyWithIV(key, key.size(), iv);
    StringSource ss(plain, true, new StreamTransformationFilter(enc, new StringSink(out)));
    return out;
}

std::string cbc_decrypt(const SecByteBlock &key, const byte *iv, const std::string &cipherText)
{
    std::string out;
    CBC_Mode<RC5>::Decryption dec(key, key.size(), iv);
    StringSource ss(cipherText, true, new StreamTransformationFilter(dec, new StringSink(out)));
    return out;
}

std::string ecb_no_padding(const SecByteBlock &key, const std::string &blocks)
{
    std::string out;
    ECB_Mode<RC5>::Encryption enc(key, key.size());
    StringSource ss(blocks, true,
                    new StreamTransformationFilter(enc, new StringSink(out), BlockPaddingSchemeDef::NO_PADDING));
    return out;
}

void cfb_ofb_ctr_cts(const SecByteBlock &key, const byte *iv, byte *buf, size_t len)
{
    CFB_Mode<RC5>::Encryption cfb(key, key.size(), iv);
    cfb.ProcessData(buf, buf, len);

    OFB_Mode<RC5>::Encryption ofb(key, key.size(), iv);
    ofb.ProcessData(buf, buf, len);

    CryptoPP::CTR_Mode<CryptoPP::RC5>::Encryption ctr(key, key.size(), iv);
    ctr.ProcessData(buf, buf, len);

    std::string out;
    CBC_CTS_Mode<RC5>::Encryption cts(key, key.size(), iv);
    StringSource ss(buf, len, true, new StreamTransformationFilter(cts, new StringSink(out)));
}

void block_with_rounds(const byte *key16, const byte in[8], byte out[8])
{
    RC5::Encryption enc(key16, 16, 12);
    enc.ProcessBlock(in, out);
}

void block_typedefs(const byte *key, size_t keyLen, byte block[8])
{
    RC5Encryption enc(key, keyLen);
    enc.ProcessBlock(block);
    RC5Decryption dec(key, keyLen);
    dec.ProcessBlock(block);
}

std::string external_cipher_cbc(const SecByteBlock &key, const byte *iv, const std::string &plain)
{
    std::string out;
    RC5::Encryption block(key, key.size());
    CBC_Mode_ExternalCipher::Encryption cbc(block, iv);
    StringSource ss(plain, true, new StreamTransformationFilter(cbc, new StringSink(out)));
    return out;
}

using Rc5Cbc = CBC_Mode<RC5>;

std::string alias_and_auto(const SecByteBlock &key, const byte *iv, const std::string &plain)
{
    std::string out;
    Rc5Cbc::Encryption enc(key, key.size(), iv);
    auto &transform = enc;
    StringSource ss(plain, true, new StreamTransformationFilter(transform, new StringSink(out)));
    return out;
}

typedef OFB_Mode<RC5>::Decryption Rc5OfbDec;

void typedef_ofb(const SecByteBlock &key, const byte *iv, byte *buf, size_t len)
{
    Rc5OfbDec dec(key, key.size(), iv);
    dec.ProcessData(buf, buf, len);
}

std::unique_ptr<BlockCipher> unique_ptr_block(const byte *key, size_t keyLen)
{
    return std::unique_ptr<BlockCipher>(new RC5::Decryption(key, keyLen));
}

std::unique_ptr<SymmetricCipher> make_unique_mode(const SecByteBlock &key, const byte *iv)
{
    auto dec = std::make_unique<CBC_Mode<RC5>::Decryption>();
    dec->SetKeyWithIV(key, key.size(), iv);
    return dec;
}

std::string set_key_with_rounds_param(const SecByteBlock &key, const byte *iv, const std::string &plain)
{
    std::string out;
    CBC_Mode<RC5>::Encryption enc;
    enc.SetKey(key, key.size(), MakeParameters(Name::Rounds(), 20)(Name::IV(), ConstByteArrayParameter(iv, 8)));
    StringSource ss(plain, true, new StreamTransformationFilter(enc, new StringSink(out)));
    return out;
}

std::string eax_aead(const SecByteBlock &key, const byte *nonce, const std::string &plain)
{
    std::string out;
    EAX<RC5>::Encryption enc;
    enc.SetKeyWithIV(key, key.size(), nonce, 8);
    StringSource ss(plain, true, new AuthenticatedEncryptionFilter(enc, new StringSink(out)));
    return out;
}

std::string cmac_tag(const SecByteBlock &key, const std::string &msg)
{
    std::string tag;
    CMAC<RC5> mac(key, key.size());
    StringSource ss(msg, true, new HashFilter(mac, new StringSink(tag)));
    return tag;
}

class Rc5Box {
public:
    Rc5Box() : key_(RC5::DEFAULT_KEYLENGTH)
    {
        enc_.SetKeyWithRounds(key_, key_.size(), RC5::DEFAULT_ROUNDS);
    }

    unsigned block_size() const
    {
        return RC5::BLOCKSIZE;
    }

private:
    SecByteBlock key_;
    RC5::Encryption enc_;
};
