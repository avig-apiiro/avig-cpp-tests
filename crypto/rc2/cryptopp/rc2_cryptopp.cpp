// Expected EncryptionAlgorithm usages:
//   RC2 | raw_block_encrypt          | CryptoPP::RC2::Encryption (ctor key, 16)                   | KeyLength=128
//   RC2 | raw_block_decrypt_export   | CryptoPP::RC2::Decryption (ctor key, 16, 40)               | KeyLength=40 (effective bits, 3rd ctor arg)
//   RC2 | typedef_names              | CryptoPP::RC2Encryption / CryptoPP::RC2Decryption          | KeyLength=128
//   RC2 | cbc_encrypt                | CryptoPP::CBC_Mode<CryptoPP::RC2>::Encryption              | Mode=CBC
//   RC2 | ecb_decrypt                | CryptoPP::ECB_Mode<RC2>::Decryption                        | Mode=ECB
//   RC2 | stream_modes               | CFB_Mode<RC2>::Encryption / OFB_Mode<RC2>::Encryption / CTR_Mode<RC2>::Encryption | Mode=CFB / OFB / CTR
//   RC2 | effective_bits_via_params  | CBC_Mode<RC2>::Encryption + MakeParameters(Name::EffectiveKeyLength(), 64) | Mode=CBC KeyLength=64
//   RC2 | external_cipher            | CryptoPP::RC2::Encryption passed to CBC_Mode_ExternalCipher | Mode=CBC
//   RC2 | using_alias                | using Rc2Cbc = CBC_Mode<RC2>; Rc2Cbc::Decryption           | Mode=CBC (alias; stretch)
//   RC2 | heap_cipher                | std::unique_ptr<BlockCipher>(new RC2::Encryption(...))     | -
//   RC2 | auto_cipher                | auto enc = RC2::Encryption(...)                            | -
//   RC2 | mac_over_rc2               | CryptoPP::CBC_MAC<RC2> / CryptoPP::CMAC<RC2>               | (RC2 as MAC block cipher)
//   RC2 | algorithm_name             | CryptoPP::RC2::StaticAlgorithmName / RC2_Info              | (name query; optional)
// Expected NOT detected:
//   CryptoPP::BlockCipher / StreamTransformationFilter / StringSource | generic plumbing

#include <cryptopp/argnames.h>
#include <cryptopp/cbcmac.h>
#include <cryptopp/cmac.h>
#include <cryptopp/filters.h>
#include <cryptopp/modes.h>
#include <cryptopp/rc2.h>

#include <memory>
#include <string>

using namespace CryptoPP;

using Rc2Cbc = CBC_Mode<RC2>;

void raw_block_encrypt(const byte* key, const byte* in, byte* out)
{
    RC2::Encryption enc(key, 16);
    enc.ProcessBlock(in, out);
}

void raw_block_decrypt_export(const byte* key, const byte* in, byte* out)
{
    CryptoPP::RC2::Decryption dec(key, 16, 40);
    dec.ProcessBlock(in, out);
}

void typedef_names(const byte* key, byte* block)
{
    RC2Encryption enc(key, RC2::DEFAULT_KEYLENGTH);
    RC2Decryption dec(key, RC2::DEFAULT_KEYLENGTH);
    enc.ProcessBlock(block);
    dec.ProcessBlock(block);
}

std::string cbc_encrypt(const SecByteBlock& key, const byte* iv, const std::string& plain)
{
    std::string cipherText;
    CryptoPP::CBC_Mode<CryptoPP::RC2>::Encryption enc;
    enc.SetKeyWithIV(key, key.size(), iv);
    StringSource ss(plain, true, new StreamTransformationFilter(enc, new StringSink(cipherText)));
    return cipherText;
}

std::string ecb_decrypt(const SecByteBlock& key, const std::string& cipherText)
{
    std::string plain;
    ECB_Mode<RC2>::Decryption dec(key, key.size());
    StringSource ss(cipherText, true, new StreamTransformationFilter(dec, new StringSink(plain)));
    return plain;
}

void stream_modes(const byte* key, const byte* iv)
{
    CFB_Mode<RC2>::Encryption cfb(key, 16, iv);
    OFB_Mode<RC2>::Encryption ofb(key, 16, iv);
    CTR_Mode<RC2>::Encryption ctr(key, 16, iv);
}

void effective_bits_via_params(const byte* key, const byte* iv)
{
    CBC_Mode<RC2>::Encryption enc;
    AlgorithmParameters params = MakeParameters(Name::EffectiveKeyLength(), 64)(Name::IV(), ConstByteArrayParameter(iv, 8));
    enc.SetKey(key, 16, params);
}

void external_cipher(const byte* key, const byte* iv, byte* data, size_t len)
{
    RC2::Encryption block(key, 16);
    CBC_Mode_ExternalCipher::Encryption cbc(block, iv);
    cbc.ProcessData(data, data, len);
}

void using_alias(const byte* key, const byte* iv, byte* data, size_t len)
{
    Rc2Cbc::Decryption dec(key, 16, iv);
    dec.ProcessData(data, data, len);
}

std::unique_ptr<BlockCipher> heap_cipher(const byte* key)
{
    return std::unique_ptr<BlockCipher>(new RC2::Encryption(key, 16));
}

void auto_cipher(const byte* key, byte* block)
{
    auto enc = RC2::Encryption(key, 16, 128);
    enc.ProcessBlock(block);
}

void mac_over_rc2(const byte* key, const byte* msg, size_t len, byte* tag)
{
    CBC_MAC<RC2> cbcMac(key, 16);
    cbcMac.CalculateDigest(tag, msg, len);
    CMAC<RC2> cmac(key, 16);
    cmac.CalculateDigest(tag, msg, len);
}

std::string algorithm_name()
{
    return std::string(RC2::StaticAlgorithmName()) + std::to_string(RC2_Info::DEFAULT_EFFECTIVE_KEYLENGTH);
}
