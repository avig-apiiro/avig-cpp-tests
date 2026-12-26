// Expected EncryptionAlgorithm usages:
//   DES | raw_block_cipher             | CryptoPP::DES::Encryption                        | KeyLength=56
//   DES | raw_block_cipher             | CryptoPP::DES::Decryption                        | KeyLength=56
//   DES | ecb_mode                     | CryptoPP::ECB_Mode<CryptoPP::DES>::Encryption    | KeyLength=56 Mode=ECB
//   DES | cbc_mode_with_filter         | CryptoPP::CBC_Mode<CryptoPP::DES>::Encryption    | KeyLength=56 Mode=CBC
//   DES | cbc_mode_with_filter         | CryptoPP::CBC_Mode<CryptoPP::DES>::Decryption    | KeyLength=56 Mode=CBC
//   DES | other_modes                  | CFB_Mode<DES>::Encryption (using namespace)      | KeyLength=56 Mode=CFB
//   DES | other_modes                  | OFB_Mode<DES>::Encryption (using namespace)      | KeyLength=56 Mode=OFB
//   DES | other_modes                  | CTR_Mode<DES>::Encryption (using namespace)      | KeyLength=56 Mode=CTR
//   DES | other_modes                  | CBC_CTS_Mode<DES>::Encryption (using namespace)  | KeyLength=56 Mode=CBC Padding=CTS
//   DES | alias_and_auto               | DesCbc = CryptoPP::CBC_Mode<CryptoPP::DES> (using alias) | KeyLength=56 Mode=CBC
//   DES | typedef_names                | CryptoPP::DESEncryption                          | KeyLength=56
//   DES | typedef_names                | CryptoPP::DESDecryption                          | KeyLength=56
//   DES | unique_ptr_block_cipher      | CryptoPP::DES::Encryption (new into std::unique_ptr<BlockCipher>) | KeyLength=56
//   DES | desx                         | CryptoPP::DES_XEX3::Encryption                   | Variant=DESX
//   DES | desx                         | CryptoPP::DES_XEX3_Decryption                    | Variant=DESX
//   DES | des_macs                     | CryptoPP::CBC_MAC<CryptoPP::DES>                 | KeyLength=56 CryptoFunction=MAC
//   DES | des_macs                     | CryptoPP::DMAC<CryptoPP::DES>                    | KeyLength=56 CryptoFunction=MAC
//   DES | LegacyEnvelope ctor          | LegacyCipher<CryptoPP::DES> (DES as template argument of a user template; stretch) | KeyLength=56
// Expected NOT detected:
//   CryptoPP::DES::CorrectKeyParityBits / CheckKeyParityBits | static key utilities, also used on 3DES key parts
//   CryptoPP::DES::BLOCKSIZE / DES::DEFAULT_KEYLENGTH       | constants only (judgement: harmless if matched alongside a cipher)
//   CryptoPP::StreamTransformationFilter / StringSource     | generic plumbing

#include <cryptopp/cbcmac.h>
#include <cryptopp/des.h>
#include <cryptopp/dmac.h>
#include <cryptopp/filters.h>
#include <cryptopp/modes.h>
#include <cryptopp/secblock.h>

#include <memory>
#include <string>

using DesCbc = CryptoPP::CBC_Mode<CryptoPP::DES>;

void raw_block_cipher(const CryptoPP::byte key[8], const CryptoPP::byte in[8], CryptoPP::byte out[8])
{
    CryptoPP::DES::Encryption enc(key, CryptoPP::DES::DEFAULT_KEYLENGTH);
    enc.ProcessBlock(in, out);
    CryptoPP::DES::Decryption dec(key, CryptoPP::DES::DEFAULT_KEYLENGTH);
    dec.ProcessBlock(out);
}

std::string ecb_mode(const CryptoPP::SecByteBlock &key, const std::string &plain)
{
    std::string cipher;
    CryptoPP::ECB_Mode<CryptoPP::DES>::Encryption enc;
    enc.SetKey(key, key.size());
    CryptoPP::StringSource ss(plain, true,
                              new CryptoPP::StreamTransformationFilter(enc, new CryptoPP::StringSink(cipher)));
    return cipher;
}

std::string cbc_mode_with_filter(const CryptoPP::SecByteBlock &key, const CryptoPP::byte iv[8], const std::string &plain)
{
    std::string cipher;
    std::string recovered;
    CryptoPP::CBC_Mode<CryptoPP::DES>::Encryption enc;
    enc.SetKeyWithIV(key, key.size(), iv);
    CryptoPP::StringSource s1(plain, true,
                              new CryptoPP::StreamTransformationFilter(enc, new CryptoPP::StringSink(cipher)));
    CryptoPP::CBC_Mode<CryptoPP::DES>::Decryption dec(key, key.size(), iv);
    CryptoPP::StringSource s2(cipher, true,
                              new CryptoPP::StreamTransformationFilter(dec, new CryptoPP::StringSink(recovered)));
    return recovered;
}

using namespace CryptoPP;

void other_modes(const SecByteBlock &key, const byte iv[8])
{
    CFB_Mode<DES>::Encryption cfb(key, key.size(), iv);
    OFB_Mode<DES>::Encryption ofb(key, key.size(), iv);
    CTR_Mode<DES>::Encryption ctr(key, key.size(), iv);
    CBC_CTS_Mode<DES>::Encryption cts(key, key.size(), iv);
}

std::string alias_and_auto(const SecByteBlock &key, const byte iv[8], const std::string &plain)
{
    std::string cipher;
    auto enc = DesCbc::Encryption(key, key.size(), iv);
    StringSource ss(plain, true, new StreamTransformationFilter(enc, new StringSink(cipher)));
    return cipher;
}

void typedef_names(const byte key[8], byte block[8])
{
    DESEncryption enc(key);
    enc.ProcessBlock(block);
    CryptoPP::DESDecryption dec(key);
    dec.ProcessBlock(block);
}

std::unique_ptr<BlockCipher> unique_ptr_block_cipher(const byte key[8])
{
    std::unique_ptr<BlockCipher> cipher(new CryptoPP::DES::Encryption(key, DES::KEYLENGTH));
    return cipher;
}

void desx(const byte key[24], byte block[8])
{
    CryptoPP::DES_XEX3::Encryption enc(key, CryptoPP::DES_XEX3::KEYLENGTH);
    enc.ProcessBlock(block);
    CryptoPP::DES_XEX3_Decryption dec(key, CryptoPP::DES_XEX3::KEYLENGTH);
    dec.ProcessBlock(block);
}

void des_macs(const byte key[8], const byte *msg, size_t len, byte mac[8])
{
    CryptoPP::CBC_MAC<CryptoPP::DES> cbcMac(key, 8);
    cbcMac.CalculateDigest(mac, msg, len);
    CryptoPP::DMAC<CryptoPP::DES> dmac(key, 8);
    dmac.CalculateDigest(mac, msg, len);
}

void key_parity_helpers(byte key[8])
{
    CryptoPP::DES::CorrectKeyParityBits(key);
    (void)CryptoPP::DES::CheckKeyParityBits(key);
}

template <class BlockCipherT>
class LegacyCipher
{
public:
    LegacyCipher(const byte *key, const byte *iv) : enc_(key, BlockCipherT::DEFAULT_KEYLENGTH, iv)
    {
    }

    std::string Encrypt(const std::string &plain)
    {
        std::string out;
        StringSource ss(plain, true, new StreamTransformationFilter(enc_, new StringSink(out)));
        return out;
    }

private:
    typename CBC_Mode<BlockCipherT>::Encryption enc_;
};

class LegacyEnvelope
{
public:
    LegacyEnvelope(const byte *key, const byte *iv) : cipher_(key, iv)
    {
    }

private:
    LegacyCipher<CryptoPP::DES> cipher_;
};
