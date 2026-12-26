// Crypto++ CAST-128 and CAST-256 (cryptopp/cast.h). The algorithm is named only by the class CryptoPP::CAST128 /
// CryptoPP::CAST256 (or the typedefs CAST128Encryption / CAST128Decryption / CAST256Encryption / CAST256Decryption),
// usually as the template argument of a cipher-agnostic mode template. CryptoPP::CAST is only the shared S-box base
// class (protected members), never used directly.
// Key length is a runtime argument: CAST128 5..16 bytes (DEFAULT_KEYLENGTH 16), CAST256 16..32 bytes in steps of 4
// (DEFAULT_KEYLENGTH 16). CAST128 has an 8-byte block (no GCM/CCM); CAST256 has a 16-byte block (GCM/CCM work).
//
// Expected EncryptionAlgorithm usages:
//   CAST | cbc_pkcs_pipeline            | CryptoPP::CBC_Mode<CryptoPP::CAST128>::Encryption      | Mode=CBC Padding=PKCS (StreamTransformationFilter default) KeyLength=128
//   CAST | cbc_decrypt_no_padding       | CBC_Mode<CAST128>::Decryption                          | Mode=CBC Padding=NONE
//   CAST | ecb_mode                     | ECB_Mode<CAST128>::Encryption                          | Mode=ECB
//   CAST | cts_mode                     | CBC_CTS_Mode<CAST128>::Encryption                      | Mode=CBC-CTS
//   CAST | cfb_ofb_ctr                  | CFB_Mode<CAST128>::Encryption                          | Mode=CFB
//   CAST | cfb_ofb_ctr                  | OFB_Mode<CAST128>::Encryption                          | Mode=OFB
//   CAST | cfb_ofb_ctr                  | CTR_Mode<CAST128>::Encryption                          | Mode=CTR
//   CAST | eax_aead                     | EAX<CAST128>::Encryption                               | Mode=EAX
//   CAST | cmac_tag                     | CMAC<CAST128>                                          | CryptoFunction=MAC
//   CAST | raw_block_128                | CryptoPP::CAST128Encryption (typedef of CAST128::Encryption) | KeyLength=40 (CAST128::MIN_KEYLENGTH)
//   CAST | raw_block_128                | CryptoPP::CAST128Decryption                            | KeyLength=40
//   CAST | external_cipher_cbc          | CAST128::Encryption + CBC_Mode_ExternalCipher::Encryption | Mode=CBC
//   CAST | Cast5Cbc alias (using)       | CBC_Mode<CAST128> via `using Cast5Cbc = ...`           | Mode=CBC
//   CAST | make_unique_cipher           | std::unique_ptr<SymmetricCipher> = std::make_unique<CFB_Mode<CAST128>::Encryption> | Mode=CFB
//   CAST | algorithm_name               | CAST128::StaticAlgorithmName() ("CAST-128")            | (reference only)
//   CAST | cast256_cbc                  | CBC_Mode<CAST256>::Encryption                          | ParameterSet=CAST-256 Mode=CBC KeyLength=256 (CAST256::MAX_KEYLENGTH)
//   CAST | cast256_gcm                  | GCM<CAST256>::Encryption                               | ParameterSet=CAST-256 Mode=GCM
//   CAST | cast256_ccm                  | CCM<CAST256, 12>::Decryption                           | ParameterSet=CAST-256 Mode=CCM
//   CAST | raw_block_256                | CryptoPP::CAST256Encryption / CAST256::Decryption      | ParameterSet=CAST-256 KeyLength=192 (runtime 24)
// Expected NOT detected:
//   StreamTransformationFilter / StringSource / StringSink | cipher-agnostic plumbing
//   AutoSeededRandomPool / SecByteBlock                    | RNG / buffer
//   static_cast<size_t>(...) in raw_block_256              | C++ cast operator

#include <cryptopp/cast.h>
#include <cryptopp/ccm.h>
#include <cryptopp/cmac.h>
#include <cryptopp/eax.h>
#include <cryptopp/filters.h>
#include <cryptopp/gcm.h>
#include <cryptopp/modes.h>
#include <cryptopp/osrng.h>
#include <cryptopp/secblock.h>

#include <memory>
#include <string>

using namespace CryptoPP;

std::string cbc_pkcs_pipeline(const std::string &plain)
{
    AutoSeededRandomPool rng;
    SecByteBlock key(CAST128::DEFAULT_KEYLENGTH);
    byte iv[CAST128::BLOCKSIZE];
    rng.GenerateBlock(key, key.size());
    rng.GenerateBlock(iv, sizeof(iv));

    std::string cipher;
    CryptoPP::CBC_Mode<CryptoPP::CAST128>::Encryption enc;
    enc.SetKeyWithIV(key, key.size(), iv);
    StringSource ss(plain, true, new StreamTransformationFilter(enc, new StringSink(cipher)));
    return cipher;
}

std::string cbc_decrypt_no_padding(const SecByteBlock &key, const byte *iv, const std::string &cipher)
{
    std::string plain;
    CBC_Mode<CAST128>::Decryption dec(key, key.size(), iv);
    StringSource ss(cipher, true,
                    new StreamTransformationFilter(dec, new StringSink(plain),
                                                   BlockPaddingSchemeDef::NO_PADDING));
    return plain;
}

std::string ecb_mode(const SecByteBlock &key, const std::string &plain)
{
    std::string out;
    ECB_Mode<CAST128>::Encryption enc(key, key.size());
    StringSource ss(plain, true, new StreamTransformationFilter(enc, new StringSink(out)));
    return out;
}

std::string cts_mode(const SecByteBlock &key, const byte *iv, const std::string &plain)
{
    std::string out;
    CBC_CTS_Mode<CAST128>::Encryption enc(key, key.size(), iv);
    StringSource ss(plain, true, new StreamTransformationFilter(enc, new StringSink(out)));
    return out;
}

void cfb_ofb_ctr(const SecByteBlock &key, const byte *iv, byte *buf, size_t len)
{
    CFB_Mode<CAST128>::Encryption cfb(key, key.size(), iv);
    cfb.ProcessData(buf, buf, len);

    OFB_Mode<CAST128>::Encryption ofb(key, key.size(), iv);
    ofb.ProcessData(buf, buf, len);

    CTR_Mode<CAST128>::Encryption ctr;
    ctr.SetKeyWithIV(key, key.size(), iv);
    ctr.ProcessData(buf, buf, len);
}

std::string eax_aead(const SecByteBlock &key, const byte *nonce, size_t nonceLen, const std::string &plain)
{
    std::string out;
    EAX<CAST128>::Encryption enc;
    enc.SetKeyWithIV(key, key.size(), nonce, nonceLen);
    StringSource ss(plain, true, new AuthenticatedEncryptionFilter(enc, new StringSink(out)));
    return out;
}

std::string cmac_tag(const SecByteBlock &key, const std::string &msg)
{
    std::string mac;
    CMAC<CAST128> cmac(key, key.size());
    StringSource ss(msg, true, new HashFilter(cmac, new StringSink(mac)));
    return mac;
}

void raw_block_128(const byte key[CAST128::MIN_KEYLENGTH], byte block[CAST128::BLOCKSIZE])
{
    CAST128Encryption e(key, CAST128::MIN_KEYLENGTH);
    e.ProcessBlock(block);
    CryptoPP::CAST128Decryption d(key, CAST128::MIN_KEYLENGTH);
    d.ProcessBlock(block);
}

std::string external_cipher_cbc(const SecByteBlock &key, const byte *iv, const std::string &plain)
{
    CAST128::Encryption block(key, key.size());
    CBC_Mode_ExternalCipher::Encryption cbc(block, iv);
    std::string out;
    StringSource ss(plain, true, new StreamTransformationFilter(cbc, new StringSink(out)));
    return out;
}

using Cast5Cbc = CBC_Mode<CAST128>;

class Cast5CbcBox {
public:
    Cast5CbcBox(const SecByteBlock &key, const byte *iv)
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
    Cast5Cbc::Encryption enc_;
};

std::unique_ptr<SymmetricCipher> make_unique_cipher(const SecByteBlock &key, const byte *iv)
{
    auto cipher = std::make_unique<CFB_Mode<CAST128>::Encryption>(key, key.size(), iv);
    return cipher;
}

std::string algorithm_name()
{
    return CAST128::StaticAlgorithmName();
}

std::string cast256_cbc(const std::string &plain)
{
    AutoSeededRandomPool rng;
    SecByteBlock key(CAST256::MAX_KEYLENGTH);
    byte iv[CAST256::BLOCKSIZE];
    rng.GenerateBlock(key, key.size());
    rng.GenerateBlock(iv, sizeof(iv));

    std::string out;
    CBC_Mode<CAST256>::Encryption enc(key, key.size(), iv);
    StringSource ss(plain, true, new StreamTransformationFilter(enc, new StringSink(out)));
    return out;
}

std::string cast256_gcm(const SecByteBlock &key, const byte *iv, size_t ivLen, const std::string &plain)
{
    std::string out;
    GCM<CAST256>::Encryption enc;
    enc.SetKeyWithIV(key, key.size(), iv, ivLen);
    StringSource ss(plain, true, new AuthenticatedEncryptionFilter(enc, new StringSink(out)));
    return out;
}

std::string cast256_ccm(const SecByteBlock &key, const byte *iv, size_t ivLen, const std::string &sealed)
{
    std::string out;
    CCM<CAST256, 12>::Decryption dec;
    dec.SetKeyWithIV(key, key.size(), iv, ivLen);
    dec.SpecifyDataLengths(0, sealed.size() - 12, 0);
    StringSource ss(sealed, true, new AuthenticatedDecryptionFilter(dec, new StringSink(out)));
    return out;
}

void raw_block_256(const byte key[24], byte block[CAST256::BLOCKSIZE])
{
    CAST256Encryption e(key, static_cast<size_t>(24));
    e.ProcessBlock(block);
    CAST256::Decryption d(key, 24);
    d.ProcessBlock(block);
}
