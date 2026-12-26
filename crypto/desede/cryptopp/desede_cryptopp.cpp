// Crypto++ (8.x; same API since 5.x). The algorithm is named by a CLASS: CryptoPP::DES_EDE3 (3-key, 24-byte key) or
// CryptoPP::DES_EDE2 (2-key, 16-byte key), from <cryptopp/des.h>. The mode is a separate class template from
// <cryptopp/modes.h> that takes the cipher as a TEMPLATE ARGUMENT: CBC_Mode<DES_EDE3>::Encryption.
// Expected EncryptionAlgorithm usages:
//   DESede | cbc_encrypt_3key           | CryptoPP::CBC_Mode<CryptoPP::DES_EDE3>::Encryption  | KeyLength=168 Mode=CBC
//   DESede | cbc_decrypt_2key           | CryptoPP::CBC_Mode<CryptoPP::DES_EDE2>::Decryption  | KeyLength=112 Mode=CBC
//   DESede | ecb_encrypt_3key           | CryptoPP::ECB_Mode<CryptoPP::DES_EDE3>::Encryption  | KeyLength=168 Mode=ECB
//   DESede | other_modes (cfb)          | CryptoPP::CFB_Mode<CryptoPP::DES_EDE3>::Encryption  | KeyLength=168 Mode=CFB
//   DESede | other_modes (ofb)          | CryptoPP::OFB_Mode<CryptoPP::DES_EDE2>::Encryption  | KeyLength=112 Mode=OFB
//   DESede | other_modes (ctr)          | CryptoPP::CTR_Mode<CryptoPP::DES_EDE3>::Encryption  | KeyLength=168 Mode=CTR
//   DESede | other_modes (cts)          | CryptoPP::CBC_CTS_Mode<CryptoPP::DES_EDE3>::Encryption | KeyLength=168 Mode=CBC-CTS
//   DESede | raw_block_3key             | CryptoPP::DES_EDE3::Encryption                       | KeyLength=168 Mode=ECB
//   DESede | raw_block_2key             | CryptoPP::DES_EDE2::Decryption                       | KeyLength=112 Mode=ECB
//   DESede | typedef_names              | CryptoPP::DES_EDE3_Encryption (typedef in des.h)     | KeyLength=168 Mode=ECB
//   DESede | typedef_names              | CryptoPP::DES_EDE2_Decryption (typedef in des.h)     | KeyLength=112 Mode=ECB
//   DESede | TripleDesCbc (using alias) | CryptoPP::CBC_Mode<CryptoPP::DES_EDE3>               | KeyLength=168 Mode=CBC
//   DESede | using_alias                | TripleDesCbc::Encryption (alias resolves to CBC_Mode<DES_EDE3>; stretch) | KeyLength=168 Mode=CBC
//   DESede | make_unique_mode           | std::make_unique<CryptoPP::CBC_Mode<CryptoPP::DES_EDE3>::Encryption> | KeyLength=168 Mode=CBC
//   DESede | block_cipher_pointer       | std::unique_ptr<CryptoPP::BlockCipher>(new CryptoPP::DES_EDE3::Encryption(...)) | KeyLength=168
//   DESede | external_cipher            | CryptoPP::DES_EDE3::Encryption passed to CBC_Mode_ExternalCipher::Encryption | KeyLength=168 Mode=CBC
//   DESede | generic_call               | encrypt_with<CryptoPP::DES_EDE3>(...) (explicit template argument) | KeyLength=168 Mode=CBC
//   DESede | LegacyBox::cipher_         | CryptoPP::CBC_Mode<CryptoPP::DES_EDE3>::Encryption (member type) | KeyLength=168 Mode=CBC
// Expected NOT detected:
//   CryptoPP::StreamTransformationFilter / StringSource / StringSink | generic pipeline plumbing
//   CryptoPP::AutoSeededRandomPool                                   | RNG
//   CryptoPP::DES_EDE3::DEFAULT_KEYLENGTH / BLOCKSIZE / StaticAlgorithmName() (in key_size) | constants/metadata, not a use

#include <cryptopp/des.h>
#include <cryptopp/filters.h>
#include <cryptopp/modes.h>
#include <cryptopp/osrng.h>
#include <cryptopp/secblock.h>

#include <memory>
#include <string>

namespace {

std::string pipe(CryptoPP::StreamTransformation &t, const std::string &in)
{
    std::string out;
    CryptoPP::StringSource ss(in, true, new CryptoPP::StreamTransformationFilter(t, new CryptoPP::StringSink(out)));
    return out;
}

} // namespace

std::string cbc_encrypt_3key(const CryptoPP::SecByteBlock &key, const CryptoPP::byte iv[8], const std::string &plain)
{
    CryptoPP::CBC_Mode<CryptoPP::DES_EDE3>::Encryption enc;
    enc.SetKeyWithIV(key, key.size(), iv);
    return pipe(enc, plain);
}

std::string cbc_decrypt_2key(const CryptoPP::byte key[16], const CryptoPP::byte iv[8], const std::string &cipher)
{
    CryptoPP::CBC_Mode<CryptoPP::DES_EDE2>::Decryption dec(key, 16, iv);
    return pipe(dec, cipher);
}

std::string ecb_encrypt_3key(const CryptoPP::byte key[24], const std::string &plain)
{
    using namespace CryptoPP;
    ECB_Mode<DES_EDE3>::Encryption enc;
    enc.SetKey(key, DES_EDE3::DEFAULT_KEYLENGTH);
    return pipe(enc, plain);
}

void other_modes(const CryptoPP::byte key[24], const CryptoPP::byte iv[8])
{
    CryptoPP::CFB_Mode<CryptoPP::DES_EDE3>::Encryption cfb(key, 24, iv);
    CryptoPP::OFB_Mode<CryptoPP::DES_EDE2>::Encryption ofb(key, 16, iv);
    CryptoPP::CTR_Mode<CryptoPP::DES_EDE3>::Encryption ctr(key, 24, iv);
    CryptoPP::CBC_CTS_Mode<CryptoPP::DES_EDE3>::Encryption cts(key, 24, iv);
}

void raw_block_3key(const CryptoPP::byte key[24], const CryptoPP::byte in[8], CryptoPP::byte out[8])
{
    CryptoPP::DES_EDE3::Encryption block(key, CryptoPP::DES_EDE3::KEYLENGTH);
    block.ProcessBlock(in, out);
}

void raw_block_2key(const CryptoPP::byte key[16], const CryptoPP::byte in[8], CryptoPP::byte out[8])
{
    CryptoPP::DES_EDE2::Decryption block;
    block.SetKey(key, 16);
    block.ProcessBlock(in, out);
}

void typedef_names(const CryptoPP::byte key[24], CryptoPP::byte block[8])
{
    CryptoPP::DES_EDE3_Encryption e3(key, 24);
    e3.ProcessBlock(block);
    CryptoPP::DES_EDE2_Decryption d2(key, 16);
    d2.ProcessBlock(block);
}

using TripleDesCbc = CryptoPP::CBC_Mode<CryptoPP::DES_EDE3>;

std::string using_alias(const CryptoPP::byte key[24], const CryptoPP::byte iv[8], const std::string &plain)
{
    TripleDesCbc::Encryption enc(key, 24, iv);
    return pipe(enc, plain);
}

std::string make_unique_mode(const CryptoPP::byte key[24], const CryptoPP::byte iv[8], const std::string &plain)
{
    auto enc = std::make_unique<CryptoPP::CBC_Mode<CryptoPP::DES_EDE3>::Encryption>();
    enc->SetKeyWithIV(key, 24, iv);
    return pipe(*enc, plain);
}

std::unique_ptr<CryptoPP::BlockCipher> block_cipher_pointer(const CryptoPP::byte key[24])
{
    return std::unique_ptr<CryptoPP::BlockCipher>(new CryptoPP::DES_EDE3::Encryption(key, 24));
}

std::string external_cipher(const CryptoPP::byte key[24], const CryptoPP::byte iv[8], const std::string &plain)
{
    CryptoPP::DES_EDE3::Encryption block(key, 24);
    CryptoPP::CBC_Mode_ExternalCipher::Encryption enc(block, iv);
    return pipe(enc, plain);
}

template <class BlockCipherT>
std::string encrypt_with(const CryptoPP::byte *key, size_t key_len, const CryptoPP::byte *iv, const std::string &plain)
{
    typename CryptoPP::CBC_Mode<BlockCipherT>::Encryption enc(key, key_len, iv);
    return pipe(enc, plain);
}

std::string generic_call(const CryptoPP::byte key[24], const CryptoPP::byte iv[8], const std::string &plain)
{
    return encrypt_with<CryptoPP::DES_EDE3>(key, 24, iv, plain);
}

class LegacyBox
{
public:
    LegacyBox(const CryptoPP::byte key[24], const CryptoPP::byte iv[8])
        : cipher_(key, 24, iv)
    {
    }

    std::string seal(const std::string &plain) { return pipe(cipher_, plain); }

private:
    CryptoPP::CBC_Mode<CryptoPP::DES_EDE3>::Encryption cipher_;
};

size_t key_size()
{
    CryptoPP::AutoSeededRandomPool rng;
    (void)rng;
    return std::string(CryptoPP::DES_EDE3::StaticAlgorithmName()).size() + CryptoPP::DES_EDE3::BLOCKSIZE;
}
