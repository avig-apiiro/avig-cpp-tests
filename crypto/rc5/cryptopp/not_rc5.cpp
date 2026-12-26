// False-positive traps for RC5 detection in Crypto++ code: the mode templates are cipher-agnostic, RC2/RC6/ARC4 share
// the "RC" prefix, and CRC classes contain "RC".
// Expected EncryptionAlgorithm usages:
//   (none for RC5 in this file)
// Expected NOT detected:
//   CBC_Mode<RC6>::Encryption / RC6Encryption | RC6 (AES finalist, 128-bit block) - different algorithm, name is RC5 + 1
//   CBC_Mode<RC2>::Encryption / RC2Decryption | RC2, different algorithm (own LIM label "RC2")
//   Weak::ARC4                               | RC4 stream cipher (own LIM label "RC4")
//   CRC32 / CRC32C                           | checksums; "CRC" substring
//   Rc5LikeConfig (user struct)              | user identifier containing "Rc5", not a Crypto++ type

#define CRYPTOPP_ENABLE_NAMESPACE_WEAK 1
#include <cryptopp/arc4.h>
#include <cryptopp/crc.h>
#include <cryptopp/filters.h>
#include <cryptopp/modes.h>
#include <cryptopp/rc2.h>
#include <cryptopp/rc6.h>
#include <cryptopp/secblock.h>

#include <string>

using namespace CryptoPP;

struct Rc5LikeConfig {
    unsigned rounds;
};

std::string rc6_cbc(const SecByteBlock &key, const byte *iv, const std::string &plain)
{
    std::string out;
    CBC_Mode<RC6>::Encryption enc(key, key.size(), iv);
    StringSource ss(plain, true, new StreamTransformationFilter(enc, new StringSink(out)));
    return out;
}

void rc6_block(const byte *key, byte block[16])
{
    RC6Encryption enc(key, 16);
    enc.ProcessBlock(block);
}

std::string rc2_cbc(const SecByteBlock &key, const byte *iv, const std::string &plain)
{
    std::string out;
    CBC_Mode<RC2>::Encryption enc(key, key.size(), iv);
    StringSource ss(plain, true, new StreamTransformationFilter(enc, new StringSink(out)));
    RC2Decryption dec(key, key.size());
    return out;
}

void arc4_stream(const byte *key, byte *buf, size_t len)
{
    Weak::ARC4 rc4(key, 16);
    rc4.ProcessData(buf, buf, len);
}

std::string crc_digests(const std::string &data)
{
    std::string out;
    CRC32 crc;
    StringSource ss(data, true, new HashFilter(crc, new StringSink(out)));
    CRC32C crcc;
    StringSource ss2(data, true, new HashFilter(crcc, new StringSink(out)));
    return out;
}
