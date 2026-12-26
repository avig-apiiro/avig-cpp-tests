// False-positive traps for Blowfish detection in Crypto++ code: the mode templates are cipher-agnostic and several
// unrelated ciphers have "fish" names.
// Expected EncryptionAlgorithm usages:
//   (none for Blowfish in this file)
// Expected NOT detected:
//   CBC_Mode<Twofish>::Encryption / TwofishEncryption | Twofish (AES finalist, 128-bit block) - different algorithm, shares the "fish" suffix
//   CTR_Mode<Threefish512>::Encryption / Threefish256Encryption | Threefish (Skein's tweakable cipher) - different algorithm
//   CBC_Mode<CAST128>::Encryption | CAST-128, another 64-bit legacy block cipher
//   CMAC<IDEA> | CMAC over another 64-bit cipher
//   BlowfishLikeHeader (user struct) | user identifier containing "Blowfish", not a Crypto++ type

#include <cryptopp/cast.h>
#include <cryptopp/cmac.h>
#include <cryptopp/filters.h>
#include <cryptopp/idea.h>
#include <cryptopp/modes.h>
#include <cryptopp/secblock.h>
#include <cryptopp/threefish.h>
#include <cryptopp/twofish.h>

#include <string>

using namespace CryptoPP;

struct BlowfishLikeHeader {
    unsigned version;
};

std::string twofish_cbc(const SecByteBlock &key, const byte *iv, const std::string &plain)
{
    std::string out;
    CBC_Mode<Twofish>::Encryption enc(key, key.size(), iv);
    StringSource ss(plain, true, new StreamTransformationFilter(enc, new StringSink(out)));
    return out;
}

void twofish_block(const byte key[32], byte block[16])
{
    TwofishEncryption e(key, 32);
    e.ProcessBlock(block);
}

void threefish(const SecByteBlock &key, const byte *iv, byte *buf, size_t len, const byte key32[32], byte block[32])
{
    CTR_Mode<Threefish512>::Encryption ctr(key, key.size(), iv);
    ctr.ProcessData(buf, buf, len);
    Threefish256Encryption t(key32, 32);
    t.ProcessBlock(block);
}

std::string cast_cbc(const SecByteBlock &key, const byte *iv, const std::string &plain)
{
    std::string out;
    CBC_Mode<CAST128>::Encryption enc(key, key.size(), iv);
    StringSource ss(plain, true, new StreamTransformationFilter(enc, new StringSink(out)));
    return out;
}

std::string idea_cmac(const SecByteBlock &key, const std::string &msg)
{
    std::string mac;
    CMAC<IDEA> cmac(key, key.size());
    StringSource ss(msg, true, new HashFilter(cmac, new StringSink(mac)));
    return mac;
}

unsigned header_version(const BlowfishLikeHeader &h)
{
    return h.version;
}
