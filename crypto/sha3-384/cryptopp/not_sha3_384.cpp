// False-positive traps for SHA3-384 in Crypto++ 8.9. Nothing here should produce an EncryptionAlgorithm usage with
// algorithm "SHA3-384".
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA3-384)
// Expected NOT detected:
//   CryptoPP::SHA384                         | SHA-384 (SHA-2, cryptopp/sha.h; label SHA-384) - one character from
//                                              SHA3_384 ("SHA384" vs "SHA3_384"); the most likely regex slip
//   HMAC<SHA384> / RSASS<PSS, SHA384>        | SHA-384 inside HMAC / RSA-PSS (label SHA-384)
//   CryptoPP::Keccak_384 / Keccak_Final<48>  | Keccak-384 (pre-FIPS padding 0x01; cryptopp/keccak.h), not SHA3-384 (no LIM label)
//   HMAC<Keccak_384>                         | HMAC over Keccak-384
//   CryptoPP::SHAKE256 xof(48)               | SHAKE256 with a 48-byte output (label SHAKE256), not SHA3-384
//   CryptoPP::SHA3_256 / SHA3_512            | other SHA3 sizes (labels SHA3-256 / SHA3-512)
//   SHA3 & (base-class reference parameter)  | abstract base, no size
//   SHA3_384::DIGESTSIZE (buffer size only)  | size constant, no hashing in this function

#include <cryptopp/filters.h>
#include <cryptopp/hex.h>
#include <cryptopp/hmac.h>
#include <cryptopp/keccak.h>
#include <cryptopp/osrng.h>
#include <cryptopp/pssr.h>
#include <cryptopp/rsa.h>
#include <cryptopp/sha.h>
#include <cryptopp/sha3.h>
#include <cryptopp/shake.h>

#include <string>
#include <vector>

using namespace CryptoPP;

std::vector<byte> sha2_384_digest(const std::string &data)
{
    CryptoPP::SHA384 hash;
    std::vector<byte> digest(hash.DigestSize());
    hash.CalculateDigest(digest.data(), reinterpret_cast<const byte *>(data.data()), data.size());
    return digest;
}

std::string hmac_sha2_384(const SecByteBlock &key, const std::string &msg)
{
    std::string mac;
    HMAC<SHA384> hmac(key, key.size());
    StringSource ss(msg, true, new HashFilter(hmac, new StringSink(mac)));
    return mac;
}

std::string rsa_pss_sha2_384_sign(const RSA::PrivateKey &key, const std::string &msg)
{
    AutoSeededRandomPool rng;
    RSASS<PSS, SHA384>::Signer signer(key);
    std::string sig;
    StringSource ss(msg, true, new SignerFilter(rng, signer, new StringSink(sig)));
    return sig;
}

std::string keccak384_hex(const std::string &data)
{
    std::string hex;
    CryptoPP::Keccak_384 hash;
    StringSource ss(data, true, new HashFilter(hash, new HexEncoder(new StringSink(hex), false)));
    return hex;
}

std::vector<byte> keccak_final_template(const std::string &data)
{
    Keccak_Final<48> hash;
    std::vector<byte> digest(hash.DigestSize());
    hash.CalculateDigest(digest.data(), reinterpret_cast<const byte *>(data.data()), data.size());
    return digest;
}

std::string hmac_keccak384(const SecByteBlock &key, const std::string &msg)
{
    std::string mac;
    HMAC<Keccak_384> hmac(key, key.size());
    StringSource ss(msg, true, new HashFilter(hmac, new StringSink(mac)));
    return mac;
}

std::vector<byte> shake256_48(const std::string &data)
{
    CryptoPP::SHAKE256 xof(48);
    std::vector<byte> out(48);
    xof.CalculateDigest(out.data(), reinterpret_cast<const byte *>(data.data()), data.size());
    return out;
}

std::vector<byte> other_sha3_sizes(const std::string &data, bool big)
{
    std::vector<byte> out(64);
    if (big) {
        CryptoPP::SHA3_512 hash;
        hash.CalculateDigest(out.data(), reinterpret_cast<const byte *>(data.data()), data.size());
        out.resize(hash.DigestSize());
    } else {
        CryptoPP::SHA3_256 hash;
        hash.CalculateDigest(out.data(), reinterpret_cast<const byte *>(data.data()), data.size());
        out.resize(hash.DigestSize());
    }
    return out;
}

std::vector<byte> finish_any_sha3(SHA3 &hash)
{
    std::vector<byte> out(hash.DigestSize());
    hash.Final(out.data());
    return out;
}

std::vector<byte> buffer_for_sha3_384()
{
    return std::vector<byte>(SHA3_384::DIGESTSIZE);
}
