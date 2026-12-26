// libsodium has NO SHA-512/256. Its "HMAC-SHA-512-256" (crypto_auth_hmacsha512256_*, and the default crypto_auth /
// crypto_auth_verify / crypto_auth_keygen, whose crypto_auth_PRIMITIVE is "hmacsha512256") is HMAC-SHA-512 with the
// output truncated to 32 bytes: auth_hmacsha512256.c calls crypto_auth_hmacsha512_init/update/final and memcpy()s the
// first 32 bytes. The inner hash keeps SHA-512's IV, so the tag differs from HMAC over SHA-512/256 (verified: OpenSSL
// HMAC(EVP_sha512_256()) and libgcrypt GCRY_MAC_HMAC_SHA512_256 agree with each other and not with truncated
// HMAC-SHA-512). No other LIM language config maps NaCl/libsodium crypto_auth to "SHA-512/256" (there is no precedent at
// all for it), so these calls are NOT SHA-512/256; if anything they belong to the SHA-512 label (CryptoFunction=mac).
// Any other NaCl/TweetNaCl copy with crypto_auth_hmacsha512256 (e.g. tweetnacl.h) is the same primitive.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA-512/256)
// Expected NOT detected (as SHA-512/256):
//   crypto_auth_hmacsha512256 / _verify / _init / _update / _final / _keygen | HMAC-SHA-512 truncated to 256 bits (SHA-512 label, mac)
//   crypto_auth / crypto_auth_verify / crypto_auth_keygen                   | same primitive (crypto_auth_PRIMITIVE "hmacsha512256")
//   crypto_hash_sha512 / crypto_hash                                         | plain SHA-512 (crypto_hash_PRIMITIVE "sha512")
//   crypto_hash_sha256                                                       | SHA-256
//   crypto_generichash(out, 32, ...)                                         | BLAKE2b-256
//   crypto_auth_hmacsha512256_BYTES / crypto_auth_hmacsha512256_bytes()      | size constants

#include <sodium.h>

#include <string>
#include <vector>

std::vector<unsigned char> nacl_auth_tag(const unsigned char key[crypto_auth_KEYBYTES], const std::string &msg)
{
    std::vector<unsigned char> tag(crypto_auth_BYTES);
    crypto_auth(tag.data(), reinterpret_cast<const unsigned char *>(msg.data()), msg.size(), key);
    return tag;
}

bool nacl_auth_verify(const unsigned char *tag, const unsigned char key[crypto_auth_KEYBYTES], const std::string &msg)
{
    return crypto_auth_verify(tag, reinterpret_cast<const unsigned char *>(msg.data()), msg.size(), key) == 0;
}

std::vector<unsigned char> hmacsha512256_tag(const unsigned char key[crypto_auth_hmacsha512256_KEYBYTES],
                                             const std::string &msg)
{
    std::vector<unsigned char> tag(crypto_auth_hmacsha512256_BYTES);
    crypto_auth_hmacsha512256(tag.data(), reinterpret_cast<const unsigned char *>(msg.data()), msg.size(), key);
    return tag;
}

std::vector<unsigned char> hmacsha512256_streaming(const std::vector<unsigned char> &key,
                                                   const std::vector<std::string> &parts)
{
    crypto_auth_hmacsha512256_state state;
    crypto_auth_hmacsha512256_init(&state, key.data(), key.size());
    for (const auto &part : parts) {
        crypto_auth_hmacsha512256_update(&state, reinterpret_cast<const unsigned char *>(part.data()), part.size());
    }
    std::vector<unsigned char> tag(crypto_auth_hmacsha512256_bytes());
    crypto_auth_hmacsha512256_final(&state, tag.data());
    return tag;
}

void hmacsha512256_new_key(unsigned char key[crypto_auth_hmacsha512256_KEYBYTES])
{
    crypto_auth_hmacsha512256_keygen(key);
}

std::vector<unsigned char> sha512_plain(const std::string &data)
{
    std::vector<unsigned char> out(crypto_hash_sha512_BYTES);
    crypto_hash_sha512(out.data(), reinterpret_cast<const unsigned char *>(data.data()), data.size());
    return out;
}

std::vector<unsigned char> sha256_plain(const std::string &data)
{
    std::vector<unsigned char> out(crypto_hash_sha256_BYTES);
    crypto_hash_sha256(out.data(), reinterpret_cast<const unsigned char *>(data.data()), data.size());
    return out;
}

std::vector<unsigned char> blake2b_256(const std::string &data)
{
    std::vector<unsigned char> out(32);
    crypto_generichash(out.data(), out.size(), reinterpret_cast<const unsigned char *>(data.data()), data.size(),
                       nullptr, 0);
    return out;
}
