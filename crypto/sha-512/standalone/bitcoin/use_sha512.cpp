// Bitcoin Core-style SHA-512 uses (crypto/sha512.h, crypto/hmac_sha512.h), copied into countless altcoins and wallets.
// The class names carry the algorithm: CSHA512 (digest) and CHMAC_SHA512 (HMAC-SHA-512: BIP32 key derivation,
// "Bitcoin seed" master key). Includes are <crypto/sha512.h> (Import `crypto/sha512`) and <crypto/hmac_sha512.h>
// (Import `crypto/hmac_sha512`). The fluent chain CSHA512().Write(..).Finalize(..) is the dominant shape.
// PBKDF2-HMAC-SHA512 for BIP39 seeds is usually hand-written on top of CHMAC_SHA512 in wallets.
//
// Expected EncryptionAlgorithm usages:
//   SHA-512 | sha512_fluent                 | CSHA512() temporary + Write/Finalize          | CryptoFunction=digest
//   SHA-512 | sha512_reset_reuse            | CSHA512 local, Reset() reused                 | CryptoFunction=digest
//   SHA-512 | EntropyPool (member)          | CSHA512 member m_hasher (by reference in seed_from) | CryptoFunction=digest
//   SHA-512 | bip32_master_key              | CHMAC_SHA512(key, keylen) temporary           | CryptoFunction=mac
//   SHA-512 | bip32_child_key               | CHMAC_SHA512 local object                     | CryptoFunction=mac
//   SHA-512 | bip39_pbkdf2_hmac_sha512      | CHMAC_SHA512 inside a hand-written PBKDF2 loop | CryptoFunction=mac (KDF built by hand; the engine sees an HMAC)
// Expected NOT detected:
//   CSHA512::OUTPUT_SIZE / CHMAC_SHA512::OUTPUT_SIZE | size constants
//   Write / Finalize / Reset / Size                  | generic method names

#include "crypto/hmac_sha512.h"
#include "crypto/sha512.h"

#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

using Hash64 = std::array<unsigned char, CSHA512::OUTPUT_SIZE>;

Hash64 sha512_fluent(const std::vector<unsigned char> &data)
{
    Hash64 out{};
    CSHA512().Write(data.data(), data.size()).Finalize(out.data());
    return out;
}

Hash64 sha512_reset_reuse(const std::vector<unsigned char> &a, const std::vector<unsigned char> &b)
{
    Hash64 first{};
    Hash64 second{};
    CSHA512 hasher;
    hasher.Write(a.data(), a.size()).Finalize(first.data());
    hasher.Reset().Write(b.data(), b.size()).Finalize(second.data());
    return second;
}

class EntropyPool
{
public:
    void seed_from(CSHA512 &hasher) const
    {
        unsigned char state[CSHA512::OUTPUT_SIZE];
        CSHA512 copy = m_hasher;
        copy.Finalize(state);
        hasher.Write(state, sizeof(state));
    }

    void add(const unsigned char *bytes, size_t len) { m_hasher.Write(bytes, len); }

private:
    CSHA512 m_hasher;
};

Hash64 bip32_master_key(const std::vector<unsigned char> &seed)
{
    static const unsigned char kHashKey[] = {'B', 'i', 't', 'c', 'o', 'i', 'n', ' ', 's', 'e', 'e', 'd'};
    Hash64 out{};
    CHMAC_SHA512(kHashKey, sizeof(kHashKey)).Write(seed.data(), seed.size()).Finalize(out.data());
    return out;
}

Hash64 bip32_child_key(const unsigned char chain_code[32], const unsigned char pubkey[33], uint32_t index)
{
    unsigned char num[4] = {static_cast<unsigned char>(index >> 24), static_cast<unsigned char>(index >> 16),
                            static_cast<unsigned char>(index >> 8), static_cast<unsigned char>(index)};
    CHMAC_SHA512 hmac(chain_code, 32);
    hmac.Write(pubkey, 33);
    hmac.Write(num, sizeof(num));
    Hash64 out{};
    hmac.Finalize(out.data());
    return out;
}

Hash64 bip39_pbkdf2_hmac_sha512(const std::string &mnemonic, const std::string &passphrase)
{
    const std::string salt = "mnemonic" + passphrase;
    const auto *key = reinterpret_cast<const unsigned char *>(mnemonic.data());
    unsigned char block_index[4] = {0, 0, 0, 1};
    Hash64 u{};
    CHMAC_SHA512(key, mnemonic.size())
        .Write(reinterpret_cast<const unsigned char *>(salt.data()), salt.size())
        .Write(block_index, sizeof(block_index))
        .Finalize(u.data());
    Hash64 result = u;
    for (int i = 1; i < 2048; ++i) {
        CHMAC_SHA512(key, mnemonic.size()).Write(u.data(), u.size()).Finalize(u.data());
        for (size_t j = 0; j < result.size(); ++j) {
            result[j] ^= u[j];
        }
    }
    return result;
}
