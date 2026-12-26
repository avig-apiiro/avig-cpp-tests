// Bitcoin Core src/crypto/sha3.h (MIT; copied by Bitcoin forks). Class SHA3_256 (global namespace), fluent
// Write(span) / Finalize(span) / Reset(), OUTPUT_SIZE = 32. Used for Tor v3 onion addresses (torcontrol / netaddress:
// checksum = SHA3-256(".onion checksum" || pubkey || version)). KeccakF() is the bare permutation.
//
// Expected EncryptionAlgorithm usages:
//   SHA3-256 | onion_checksum           | SHA3_256 (temporary, fluent Write().Write().Finalize()) | CryptoFunction=digest
//   SHA3-256 | sha3_256_member_hasher   | SHA3_256 as a class member                              | CryptoFunction=digest
// Expected NOT detected:
//   SHA3_256::OUTPUT_SIZE (array bound)  | size constant
//   KeccakF                              | Keccak-f[1600] permutation, no hash

#include <crypto/sha3.h>

#include <array>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

std::array<unsigned char, 2> onion_checksum(std::span<const unsigned char> pubkey, unsigned char version)
{
    static constexpr std::string_view prefix = ".onion checksum";
    std::array<unsigned char, SHA3_256::OUTPUT_SIZE> digest{};
    SHA3_256()
        .Write(std::span(reinterpret_cast<const unsigned char *>(prefix.data()), prefix.size()))
        .Write(pubkey)
        .Write(std::span(&version, 1))
        .Finalize(digest);
    return {digest[0], digest[1]};
}

class Sha3MemberHasher
{
public:
    void feed(std::span<const unsigned char> data) { hasher_.Write(data); }
    std::vector<unsigned char> finish()
    {
        std::vector<unsigned char> out(SHA3_256::OUTPUT_SIZE);
        hasher_.Finalize(out);
        hasher_.Reset();
        return out;
    }

private:
    SHA3_256 hasher_;
};

void permute_only(uint64_t (&state)[25])
{
    KeccakF(state);
}
