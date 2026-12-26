// Nettle 4.0 (header nettle/salsa20.h). Plain C API on struct salsa20_ctx; every public name is a macro that maps to a
// nettle_-prefixed symbol (salsa20_crypt -> nettle_salsa20_crypt), so code may use either spelling. Key length is in
// the function name (salsa20_128_set_key / salsa20_256_set_key) or the runtime length argument of salsa20_set_key
// (16 or 32). Rounds are in the crypt function: salsa20_crypt (20) or salsa20r12_crypt (Salsa20/12). 8-byte nonce.
// No XSalsa20, no Salsa20/8, no nettle_cipher meta object for Salsa20.
//
// Expected EncryptionAlgorithm usages:
//   Salsa20 | encrypt_salsa20_256        | salsa20_256_set_key + salsa20_set_nonce + salsa20_crypt | KeyLength=256
//   Salsa20 | encrypt_salsa20_128        | salsa20_128_set_key + salsa20_crypt                     | KeyLength=128
//   Salsa20 | encrypt_salsa20_runtime    | salsa20_set_key(ctx, key.size(), key) + salsa20_crypt  | KeyLength=runtime
//   Salsa20 | encrypt_salsa20_literal    | salsa20_set_key(ctx, SALSA20_256_KEY_SIZE, key)         | KeyLength=256 (macro = 32 bytes)
//   Salsa20 | encrypt_salsa20r12         | salsa20r12_crypt                                        | KeyLength=256 Rounds=12 (Salsa20/12)
//   Salsa20 | encrypt_prefixed           | nettle_salsa20_256_set_key + nettle_salsa20_crypt       | KeyLength=256 (explicit nettle_ spelling)
//   Salsa20 | NettleSalsa::apply         | salsa20_crypt stored as a function pointer (&salsa20_crypt) | KeyLength=runtime
// Expected NOT detected:
//   SALSA20_BLOCK_SIZE / SALSA20_NONCE_SIZE  | size constants only

#include <nettle/salsa20.h>

#include <cstdint>
#include <vector>

using Bytes = std::vector<uint8_t>;

Bytes encrypt_salsa20_256(const uint8_t (&key)[SALSA20_256_KEY_SIZE], const uint8_t (&nonce)[SALSA20_NONCE_SIZE], const Bytes &plain)
{
    salsa20_ctx ctx;
    salsa20_256_set_key(&ctx, key);
    salsa20_set_nonce(&ctx, nonce);
    Bytes out(plain.size());
    salsa20_crypt(&ctx, plain.size(), out.data(), plain.data());
    return out;
}

Bytes encrypt_salsa20_128(const uint8_t (&key)[SALSA20_128_KEY_SIZE], const uint8_t *nonce, const Bytes &plain)
{
    struct salsa20_ctx ctx;
    salsa20_128_set_key(&ctx, key);
    salsa20_set_nonce(&ctx, nonce);
    Bytes out(plain.size());
    salsa20_crypt(&ctx, out.size(), out.data(), plain.data());
    return out;
}

Bytes encrypt_salsa20_runtime(const Bytes &key, const uint8_t *nonce, const Bytes &plain)
{
    salsa20_ctx ctx;
    salsa20_set_key(&ctx, key.size(), key.data());
    salsa20_set_nonce(&ctx, nonce);
    Bytes out(plain.size());
    salsa20_crypt(&ctx, out.size(), out.data(), plain.data());
    return out;
}

Bytes encrypt_salsa20_literal(const uint8_t *key, const uint8_t *nonce, const Bytes &plain)
{
    salsa20_ctx ctx;
    salsa20_set_key(&ctx, SALSA20_256_KEY_SIZE, key);
    salsa20_set_nonce(&ctx, nonce);
    Bytes out(plain.size());
    salsa20_crypt(&ctx, out.size(), out.data(), plain.data());
    return out;
}

Bytes encrypt_salsa20r12(const uint8_t (&key)[32], const uint8_t (&nonce)[8], const Bytes &plain)
{
    salsa20_ctx ctx;
    salsa20_256_set_key(&ctx, key);
    salsa20_set_nonce(&ctx, nonce);
    Bytes out(plain.size());
    salsa20r12_crypt(&ctx, out.size(), out.data(), plain.data());
    return out;
}

Bytes encrypt_prefixed(const uint8_t *key, const uint8_t *nonce, const Bytes &plain)
{
    salsa20_ctx ctx;
    nettle_salsa20_256_set_key(&ctx, key);
    nettle_salsa20_set_nonce(&ctx, nonce);
    Bytes out(plain.size());
    nettle_salsa20_crypt(&ctx, out.size(), out.data(), plain.data());
    return out;
}

class NettleSalsa
{
public:
    using CryptFn = void (*)(salsa20_ctx *, size_t, uint8_t *, const uint8_t *);

    NettleSalsa(const Bytes &key, const uint8_t (&nonce)[SALSA20_NONCE_SIZE])
        : crypt_(&salsa20_crypt)
    {
        salsa20_set_key(&ctx_, key.size(), key.data());
        salsa20_set_nonce(&ctx_, nonce);
    }

    void apply(Bytes &buffer)
    {
        crypt_(&ctx_, buffer.size(), buffer.data(), buffer.data());
    }

private:
    salsa20_ctx ctx_{};
    CryptFn crypt_;
};

size_t block_and_nonce()
{
    return SALSA20_BLOCK_SIZE + SALSA20_NONCE_SIZE;
}
