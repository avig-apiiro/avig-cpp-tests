// Expected EncryptionAlgorithm usages:
//   ChaCha20 | original_keystream       | crypto_stream_chacha20                | KeyLength=256 (original DJB variant, 8-byte nonce)
//   ChaCha20 | original_xor             | crypto_stream_chacha20_xor            | KeyLength=256
//   ChaCha20 | original_xor_with_counter| crypto_stream_chacha20_xor_ic         | KeyLength=256
//   ChaCha20 | original_keygen          | crypto_stream_chacha20_keygen         | KeyLength=256
//   ChaCha20 | ietf_keystream           | crypto_stream_chacha20_ietf           | KeyLength=256 (RFC 8439, 12-byte nonce)
//   ChaCha20 | ietf_xor                 | crypto_stream_chacha20_ietf_xor       | KeyLength=256
//   ChaCha20 | ietf_xor_with_counter    | crypto_stream_chacha20_ietf_xor_ic    | KeyLength=256
//   ChaCha20 | ietf_keygen              | crypto_stream_chacha20_ietf_keygen    | KeyLength=256
//   ChaCha20 | xchacha_keystream        | crypto_stream_xchacha20               | KeyLength=256 (XChaCha20, 24-byte nonce)
//   ChaCha20 | xchacha_xor              | crypto_stream_xchacha20_xor           | KeyLength=256
//   ChaCha20 | xchacha_xor_with_counter | crypto_stream_xchacha20_xor_ic        | KeyLength=256
//   ChaCha20 | xchacha_keygen           | crypto_stream_xchacha20_keygen        | KeyLength=256
//   ChaCha20 | SodiumStream::apply      | crypto_stream_xchacha20_xor (through a function pointer member) | KeyLength=256
// Expected NOT detected:
//   crypto_stream_chacha20_KEYBYTES / _NONCEBYTES / crypto_stream_chacha20_keybytes() | size constants and queries only
//   sodium_init / randombytes_buf                                                    | generic library calls

#include <sodium.h>

#include <array>
#include <vector>

using Bytes = std::vector<unsigned char>;

Bytes original_keystream(const unsigned char key[crypto_stream_chacha20_KEYBYTES],
                         const unsigned char nonce[crypto_stream_chacha20_NONCEBYTES], size_t len)
{
    Bytes out(len);
    crypto_stream_chacha20(out.data(), out.size(), nonce, key);
    return out;
}

Bytes original_xor(const Bytes &msg, const unsigned char *nonce, const unsigned char *key)
{
    Bytes out(msg.size());
    crypto_stream_chacha20_xor(out.data(), msg.data(), msg.size(), nonce, key);
    return out;
}

Bytes original_xor_with_counter(const Bytes &msg, const unsigned char *nonce, uint64_t ic, const unsigned char *key)
{
    Bytes out(msg.size());
    ::crypto_stream_chacha20_xor_ic(out.data(), msg.data(), msg.size(), nonce, ic, key);
    return out;
}

std::array<unsigned char, crypto_stream_chacha20_KEYBYTES> original_keygen()
{
    std::array<unsigned char, crypto_stream_chacha20_KEYBYTES> k{};
    crypto_stream_chacha20_keygen(k.data());
    return k;
}

Bytes ietf_keystream(const unsigned char *nonce, const unsigned char *key, size_t len)
{
    Bytes out(len);
    crypto_stream_chacha20_ietf(out.data(), out.size(), nonce, key);
    return out;
}

Bytes ietf_xor(const Bytes &msg, const unsigned char nonce[crypto_stream_chacha20_ietf_NONCEBYTES], const unsigned char *key)
{
    Bytes out(msg.size());
    crypto_stream_chacha20_ietf_xor(out.data(), msg.data(), msg.size(), nonce, key);
    return out;
}

Bytes ietf_xor_with_counter(const Bytes &msg, const unsigned char *nonce, uint32_t ic, const unsigned char *key)
{
    Bytes out(msg.size());
    crypto_stream_chacha20_ietf_xor_ic(out.data(), msg.data(), msg.size(), nonce, ic, key);
    return out;
}

void ietf_keygen(unsigned char k[crypto_stream_chacha20_ietf_KEYBYTES])
{
    crypto_stream_chacha20_ietf_keygen(k);
}

Bytes xchacha_keystream(const unsigned char nonce[crypto_stream_xchacha20_NONCEBYTES], const unsigned char *key, size_t len)
{
    Bytes out(len);
    crypto_stream_xchacha20(out.data(), out.size(), nonce, key);
    return out;
}

Bytes xchacha_xor(const Bytes &msg, const unsigned char *nonce, const unsigned char *key)
{
    Bytes out(msg.size());
    crypto_stream_xchacha20_xor(out.data(), msg.data(), msg.size(), nonce, key);
    return out;
}

Bytes xchacha_xor_with_counter(const Bytes &msg, const unsigned char *nonce, uint64_t ic, const unsigned char *key)
{
    Bytes out(msg.size());
    crypto_stream_xchacha20_xor_ic(out.data(), msg.data(), msg.size(), nonce, ic, key);
    return out;
}

void xchacha_keygen(unsigned char k[crypto_stream_xchacha20_KEYBYTES])
{
    crypto_stream_xchacha20_keygen(k);
}

class SodiumStream {
public:
    using XorFn = int (*)(unsigned char *, const unsigned char *, unsigned long long, const unsigned char *,
                          const unsigned char *);

    SodiumStream() : xor_(&crypto_stream_xchacha20_xor) {}

    void apply(Bytes &buf, const unsigned char *nonce, const unsigned char *key) const
    {
        xor_(buf.data(), buf.data(), buf.size(), nonce, key);
    }

private:
    XorFn xor_;
};

bool sizes_ok()
{
    if (sodium_init() < 0) {
        return false;
    }
    unsigned char scratch[16];
    randombytes_buf(scratch, sizeof scratch);
    return crypto_stream_chacha20_keybytes() == crypto_stream_chacha20_KEYBYTES;
}
