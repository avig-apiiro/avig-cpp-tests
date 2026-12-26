// libsodium 1.0.23 (released). All Salsa20-family stream functions take a fixed 32-byte key, so KeyLength=256 always.
// The variant is in the function name: salsa20 (8-byte nonce), xsalsa20 (24-byte nonce), salsa2012 (12 rounds),
// salsa208 (8 rounds, deprecated since 1.0.15 and removed from master after 1.0.23). The generic crypto_stream* API is
// XSalsa20 (crypto_stream_PRIMITIVE == "xsalsa20"). Rounds/Variant below are informational: there is no such LIM
// property today.
//
// Expected EncryptionAlgorithm usages:
//   Salsa20 | salsa20_keystream          | crypto_stream_salsa20                 | KeyLength=256 (Variant=Salsa20, 8-byte nonce)
//   Salsa20 | salsa20_xor                | crypto_stream_salsa20_xor             | KeyLength=256
//   Salsa20 | salsa20_xor_with_counter   | crypto_stream_salsa20_xor_ic          | KeyLength=256
//   Salsa20 | salsa20_keygen             | crypto_stream_salsa20_keygen          | KeyLength=256
//   Salsa20 | xsalsa20_keystream         | crypto_stream_xsalsa20                | KeyLength=256 (Variant=XSalsa20, 24-byte nonce)
//   Salsa20 | xsalsa20_xor               | crypto_stream_xsalsa20_xor            | KeyLength=256 (Variant=XSalsa20)
//   Salsa20 | xsalsa20_xor_with_counter  | crypto_stream_xsalsa20_xor_ic         | KeyLength=256 (Variant=XSalsa20)
//   Salsa20 | xsalsa20_keygen            | crypto_stream_xsalsa20_keygen         | KeyLength=256 (Variant=XSalsa20)
//   Salsa20 | generic_stream             | crypto_stream                         | KeyLength=256 (Variant=XSalsa20)
//   Salsa20 | generic_stream_xor         | crypto_stream_xor                     | KeyLength=256 (Variant=XSalsa20)
//   Salsa20 | generic_stream_keygen      | crypto_stream_keygen                  | KeyLength=256 (Variant=XSalsa20)
//   Salsa20 | salsa2012_xor              | crypto_stream_salsa2012_xor           | KeyLength=256 (Variant=Salsa20/12)
//   Salsa20 | salsa2012_keystream        | crypto_stream_salsa2012               | KeyLength=256 (Variant=Salsa20/12)
//   Salsa20 | salsa2012_keygen           | crypto_stream_salsa2012_keygen        | KeyLength=256 (Variant=Salsa20/12)
//   Salsa20 | salsa208_xor               | crypto_stream_salsa208_xor            | KeyLength=256 (Variant=Salsa20/8, deprecated)
//   Salsa20 | salsa208_keystream         | crypto_stream_salsa208                | KeyLength=256 (Variant=Salsa20/8, deprecated)
//   Salsa20 | salsa208_keygen            | crypto_stream_salsa208_keygen         | KeyLength=256 (Variant=Salsa20/8, deprecated)
//   Salsa20 | XSalsaStream::apply        | crypto_stream_xsalsa20_xor (stored as a function pointer member) | KeyLength=256
//   Salsa20 | kStreamFns table           | crypto_stream_salsa20_xor, crypto_stream_salsa2012_xor (function pointers in a constexpr array) | KeyLength=256
// Expected NOT detected:
//   crypto_stream_salsa20_KEYBYTES / _NONCEBYTES / crypto_stream_xsalsa20_noncebytes() | size constants and queries only
//   crypto_stream_primitive()                                                          | returns the "xsalsa20" name, no use
//   sodium_init / randombytes_buf / sodium_memzero                                      | generic library calls

#include <sodium.h>

#include <array>
#include <cstdint>
#include <vector>

using Bytes = std::vector<unsigned char>;

Bytes salsa20_keystream(const unsigned char key[crypto_stream_salsa20_KEYBYTES],
                        const unsigned char nonce[crypto_stream_salsa20_NONCEBYTES], size_t len)
{
    Bytes out(len);
    crypto_stream_salsa20(out.data(), out.size(), nonce, key);
    return out;
}

Bytes salsa20_xor(const Bytes &msg, const unsigned char *nonce, const unsigned char *key)
{
    Bytes out(msg.size());
    crypto_stream_salsa20_xor(out.data(), msg.data(), msg.size(), nonce, key);
    return out;
}

Bytes salsa20_xor_with_counter(const Bytes &msg, const unsigned char *nonce, uint64_t block_counter, const unsigned char *key)
{
    Bytes out(msg.size());
    ::crypto_stream_salsa20_xor_ic(out.data(), msg.data(), msg.size(), nonce, block_counter, key);
    return out;
}

std::array<unsigned char, crypto_stream_salsa20_KEYBYTES> salsa20_keygen()
{
    std::array<unsigned char, crypto_stream_salsa20_KEYBYTES> k{};
    crypto_stream_salsa20_keygen(k.data());
    return k;
}

Bytes xsalsa20_keystream(const unsigned char *nonce, const unsigned char *key, size_t len)
{
    Bytes out(len);
    crypto_stream_xsalsa20(out.data(), out.size(), nonce, key);
    return out;
}

Bytes xsalsa20_xor(const Bytes &msg, const unsigned char nonce[crypto_stream_xsalsa20_NONCEBYTES], const unsigned char *key)
{
    Bytes out(msg.size());
    crypto_stream_xsalsa20_xor(out.data(), msg.data(), msg.size(), nonce, key);
    return out;
}

Bytes xsalsa20_xor_with_counter(const Bytes &msg, const unsigned char *nonce, uint64_t ic, const unsigned char *key)
{
    Bytes out(msg.size());
    crypto_stream_xsalsa20_xor_ic(out.data(), msg.data(), msg.size(), nonce, ic, key);
    return out;
}

void xsalsa20_keygen(unsigned char k[crypto_stream_xsalsa20_KEYBYTES])
{
    crypto_stream_xsalsa20_keygen(k);
}

Bytes generic_stream(const unsigned char nonce[crypto_stream_NONCEBYTES], const unsigned char key[crypto_stream_KEYBYTES], size_t len)
{
    Bytes out(len);
    crypto_stream(out.data(), out.size(), nonce, key);
    return out;
}

Bytes generic_stream_xor(const Bytes &msg, const unsigned char *nonce, const unsigned char *key)
{
    Bytes out(msg.size());
    crypto_stream_xor(out.data(), msg.data(), msg.size(), nonce, key);
    return out;
}

void generic_stream_keygen(unsigned char k[crypto_stream_KEYBYTES])
{
    crypto_stream_keygen(k);
}

Bytes salsa2012_xor(const Bytes &msg, const unsigned char nonce[crypto_stream_salsa2012_NONCEBYTES], const unsigned char *key)
{
    Bytes out(msg.size());
    crypto_stream_salsa2012_xor(out.data(), msg.data(), msg.size(), nonce, key);
    return out;
}

Bytes salsa2012_keystream(const unsigned char *nonce, const unsigned char *key, size_t len)
{
    Bytes out(len);
    crypto_stream_salsa2012(out.data(), out.size(), nonce, key);
    return out;
}

void salsa2012_keygen(unsigned char k[crypto_stream_salsa2012_KEYBYTES])
{
    crypto_stream_salsa2012_keygen(k);
}

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"

Bytes salsa208_xor(const Bytes &msg, const unsigned char nonce[crypto_stream_salsa208_NONCEBYTES], const unsigned char *key)
{
    Bytes out(msg.size());
    crypto_stream_salsa208_xor(out.data(), msg.data(), msg.size(), nonce, key);
    return out;
}

Bytes salsa208_keystream(const unsigned char *nonce, const unsigned char *key, size_t len)
{
    Bytes out(len);
    crypto_stream_salsa208(out.data(), out.size(), nonce, key);
    return out;
}

void salsa208_keygen(unsigned char k[crypto_stream_salsa208_KEYBYTES])
{
    crypto_stream_salsa208_keygen(k);
}

#pragma GCC diagnostic pop

class XSalsaStream
{
public:
    using XorFn = int (*)(unsigned char *, const unsigned char *, unsigned long long, const unsigned char *, const unsigned char *);

    explicit XSalsaStream(const unsigned char (&key)[crypto_stream_xsalsa20_KEYBYTES])
        : xor_fn_(&crypto_stream_xsalsa20_xor)
    {
        std::copy(std::begin(key), std::end(key), key_.begin());
    }

    ~XSalsaStream()
    {
        sodium_memzero(key_.data(), key_.size());
    }

    Bytes apply(const Bytes &msg, const unsigned char (&nonce)[crypto_stream_xsalsa20_NONCEBYTES]) const
    {
        Bytes out(msg.size());
        xor_fn_(out.data(), msg.data(), msg.size(), nonce, key_.data());
        return out;
    }

private:
    XorFn xor_fn_;
    std::array<unsigned char, crypto_stream_xsalsa20_KEYBYTES> key_{};
};

using StreamXorFn = int (*)(unsigned char *, const unsigned char *, unsigned long long, const unsigned char *, const unsigned char *);

constexpr std::array<StreamXorFn, 2> kStreamFns{&crypto_stream_salsa20_xor, &crypto_stream_salsa2012_xor};

Bytes apply_by_index(size_t index, const Bytes &msg, const unsigned char *nonce, const unsigned char *key)
{
    Bytes out(msg.size());
    kStreamFns.at(index)(out.data(), msg.data(), msg.size(), nonce, key);
    return out;
}

int run_all()
{
    if (sodium_init() < 0)
    {
        return 1;
    }
    unsigned char key[crypto_stream_xsalsa20_KEYBYTES];
    unsigned char nonce[crypto_stream_xsalsa20_NONCEBYTES];
    randombytes_buf(nonce, sizeof nonce);
    xsalsa20_keygen(key);
    Bytes msg{1, 2, 3};
    XSalsaStream stream(key);
    Bytes ct = stream.apply(msg, nonce);
    return ct.size() == msg.size() ? 0 : 1;
}
