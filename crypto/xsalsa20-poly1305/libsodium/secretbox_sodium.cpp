// libsodium 1.0.23. crypto_secretbox_* is XSalsa20-Poly1305 (crypto_secretbox_PRIMITIVE == "xsalsa20poly1305"):
// 32-byte key, 24-byte nonce, 16-byte Poly1305 tag. The generic crypto_secretbox_* names and the explicit
// crypto_secretbox_xsalsa20poly1305_* names are the same construction. crypto_secretbox / crypto_secretbox_open are the
// NaCl compatibility interface (ZEROBYTES padding). CryptoFunction values are a suggestion for a CBOM enhancer.
//
// Expected EncryptionAlgorithm usages:
//   XSalsa20-Poly1305 | secretbox_seal              | crypto_secretbox_easy                         | KeyLength=256 CryptoFunction=encrypt
//   XSalsa20-Poly1305 | secretbox_open              | crypto_secretbox_open_easy                    | KeyLength=256 CryptoFunction=decrypt
//   XSalsa20-Poly1305 | secretbox_seal_detached     | crypto_secretbox_detached                     | KeyLength=256 CryptoFunction=encrypt
//   XSalsa20-Poly1305 | secretbox_open_detached     | crypto_secretbox_open_detached                | KeyLength=256 CryptoFunction=decrypt
//   XSalsa20-Poly1305 | secretbox_new_key           | crypto_secretbox_keygen                       | KeyLength=256 CryptoFunction=keygen
//   XSalsa20-Poly1305 | secretbox_nacl_roundtrip    | crypto_secretbox (NaCl padding API)           | KeyLength=256 CryptoFunction=encrypt
//   XSalsa20-Poly1305 | secretbox_nacl_roundtrip    | crypto_secretbox_open (NaCl padding API)      | KeyLength=256 CryptoFunction=decrypt
//   XSalsa20-Poly1305 | explicit_primitive          | crypto_secretbox_xsalsa20poly1305_keygen      | KeyLength=256 CryptoFunction=keygen
//   XSalsa20-Poly1305 | explicit_primitive          | crypto_secretbox_xsalsa20poly1305             | KeyLength=256 CryptoFunction=encrypt
//   XSalsa20-Poly1305 | explicit_primitive          | crypto_secretbox_xsalsa20poly1305_open        | KeyLength=256 CryptoFunction=decrypt
//   XSalsa20-Poly1305 | SecretBox::SecretBox        | crypto_secretbox_keygen (in a constructor)    | KeyLength=256 CryptoFunction=keygen
//   XSalsa20-Poly1305 | SecretBox::seal             | crypto_secretbox_easy (in a member function)  | KeyLength=256 CryptoFunction=encrypt
//   XSalsa20-Poly1305 | SecretBox::open             | crypto_secretbox_open_easy (std::optional)    | KeyLength=256 CryptoFunction=decrypt
//   XSalsa20-Poly1305 | kSeal / kOpen               | crypto_secretbox_easy, crypto_secretbox_open_easy (function pointers, no call) | KeyLength=256
//   XSalsa20-Poly1305 | kDetachedSealers           | crypto_secretbox_detached (address in a constexpr std::array) | KeyLength=256
//   XSalsa20-Poly1305 | Sealer<SecretBoxPolicy>     | crypto_secretbox_easy (inside a policy struct used as a template argument) | KeyLength=256
// Expected NOT detected:
//   crypto_secretbox_KEYBYTES / _NONCEBYTES / _MACBYTES / _ZEROBYTES / _BOXZEROBYTES | size macros only
//   crypto_secretbox_keybytes() / crypto_secretbox_xsalsa20poly1305_macbytes()        | size queries only
//   crypto_secretbox_primitive()                                                      | returns the name "xsalsa20poly1305", no use
//   sodium_init / randombytes_buf / sodium_memzero                                    | generic library calls

#include <sodium.h>

#include <array>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

using Bytes = std::vector<unsigned char>;

Bytes secretbox_seal(const Bytes &m, const unsigned char nonce[crypto_secretbox_NONCEBYTES],
                     const unsigned char key[crypto_secretbox_KEYBYTES])
{
    Bytes c(m.size() + crypto_secretbox_MACBYTES);
    crypto_secretbox_easy(c.data(), m.data(), m.size(), nonce, key);
    return c;
}

bool secretbox_open(Bytes &m, const Bytes &c, const unsigned char *nonce, const unsigned char *key)
{
    if (c.size() < crypto_secretbox_MACBYTES)
    {
        return false;
    }
    m.resize(c.size() - crypto_secretbox_MACBYTES);
    return crypto_secretbox_open_easy(m.data(), c.data(), c.size(), nonce, key) == 0;
}

void secretbox_seal_detached(Bytes &c, std::array<unsigned char, crypto_secretbox_MACBYTES> &mac, const Bytes &m,
                             const unsigned char *nonce, const unsigned char *key)
{
    c.resize(m.size());
    crypto_secretbox_detached(c.data(), mac.data(), m.data(), m.size(), nonce, key);
}

bool secretbox_open_detached(Bytes &m, const Bytes &c, const std::array<unsigned char, crypto_secretbox_MACBYTES> &mac,
                             const unsigned char *nonce, const unsigned char *key)
{
    m.resize(c.size());
    return crypto_secretbox_open_detached(m.data(), c.data(), mac.data(), c.size(), nonce, key) == 0;
}

std::array<unsigned char, crypto_secretbox_KEYBYTES> secretbox_new_key()
{
    std::array<unsigned char, crypto_secretbox_KEYBYTES> key{};
    crypto_secretbox_keygen(key.data());
    return key;
}

int secretbox_nacl_roundtrip(const Bytes &padded_m, const unsigned char *nonce, const unsigned char *key)
{
    Bytes c(padded_m.size());
    int rc = crypto_secretbox(c.data(), padded_m.data(), padded_m.size(), nonce, key);
    if (rc != 0)
    {
        return rc;
    }
    Bytes back(c.size());
    return crypto_secretbox_open(back.data(), c.data(), c.size(), nonce, key);
}

int explicit_primitive(const Bytes &padded_m, const unsigned char *nonce)
{
    unsigned char key[crypto_secretbox_xsalsa20poly1305_KEYBYTES];
    crypto_secretbox_xsalsa20poly1305_keygen(key);
    Bytes c(padded_m.size());
    if (crypto_secretbox_xsalsa20poly1305(c.data(), padded_m.data(), padded_m.size(), nonce, key) != 0)
    {
        return -1;
    }
    Bytes back(c.size());
    int rc = crypto_secretbox_xsalsa20poly1305_open(back.data(), c.data(), c.size(), nonce, key);
    sodium_memzero(key, sizeof key);
    return rc;
}

class SecretBox
{
public:
    SecretBox()
    {
        if (sodium_init() < 0)
        {
            throw std::runtime_error("sodium_init");
        }
        crypto_secretbox_keygen(key_.data());
    }

    Bytes seal(const std::string &plaintext) const
    {
        Bytes out(crypto_secretbox_NONCEBYTES + crypto_secretbox_MACBYTES + plaintext.size());
        unsigned char *nonce = out.data();
        randombytes_buf(nonce, crypto_secretbox_NONCEBYTES);
        crypto_secretbox_easy(out.data() + crypto_secretbox_NONCEBYTES,
                              reinterpret_cast<const unsigned char *>(plaintext.data()), plaintext.size(), nonce,
                              key_.data());
        return out;
    }

    std::optional<std::string> open(const Bytes &sealed) const
    {
        if (sealed.size() < crypto_secretbox_NONCEBYTES + crypto_secretbox_MACBYTES)
        {
            return std::nullopt;
        }
        std::string plaintext(sealed.size() - crypto_secretbox_NONCEBYTES - crypto_secretbox_MACBYTES, '\0');
        if (crypto_secretbox_open_easy(reinterpret_cast<unsigned char *>(plaintext.data()),
                                       sealed.data() + crypto_secretbox_NONCEBYTES,
                                       sealed.size() - crypto_secretbox_NONCEBYTES, sealed.data(), key_.data()) != 0)
        {
            return std::nullopt;
        }
        return plaintext;
    }

private:
    std::array<unsigned char, crypto_secretbox_KEYBYTES> key_{};
};

using SealFn = int (*)(unsigned char *, const unsigned char *, unsigned long long, const unsigned char *,
                       const unsigned char *);

static const SealFn kSeal = &crypto_secretbox_easy;
static const SealFn kOpen = crypto_secretbox_open_easy;

using DetachedFn = int (*)(unsigned char *, unsigned char *, const unsigned char *, unsigned long long,
                           const unsigned char *, const unsigned char *);

static const std::array<DetachedFn, 1> kDetachedSealers = {&crypto_secretbox_detached};

int seal_through_pointer(Bytes &c, const Bytes &m, const unsigned char *nonce, const unsigned char *key)
{
    c.resize(m.size() + crypto_secretbox_MACBYTES);
    return kSeal(c.data(), m.data(), m.size(), nonce, key);
}

int open_through_pointer(Bytes &m, const Bytes &c, const unsigned char *nonce, const unsigned char *key)
{
    m.resize(c.size() - crypto_secretbox_MACBYTES);
    return kOpen(m.data(), c.data(), c.size(), nonce, key);
}

struct SecretBoxPolicy
{
    static constexpr size_t overhead = crypto_secretbox_MACBYTES;

    static int seal(unsigned char *c, const unsigned char *m, size_t mlen, const unsigned char *n,
                    const unsigned char *k)
    {
        return crypto_secretbox_easy(c, m, mlen, n, k);
    }
};

template <typename Policy>
struct Sealer
{
    Bytes operator()(const Bytes &m, const unsigned char *nonce, const unsigned char *key) const
    {
        Bytes c(m.size() + Policy::overhead);
        Policy::seal(c.data(), m.data(), m.size(), nonce, key);
        return c;
    }
};

Bytes seal_with_policy(const Bytes &m, const unsigned char *nonce, const unsigned char *key)
{
    return Sealer<SecretBoxPolicy>{}(m, nonce, key);
}

size_t query_sizes_only()
{
    return crypto_secretbox_keybytes() + crypto_secretbox_xsalsa20poly1305_macbytes() +
           std::string(crypto_secretbox_primitive()).size() + kDetachedSealers.size();
}
