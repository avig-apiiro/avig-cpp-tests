// NaCl (nacl-20110221) C++ interface: std::string overloads declared next to the C functions in the generated
// crypto_secretbox.h / crypto_box.h (PROTOTYPES.cpp). The C++ functions return the ciphertext/plaintext and throw on
// failure. Same names as the C API, so a name rule covers both. crypto_secretbox is XSalsa20-Poly1305; crypto_box is
// curve25519xsalsa20poly1305 (X25519 + XSalsa20-Poly1305). Upstream NaCl installs no system headers (include by bare
// name "crypto_box.h"); Debian's libnacl-dev installs them under nacl/ ("nacl/crypto_box.h").
//
// Expected EncryptionAlgorithm usages:
//   XSalsa20-Poly1305 | seal_string            | crypto_secretbox(const std::string&, ...)         | KeyLength=256 CryptoFunction=encrypt
//   XSalsa20-Poly1305 | open_string            | crypto_secretbox_open(const std::string&, ...)    | KeyLength=256 CryptoFunction=decrypt
//   XSalsa20-Poly1305 | box_string             | crypto_box(const std::string&, ...)               | KeyLength=256 CryptoFunction=encrypt (+ EC X25519)
//   XSalsa20-Poly1305 | box_open_string        | crypto_box_open(const std::string&, ...)          | KeyLength=256 CryptoFunction=decrypt (+ EC X25519)
//   XSalsa20-Poly1305 | SessionCipher::encrypt | crypto_secretbox (member function, key in a member) | KeyLength=256 CryptoFunction=encrypt
//   XSalsa20-Poly1305 | SessionCipher::decrypt | crypto_secretbox_open (member function)           | KeyLength=256 CryptoFunction=decrypt
// Expected NOT detected (as XSalsa20-Poly1305):
//   crypto_box_keypair(&sk)                   | X25519 key generation: EC only
//   crypto_stream_xor(m, n, k)                | bare XSalsa20 stream: Salsa20 label
//   crypto_onetimeauth(m, k)                  | bare Poly1305 MAC
//   crypto_secretbox_KEYBYTES / crypto_box_NONCEBYTES | size macros

#include "crypto_box.h"
#include "crypto_onetimeauth.h"
#include "crypto_secretbox.h"
#include "crypto_stream.h"

#include <optional>
#include <string>
#include <utility>

std::string seal_string(const std::string &m, const std::string &nonce, const std::string &key)
{
    return crypto_secretbox(m, nonce, key);
}

std::optional<std::string> open_string(const std::string &c, const std::string &nonce, const std::string &key)
{
    try
    {
        return crypto_secretbox_open(c, nonce, key);
    }
    catch (const char *)
    {
        return std::nullopt;
    }
}

std::string box_string(const std::string &m, const std::string &nonce, const std::string &peer_pk,
                       const std::string &own_sk)
{
    return crypto_box(m, nonce, peer_pk, own_sk);
}

std::optional<std::string> box_open_string(const std::string &c, const std::string &nonce,
                                           const std::string &peer_pk, const std::string &own_sk)
{
    try
    {
        return crypto_box_open(c, nonce, peer_pk, own_sk);
    }
    catch (const char *)
    {
        return std::nullopt;
    }
}

class SessionCipher
{
public:
    explicit SessionCipher(std::string key) : key_(std::move(key))
    {
    }

    std::string encrypt(const std::string &m, const std::string &nonce) const
    {
        return crypto_secretbox(m, nonce, key_);
    }

    std::string decrypt(const std::string &c, const std::string &nonce) const
    {
        return crypto_secretbox_open(c, nonce, key_);
    }

private:
    std::string key_;
};

std::string not_this_label(const std::string &m, const std::string &nonce, const std::string &key)
{
    std::string sk;
    std::string pk = crypto_box_keypair(&sk);
    std::string stream = crypto_stream_xor(m, nonce, key);
    std::string tag = crypto_onetimeauth(m, key);
    return pk + stream + tag + std::to_string(crypto_secretbox_KEYBYTES + crypto_box_NONCEBYTES);
}
