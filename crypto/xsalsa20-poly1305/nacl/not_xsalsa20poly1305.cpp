// TweetNaCl 20140427 (tweetnacl.h). Primitives next to secretbox/box that must NOT get the XSalsa20-Poly1305 label.
//
// Expected EncryptionAlgorithm usages:
//   (none with label XSalsa20-Poly1305)
// Expected NOT detected:
//   crypto_stream_xor / crypto_stream / crypto_stream_xsalsa20_xor | bare XSalsa20 stream, no MAC: Salsa20 label (crypto/salsa20)
//   crypto_stream_salsa20_xor                                      | bare Salsa20: Salsa20 label
//   crypto_onetimeauth / crypto_onetimeauth_verify                 | bare Poly1305 one-time MAC
//   crypto_core_hsalsa20                                           | HSalsa20 core, building block
//   crypto_box_keypair / crypto_box_beforenm                       | X25519 key generation / shared key: EC only
//   crypto_scalarmult / crypto_scalarmult_base                     | raw X25519: EC only
//   crypto_hash                                                    | SHA-512
//   crypto_secretbox_PRIMITIVE / crypto_box_PRIMITIVE              | name strings only

#include "tweetnacl.h"

#include <string>
#include <vector>

using Bytes = std::vector<unsigned char>;

void bare_stream(Bytes &c, const Bytes &m, const unsigned char *nonce, const unsigned char *key)
{
    c.resize(m.size());
    crypto_stream_xor(c.data(), m.data(), m.size(), nonce, key);
    crypto_stream(c.data(), c.size(), nonce, key);
    crypto_stream_xsalsa20_xor(c.data(), m.data(), m.size(), nonce, key);
    crypto_stream_salsa20_xor(c.data(), m.data(), m.size(), nonce, key);
}

int bare_poly1305(const Bytes &m, const unsigned char *key)
{
    unsigned char tag[crypto_onetimeauth_BYTES];
    crypto_onetimeauth(tag, m.data(), m.size(), key);
    return crypto_onetimeauth_verify(tag, m.data(), m.size(), key);
}

void hsalsa20(unsigned char out[32], const unsigned char in[16], const unsigned char key[32], const unsigned char c[16])
{
    crypto_core_hsalsa20(out, in, key, c);
}

int key_agreement_only(unsigned char shared[crypto_box_BEFORENMBYTES])
{
    unsigned char pk[crypto_box_PUBLICKEYBYTES];
    unsigned char sk[crypto_box_SECRETKEYBYTES];
    unsigned char q[crypto_scalarmult_BYTES];
    crypto_box_keypair(pk, sk);
    crypto_scalarmult_base(q, sk);
    crypto_scalarmult(q, sk, pk);
    return crypto_box_beforenm(shared, pk, sk);
}

int sha512(unsigned char out[crypto_hash_BYTES], const Bytes &m)
{
    return crypto_hash(out, m.data(), m.size());
}

std::string primitive_names()
{
    return std::string(crypto_secretbox_PRIMITIVE) + crypto_box_PRIMITIVE;
}
