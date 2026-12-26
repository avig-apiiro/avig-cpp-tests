// Expected EncryptionAlgorithm usages:
//   ChaCha20-Poly1305 | PushStream          | crypto_secretstream_xchacha20poly1305_keygen       | KeyLength=256 Variant=XChaCha20-Poly1305
//   ChaCha20-Poly1305 | PushStream          | crypto_secretstream_xchacha20poly1305_init_push    | KeyLength=256 Variant=XChaCha20-Poly1305
//   ChaCha20-Poly1305 | PushStream          | crypto_secretstream_xchacha20poly1305_push         | KeyLength=256 Variant=XChaCha20-Poly1305
//   ChaCha20-Poly1305 | PullStream          | crypto_secretstream_xchacha20poly1305_init_pull    | KeyLength=256 Variant=XChaCha20-Poly1305
//   ChaCha20-Poly1305 | PullStream          | crypto_secretstream_xchacha20poly1305_pull         | KeyLength=256 Variant=XChaCha20-Poly1305
//   ChaCha20-Poly1305 | RekeyStream         | crypto_secretstream_xchacha20poly1305_rekey        | KeyLength=256 Variant=XChaCha20-Poly1305
//   ChaCha20-Poly1305 | StreamState alias   | crypto_secretstream_xchacha20poly1305_state (type only, optional) | KeyLength=256
//   ChaCha20-Poly1305 | SecretBoxX          | crypto_secretbox_xchacha20poly1305_easy            | KeyLength=256 Variant=XChaCha20-Poly1305 (secretbox construction)
//   ChaCha20-Poly1305 | SecretBoxXOpen      | crypto_secretbox_xchacha20poly1305_open_easy       | KeyLength=256 Variant=XChaCha20-Poly1305
//   ChaCha20-Poly1305 | SecretBoxXDetached  | crypto_secretbox_xchacha20poly1305_detached        | KeyLength=256
//   ChaCha20-Poly1305 | SecretBoxXDetached  | crypto_secretbox_xchacha20poly1305_open_detached   | KeyLength=256
//   EC                | BoxX                | crypto_box_curve25519xchacha20poly1305_keypair     | Curve=X25519 (key generation only: EC, not ChaCha20-Poly1305)
//   ChaCha20-Poly1305 | BoxX                | crypto_box_curve25519xchacha20poly1305_easy        | KeyLength=256 (also X25519 key agreement)
//   ChaCha20-Poly1305 | BoxXOpen            | crypto_box_curve25519xchacha20poly1305_open_easy   | KeyLength=256
//   ChaCha20-Poly1305 | SealedBoxX          | crypto_box_curve25519xchacha20poly1305_seal        | KeyLength=256
//   ChaCha20-Poly1305 | SealedBoxX          | crypto_box_curve25519xchacha20poly1305_seal_open   | KeyLength=256
// Expected NOT detected:
//   crypto_secretstream_xchacha20poly1305_TAG_FINAL / _ABYTES / _HEADERBYTES | constants only
// Note: secretbox_xchacha20poly1305 and box_curve25519xchacha20poly1305 are not built when libsodium is configured
// with --enable-minimal (SODIUM_LIBRARY_MINIMAL). Node parity today covers aead_* and secretstream_* only.

#include <sodium.h>

#include <vector>

using Bytes = std::vector<unsigned char>;
using StreamState = crypto_secretstream_xchacha20poly1305_state;

bool PushStream(const std::vector<Bytes>& chunks, unsigned char key[crypto_secretstream_xchacha20poly1305_KEYBYTES],
                unsigned char header[crypto_secretstream_xchacha20poly1305_HEADERBYTES], std::vector<Bytes>& out)
{
    crypto_secretstream_xchacha20poly1305_keygen(key);
    StreamState state;
    if (crypto_secretstream_xchacha20poly1305_init_push(&state, header, key) != 0) {
        return false;
    }
    for (size_t i = 0; i < chunks.size(); ++i) {
        const auto tag = i + 1 == chunks.size() ? crypto_secretstream_xchacha20poly1305_TAG_FINAL
                                                : crypto_secretstream_xchacha20poly1305_TAG_MESSAGE;
        Bytes c(chunks[i].size() + crypto_secretstream_xchacha20poly1305_ABYTES);
        crypto_secretstream_xchacha20poly1305_push(&state, c.data(), nullptr, chunks[i].data(), chunks[i].size(),
                                                   nullptr, 0, tag);
        out.push_back(std::move(c));
    }
    return true;
}

bool PullStream(const std::vector<Bytes>& chunks, const unsigned char* key, const unsigned char* header,
                std::vector<Bytes>& out)
{
    crypto_secretstream_xchacha20poly1305_state state;
    if (crypto_secretstream_xchacha20poly1305_init_pull(&state, header, key) != 0) {
        return false;
    }
    for (const auto& chunk : chunks) {
        Bytes m(chunk.size());
        unsigned long long mLen = 0;
        unsigned char tag = 0;
        if (crypto_secretstream_xchacha20poly1305_pull(&state, m.data(), &mLen, &tag, chunk.data(), chunk.size(),
                                                       nullptr, 0) != 0) {
            return false;
        }
        out.push_back(std::move(m));
    }
    return true;
}

void RekeyStream(StreamState& state)
{
    crypto_secretstream_xchacha20poly1305_rekey(&state);
}

Bytes SecretBoxX(const Bytes& message, const unsigned char* nonce, const unsigned char* key)
{
    Bytes out(message.size() + crypto_secretbox_xchacha20poly1305_MACBYTES);
    crypto_secretbox_xchacha20poly1305_easy(out.data(), message.data(), message.size(), nonce, key);
    return out;
}

bool SecretBoxXOpen(const Bytes& boxed, const unsigned char* nonce, const unsigned char* key, Bytes& plain)
{
    plain.resize(boxed.size() - crypto_secretbox_xchacha20poly1305_MACBYTES);
    return crypto_secretbox_xchacha20poly1305_open_easy(plain.data(), boxed.data(), boxed.size(), nonce, key) == 0;
}

bool SecretBoxXDetached(const Bytes& message, const unsigned char* nonce, const unsigned char* key)
{
    Bytes c(message.size());
    Bytes back(message.size());
    unsigned char mac[crypto_secretbox_xchacha20poly1305_MACBYTES];
    crypto_secretbox_xchacha20poly1305_detached(c.data(), mac, message.data(), message.size(), nonce, key);
    return crypto_secretbox_xchacha20poly1305_open_detached(back.data(), c.data(), mac, c.size(), nonce, key) == 0;
}

Bytes BoxX(const Bytes& message, const unsigned char* nonce, const unsigned char* recipientPk, unsigned char* senderSk)
{
    unsigned char senderPk[crypto_box_curve25519xchacha20poly1305_PUBLICKEYBYTES];
    crypto_box_curve25519xchacha20poly1305_keypair(senderPk, senderSk);
    Bytes out(message.size() + crypto_box_curve25519xchacha20poly1305_MACBYTES);
    if (crypto_box_curve25519xchacha20poly1305_easy(out.data(), message.data(), message.size(), nonce, recipientPk,
                                                    senderSk) != 0) {
        out.clear();
    }
    return out;
}

bool BoxXOpen(const Bytes& boxed, const unsigned char* nonce, const unsigned char* senderPk,
              const unsigned char* recipientSk, Bytes& plain)
{
    plain.resize(boxed.size() - crypto_box_curve25519xchacha20poly1305_MACBYTES);
    return crypto_box_curve25519xchacha20poly1305_open_easy(plain.data(), boxed.data(), boxed.size(), nonce,
                                                            senderPk, recipientSk) == 0;
}

bool SealedBoxX(const Bytes& message, const unsigned char* pk, const unsigned char* sk)
{
    Bytes sealed(message.size() + crypto_box_curve25519xchacha20poly1305_SEALBYTES);
    Bytes back(message.size());
    crypto_box_curve25519xchacha20poly1305_seal(sealed.data(), message.data(), message.size(), pk);
    return crypto_box_curve25519xchacha20poly1305_seal_open(back.data(), sealed.data(), sealed.size(), pk, sk) == 0;
}
