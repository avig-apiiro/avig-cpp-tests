// libgcrypt (1.12.2). RC4 is the enum constant GCRY_CIPHER_ARCFOUR (= 301) passed to gcry_cipher_open together with
// GCRY_CIPHER_MODE_STREAM (any other mode fails with GPG_ERR_INV_CIPHER_MODE). By name, only "ARCFOUR"
// (gcry_cipher_map_name, case-insensitive); "RC4" / "ARC4" map to 0 (unknown). Key length is the runtime keylen
// argument of gcry_cipher_setkey (bytes; gcry_cipher_get_algo_keylen reports 16 as the default).
//
// Expected EncryptionAlgorithm usages:
//   RC4 | open_arcfour                 | GCRY_CIPHER_ARCFOUR (argument of gcry_cipher_open)   | KeyLength=128 (16-byte key)
//   RC4 | open_arcfour_by_name         | "ARCFOUR" (argument of gcry_cipher_map_name)          | KeyLength=runtime
//   RC4 | kStreamAlgo constant         | GCRY_CIPHER_ARCFOUR (constexpr initializer)          | KeyLength=runtime
//   RC4 | ArcfourHandle                | GCRY_CIPHER_ARCFOUR inside a std::unique_ptr wrapper factory | KeyLength=40 (5-byte key)
// Expected NOT detected:
//   GCRY_CIPHER_MODE_STREAM            | mode, shared with Salsa20 / ChaCha20
//   gcry_cipher_setkey / gcry_cipher_encrypt | generic plumbing

#include <gcrypt.h>

#include <memory>
#include <type_traits>
#include <vector>

namespace {

constexpr int kStreamAlgo = GCRY_CIPHER_ARCFOUR;

}

struct CipherCloser
{
    void operator()(gcry_cipher_hd_t handle) const
    {
        gcry_cipher_close(handle);
    }
};

using CipherHandle = std::unique_ptr<std::remove_pointer_t<gcry_cipher_hd_t>, CipherCloser>;

gcry_error_t open_arcfour(const unsigned char (&key)[16], std::vector<unsigned char> &data)
{
    gcry_cipher_hd_t handle = nullptr;
    gcry_error_t err = gcry_cipher_open(&handle, GCRY_CIPHER_ARCFOUR, GCRY_CIPHER_MODE_STREAM, 0);
    if (err) {
        return err;
    }
    err = gcry_cipher_setkey(handle, key, sizeof(key));
    if (!err) {
        err = gcry_cipher_encrypt(handle, data.data(), data.size(), nullptr, 0);
    }
    gcry_cipher_close(handle);
    return err;
}

gcry_error_t open_arcfour_by_name(const unsigned char *key, size_t key_len, gcry_cipher_hd_t *handle)
{
    int algo = gcry_cipher_map_name("ARCFOUR");
    gcry_error_t err = gcry_cipher_open(handle, algo, GCRY_CIPHER_MODE_STREAM, 0);
    if (err) {
        return err;
    }
    return gcry_cipher_setkey(*handle, key, key_len);
}

gcry_error_t open_with_constant(gcry_cipher_hd_t *handle)
{
    return gcry_cipher_open(handle, kStreamAlgo, GCRY_CIPHER_MODE_STREAM, GCRY_CIPHER_SECURE);
}

CipherHandle ArcfourHandle(const unsigned char (&key)[5])
{
    gcry_cipher_hd_t raw = nullptr;
    if (gcry_cipher_open(&raw, GCRY_CIPHER_ARCFOUR, GCRY_CIPHER_MODE_STREAM, 0) != 0) {
        return CipherHandle(nullptr);
    }
    gcry_cipher_setkey(raw, key, sizeof(key));
    return CipherHandle(raw);
}
