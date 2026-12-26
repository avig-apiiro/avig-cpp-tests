// libgcrypt 1.12.2 (header gcrypt.h). Salsa20 is named by enum constants passed to gcry_cipher_open together with
// GCRY_CIPHER_MODE_STREAM (the only mode a stream cipher accepts): GCRY_CIPHER_SALSA20 (= 313, 20 rounds) and
// GCRY_CIPHER_SALSA20R12 (= 314, Salsa20/12). By name, gcry_cipher_map_name accepts "SALSA20" and "SALSA20R12"
// (stricmp, so case-insensitive; no aliases, no OIDs). No XSalsa20 and no Salsa20/8. Key is 16 or 32 bytes, given at
// runtime by the keylen argument of gcry_cipher_setkey; IV is 8 bytes.
//
// Expected EncryptionAlgorithm usages:
//   Salsa20 | open_salsa20               | GCRY_CIPHER_SALSA20 (argument of gcry_cipher_open)        | KeyLength=256 (32-byte key)
//   Salsa20 | open_salsa20r12            | GCRY_CIPHER_SALSA20R12 (argument of gcry_cipher_open)     | KeyLength=128 (16-byte key) Rounds=12 (Salsa20/12)
//   Salsa20 | open_salsa20_by_name       | "SALSA20" (argument of gcry_cipher_map_name)              | KeyLength=runtime
//   Salsa20 | open_salsa20r12_by_name    | "salsa20r12" (argument of gcry_cipher_map_name, lower case) | KeyLength=runtime Rounds=12
//   Salsa20 | kStreamAlgo constant       | GCRY_CIPHER_SALSA20 (constexpr initializer, used in make_stream) | KeyLength=runtime
//   Salsa20 | make_stream                | gcry_cipher_open with kStreamAlgo (stretch: constant propagation) inside a std::unique_ptr wrapper | KeyLength=runtime
// Expected NOT detected:
//   GCRY_CIPHER_MODE_STREAM                  | mode, shared with ChaCha20 / ARCFOUR
//   gcry_cipher_setkey / gcry_cipher_setiv / gcry_cipher_encrypt | generic plumbing

#include <gcrypt.h>

#include <memory>
#include <type_traits>
#include <vector>

namespace {

constexpr int kStreamAlgo = GCRY_CIPHER_SALSA20;

}

struct CipherCloser
{
    void operator()(gcry_cipher_hd_t handle) const
    {
        gcry_cipher_close(handle);
    }
};

using CipherHandle = std::unique_ptr<std::remove_pointer_t<gcry_cipher_hd_t>, CipherCloser>;

gcry_error_t open_salsa20(const unsigned char (&key)[32], const unsigned char (&iv)[8], std::vector<unsigned char> &data)
{
    gcry_cipher_hd_t handle = nullptr;
    gcry_error_t err = gcry_cipher_open(&handle, GCRY_CIPHER_SALSA20, GCRY_CIPHER_MODE_STREAM, 0);
    if (err)
    {
        return err;
    }
    gcry_cipher_setkey(handle, key, sizeof key);
    gcry_cipher_setiv(handle, iv, sizeof iv);
    err = gcry_cipher_encrypt(handle, data.data(), data.size(), nullptr, 0);
    gcry_cipher_close(handle);
    return err;
}

gcry_error_t open_salsa20r12(const unsigned char (&key)[16], const unsigned char (&iv)[8], std::vector<unsigned char> &data)
{
    gcry_cipher_hd_t handle = nullptr;
    gcry_error_t err = gcry_cipher_open(&handle, GCRY_CIPHER_SALSA20R12, GCRY_CIPHER_MODE_STREAM, GCRY_CIPHER_SECURE);
    if (err)
    {
        return err;
    }
    gcry_cipher_setkey(handle, key, 16);
    gcry_cipher_setiv(handle, iv, 8);
    err = gcry_cipher_decrypt(handle, data.data(), data.size(), nullptr, 0);
    gcry_cipher_close(handle);
    return err;
}

gcry_error_t open_salsa20_by_name(const std::vector<unsigned char> &key, std::vector<unsigned char> &data)
{
    int algo = gcry_cipher_map_name("SALSA20");
    gcry_cipher_hd_t handle = nullptr;
    gcry_error_t err = gcry_cipher_open(&handle, algo, GCRY_CIPHER_MODE_STREAM, 0);
    if (err)
    {
        return err;
    }
    gcry_cipher_setkey(handle, key.data(), key.size());
    err = gcry_cipher_encrypt(handle, data.data(), data.size(), nullptr, 0);
    gcry_cipher_close(handle);
    return err;
}

gcry_error_t open_salsa20r12_by_name(const std::vector<unsigned char> &key, std::vector<unsigned char> &data)
{
    gcry_cipher_hd_t handle = nullptr;
    gcry_error_t err = gcry_cipher_open(&handle, gcry_cipher_map_name("salsa20r12"), GCRY_CIPHER_MODE_STREAM, 0);
    if (err)
    {
        return err;
    }
    gcry_cipher_setkey(handle, key.data(), key.size());
    err = gcry_cipher_encrypt(handle, data.data(), data.size(), nullptr, 0);
    gcry_cipher_close(handle);
    return err;
}

CipherHandle make_stream(const std::vector<unsigned char> &key, const unsigned char (&iv)[8])
{
    gcry_cipher_hd_t raw = nullptr;
    if (gcry_cipher_open(&raw, kStreamAlgo, GCRY_CIPHER_MODE_STREAM, 0))
    {
        return CipherHandle{};
    }
    CipherHandle handle(raw);
    gcry_cipher_setkey(handle.get(), key.data(), key.size());
    gcry_cipher_setiv(handle.get(), iv, sizeof iv);
    return handle;
}
