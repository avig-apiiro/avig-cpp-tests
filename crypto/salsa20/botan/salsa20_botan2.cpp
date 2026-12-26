// Botan 2.x. botan/salsa20.h is a public header with class Botan::Salsa20 (default constructor only, 20 rounds,
// 16- or 32-byte key, 8- or 24-byte IV; 24 bytes = XSalsa20). The factory also accepts "Salsa20": Botan 2 compares
// AlgorithmSpec::algo_name() == "Salsa20", so a spec like "Salsa20(12)" still yields 20-round Salsa20.
//
// Expected EncryptionAlgorithm usages:
//   Salsa20 | direct_object            | Botan::Salsa20 (local object)                     | KeyLength=256 (32-byte key)
//   Salsa20 | heap_object              | std::make_unique<Botan::Salsa20>()                | KeyLength=128 (16-byte key)
//   Salsa20 | raw_new_xsalsa           | new Botan::Salsa20 + 24-byte set_iv               | KeyLength=256 Variant=XSalsa20 (runtime only)
//   Salsa20 | LegacyStream member      | Botan::Salsa20 data member                        | KeyLength=runtime
//   Salsa20 | botan2_factory           | Botan::StreamCipher::create("Salsa20")            | KeyLength=runtime
// Expected NOT detected:
//   Botan::Salsa20::salsa_core / Botan::Salsa20::hsalsa20 (in not_salsa20.cpp) | public static core helpers, not encryption

#include <botan/salsa20.h>
#include <botan/stream_cipher.h>

#include <memory>
#include <vector>

std::vector<uint8_t> direct_object(const uint8_t key[32], const uint8_t iv[8], std::vector<uint8_t> data)
{
    Botan::Salsa20 salsa;
    salsa.set_key(key, 32);
    salsa.set_iv(iv, 8);
    salsa.cipher1(data.data(), data.size());
    return data;
}

std::vector<uint8_t> heap_object(const uint8_t key[16], const uint8_t iv[8], std::vector<uint8_t> data)
{
    auto salsa = std::make_unique<Botan::Salsa20>();
    salsa->set_key(key, 16);
    salsa->set_iv(iv, 8);
    salsa->cipher1(data.data(), data.size());
    return data;
}

std::vector<uint8_t> raw_new_xsalsa(const uint8_t key[32], const uint8_t nonce[24], std::vector<uint8_t> data)
{
    std::unique_ptr<Botan::StreamCipher> xsalsa(new Botan::Salsa20);
    xsalsa->set_key(key, 32);
    xsalsa->set_iv(nonce, 24);
    xsalsa->cipher1(data.data(), data.size());
    return data;
}

class LegacyStream
{
public:
    explicit LegacyStream(const std::vector<uint8_t> &key)
    {
        cipher_.set_key(key.data(), key.size());
    }

    void apply(std::vector<uint8_t> &buffer, const uint8_t iv[8])
    {
        cipher_.set_iv(iv, 8);
        cipher_.cipher1(buffer.data(), buffer.size());
    }

private:
    Botan::Salsa20 cipher_;
};

std::unique_ptr<Botan::StreamCipher> botan2_factory()
{
    return Botan::StreamCipher::create("Salsa20");
}
