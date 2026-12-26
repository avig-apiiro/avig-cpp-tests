// OpenSSL low-level RC4 API (openssl/rc4.h). Deprecated in 3.0 (OSSL_DEPRECATEDIN_3_0) but still shipped and still the
// most common RC4 shape in old C++ code. The algorithm is named by the symbols themselves: the RC4_KEY type,
// RC4_set_key and the RC4() function. The key length is the runtime `len` argument of RC4_set_key (bytes).
//
// Expected EncryptionAlgorithm usages:
//   RC4 | Rc4Stream::Rc4Stream         | RC4_set_key                      | KeyLength=128 (16-byte key, from the array size)
//   RC4 | Rc4Stream::process           | RC4                              |
//   RC4 | one_shot_rc4                 | RC4_set_key + RC4                | KeyLength=runtime (key.size())
//   RC4 | heap_rc4_key                 | RC4_KEY (std::make_unique<RC4_KEY>) + RC4_set_key | KeyLength=40 (5-byte key)
// Expected NOT detected:
//   RC4_options                      | returns an implementation description string, not a use (harmless if an include-level rule fires)
//   RC4_INT                          | config macro (word type), not a use

#include <openssl/rc4.h>

#include <array>
#include <cstddef>
#include <memory>
#include <string>
#include <vector>

class Rc4Stream
{
public:
    explicit Rc4Stream(const std::array<unsigned char, 16> &key)
    {
        RC4_set_key(&key_, static_cast<int>(key.size()), key.data());
    }

    void process(const unsigned char *in, unsigned char *out, std::size_t len)
    {
        RC4(&key_, len, in, out);
    }

private:
    RC4_KEY key_{};
};

std::vector<unsigned char> one_shot_rc4(const std::vector<unsigned char> &key, const std::vector<unsigned char> &in)
{
    RC4_KEY schedule;
    std::vector<unsigned char> out(in.size());
    RC4_set_key(&schedule, static_cast<int>(key.size()), key.data());
    RC4(&schedule, in.size(), in.data(), out.data());
    return out;
}

std::unique_ptr<RC4_KEY> heap_rc4_key(const unsigned char (&key)[5])
{
    auto schedule = std::make_unique<RC4_KEY>();
    RC4_set_key(schedule.get(), 5, key);
    return schedule;
}

std::string rc4_build_info()
{
    RC4_INT word = 0;
    return std::string(RC4_options()) + std::to_string(sizeof(word));
}
