// Crypto++ ARC4 WITHOUT CRYPTOPP_ENABLE_NAMESPACE_WEAK (older code). arc4.h then does `using namespace Weak1;` at
// CryptoPP scope and emits a #warning, so the class is reachable as plain CryptoPP::ARC4 / CryptoPP::MARC4, and, with
// `using namespace CryptoPP;`, as bare ARC4. Debian/Ubuntu also install the headers as <crypto++/arc4.h>.
//
// Expected EncryptionAlgorithm usages:
//   RC4 | legacy_qualified             | CryptoPP::ARC4                       | KeyLength=128 (16-byte key)
//   RC4 | legacy_unqualified           | ARC4 (via using namespace CryptoPP)  | KeyLength=runtime
//   RC4 | legacy_marc4                 | CryptoPP::MARC4::Encryption          | Variant=MARC4 (drop-256)
//   RC4 | Session::cipher_ member      | CryptoPP::ARC4 data member           | KeyLength=runtime
// Expected NOT detected:
//   (none)

#include <cryptopp/arc4.h>

#include <string>

void legacy_qualified(const CryptoPP::byte (&key)[16], CryptoPP::byte *data, size_t len)
{
    CryptoPP::ARC4 cipher(key, sizeof(key));
    cipher.ProcessData(data, data, len);
}

using namespace CryptoPP;

void legacy_unqualified(const byte *key, size_t key_len, byte *data, size_t len)
{
    ARC4 cipher(key, key_len);
    cipher.ProcessData(data, data, len);
}

void legacy_marc4(const byte *key, size_t key_len, byte *data, size_t len)
{
    MARC4::Encryption cipher(key, key_len);
    cipher.ProcessData(data, data, len);
}

class Session
{
public:
    Session(const byte *key, size_t key_len)
        : cipher_(key, key_len)
    {
    }

    void obfuscate(std::string &buffer)
    {
        auto *bytes = reinterpret_cast<byte *>(buffer.data());
        cipher_.ProcessData(bytes, bytes, buffer.size());
    }

private:
    CryptoPP::ARC4 cipher_;
};
