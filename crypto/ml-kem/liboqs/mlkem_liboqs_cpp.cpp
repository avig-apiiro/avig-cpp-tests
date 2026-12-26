// liboqs-cpp 0.12.0 (open-quantum-safe/liboqs-cpp, header-only wrapper over liboqs). Include is "oqs_cpp.hpp"
// (LIM import "oqs_cpp"). Class oqs::KeyEncapsulation takes the liboqs algorithm name as a std::string, the same names
// as OQS_KEM_new (and the Python oqs.KeyEncapsulation that Python.LiboqsKeyEncapsulation.json matches):
// "ML-KEM-512|768|1024", "Kyber512|768|1024". The wrapper puts the C API in namespace oqs::C, so a file that includes
// oqs_cpp.hpp must NOT also include <oqs/oqs.h> first (the include guard then leaves oqs::C empty).
// Expected EncryptionAlgorithm usages:
//   ML-KEM | client_server        | oqs::KeyEncapsulation ctor arg 1 "ML-KEM-768"  | ParameterSet=ML-KEM-768
//   ML-KEM | client_server        | generate_keypair (on the "ML-KEM-768" object)   | ParameterSet=ML-KEM-768 CryptoFunction=keygen
//   ML-KEM | client_server        | encap_secret                                   | ParameterSet=ML-KEM-768 CryptoFunction=encapsulate
//   ML-KEM | client_server        | decap_secret                                   | ParameterSet=ML-KEM-768 CryptoFunction=decapsulate
//   ML-KEM | restore_from_secret  | oqs::KeyEncapsulation ctor arg 1 "ML-KEM-1024" (2-arg ctor with secret key) | ParameterSet=ML-KEM-1024
//   ML-KEM | heap_kem             | std::make_unique<oqs::KeyEncapsulation> arg 1 "ML-KEM-512" | ParameterSet=ML-KEM-512
//   ML-KEM | kyber_kem            | oqs::KeyEncapsulation ctor arg 1 "Kyber1024"   | ParameterSet=ML-KEM-1024 (pre-standard Kyber)
//   ML-KEM | kDefaultKem          | oqs::KeyEncapsulation ctor arg 1 kDefaultKem (const std::string "ML-KEM-768") | ParameterSet=ML-KEM-768 (constant resolution)
//   ML-KEM | probe                | oqs::KEMs::is_KEM_enabled arg 1 "ML-KEM-768"   | ParameterSet=ML-KEM-768 (capability probe; optional)
// Expected NOT detected:
//   oqs::KeyEncapsulation ctor with alg from oqs::KEMs::get_enabled_KEMs() | runtime name, not resolvable
//   generate_keypair / encap_secret / decap_secret on a KEM whose name is not ML-KEM/Kyber | generic methods

#include "oqs_cpp.hpp"

#include <memory>
#include <string>
#include <utility>

namespace
{
const std::string kDefaultKem = "ML-KEM-768";
}

bool client_server()
{
    oqs::KeyEncapsulation client{"ML-KEM-768"};
    oqs::bytes clientPublic = client.generate_keypair();

    oqs::KeyEncapsulation server{"ML-KEM-768"};
    auto [ciphertext, serverSecret] = server.encap_secret(clientPublic);

    oqs::bytes clientSecret = client.decap_secret(ciphertext);
    return clientSecret == serverSecret;
}

oqs::bytes restore_from_secret(const oqs::bytes& storedSecretKey, const oqs::bytes& ciphertext)
{
    oqs::KeyEncapsulation kem("ML-KEM-1024", storedSecretKey);
    return kem.decap_secret(ciphertext);
}

std::unique_ptr<oqs::KeyEncapsulation> heap_kem()
{
    auto kem = std::make_unique<oqs::KeyEncapsulation>("ML-KEM-512");
    kem->generate_keypair();
    return kem;
}

std::pair<oqs::bytes, oqs::bytes> kyber_kem(const oqs::bytes& peerPublic)
{
    oqs::KeyEncapsulation kem("Kyber1024");
    return kem.encap_secret(peerPublic);
}

oqs::bytes default_kem_keygen()
{
    oqs::KeyEncapsulation kem(kDefaultKem);
    return kem.generate_keypair();
}

bool probe()
{
    return oqs::KEMs::is_KEM_enabled("ML-KEM-768");
}

oqs::bytes any_enabled_kem()
{
    const auto& enabled = oqs::KEMs::get_enabled_KEMs();
    if (enabled.empty())
    {
        return {};
    }
    oqs::KeyEncapsulation kem(enabled.front());
    return kem.generate_keypair();
}
