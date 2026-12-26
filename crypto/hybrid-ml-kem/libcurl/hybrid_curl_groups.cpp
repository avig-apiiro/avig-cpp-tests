// libcurl (7.73+): CURLOPT_SSL_EC_CURVES passes a colon-separated group list straight to the TLS backend
// (SSL_CTX_set1_groups_list for OpenSSL/BoringSSL/AWS-LC/wolfSSL builds). Same group names and case rules as the
// backend. This is the common way C++ HTTP clients turn on hybrid key exchange. Header: curl/curl.
// Expected EncryptionAlgorithm usages:
//   Hybrid-ML-KEM | easy_hybrid_groups   | curl_easy_setopt arg 2 CURLOPT_SSL_EC_CURVES arg 3 "X25519MLKEM768:X25519"     | ParameterSet=ML-KEM-768
//   Hybrid-ML-KEM | easy_cnsa_groups     | curl_easy_setopt arg 2 CURLOPT_SSL_EC_CURVES arg 3 kGroups ("SecP384r1MLKEM1024") | ParameterSet=ML-KEM-1024
//   Hybrid-ML-KEM | unique_ptr_handle    | curl_easy_setopt on std::unique_ptr<CURL> .get(), "SecP256r1MLKEM768:P-256"     | ParameterSet=ML-KEM-768
// Expected NOT detected:
//   curl_easy_setopt CURLOPT_SSL_EC_CURVES "X25519:P-256"   | classical groups
//   curl_easy_setopt CURLOPT_URL "https://.../X25519MLKEM768" | name in an unrelated option value

#include <curl/curl.h>

#include <memory>

namespace
{
constexpr const char* kGroups = "SecP384r1MLKEM1024";
}

CURLcode easy_hybrid_groups(CURL* curl)
{
    return curl_easy_setopt(curl, CURLOPT_SSL_EC_CURVES, "X25519MLKEM768:X25519");
}

CURLcode easy_cnsa_groups(CURL* curl)
{
    return curl_easy_setopt(curl, CURLOPT_SSL_EC_CURVES, kGroups);
}

std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> unique_ptr_handle()
{
    std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> curl(curl_easy_init(), &curl_easy_cleanup);
    if (curl)
    {
        curl_easy_setopt(curl.get(), CURLOPT_SSL_EC_CURVES, "SecP256r1MLKEM768:P-256");
    }
    return curl;
}

CURLcode classical_groups(CURL* curl)
{
    return curl_easy_setopt(curl, CURLOPT_SSL_EC_CURVES, "X25519:P-256");
}

CURLcode unrelated_option(CURL* curl)
{
    return curl_easy_setopt(curl, CURLOPT_URL, "https://example.test/kex/X25519MLKEM768");
}
