// libgcrypt 1.12.2 (local Homebrew) SHA-512/256. Named by the enum GCRY_MD_SHA512_256 (= 327, `enum gcry_md_algos`,
// since 1.9.0) for digests / HMAC via GCRY_MD_FLAG_HMAC / PBKDF2, and GCRY_MAC_HMAC_SHA512_256 (= 129,
// `enum gcry_mac_algos`, 1.9.0) for the MAC API and as the HKDF sub-algorithm (GCRY_KDF_HKDF, 1.11.0+). String lookup gcry_md_map_name accepts
// "SHA512_256" case-insensitively (strcasecmp) and the OID "2.16.840.1.101.3.4.2.6" / "oid.2.16.840.1.101.3.4.2.6";
// it rejects "SHA512-256", "SHA-512/256", "SHA2-512/256" (verified at runtime). gcry_mac_map_name: "HMAC_SHA512_256".
// Runtime-checked: digest of "abc" = 53048e26...07e7af23 (= OpenSSL EVP_sha512_256), HMAC equals OpenSSL's
// HMAC(EVP_sha512_256()), PBKDF2 equals PKCS5_PBKDF2_HMAC with EVP_sha512_256().
//
// Expected EncryptionAlgorithm usages:
//   SHA-512/256 | sha512_256_oneshot        | GCRY_MD_SHA512_256 (arg 0 of gcry_md_hash_buffer)         | CryptoFunction=digest
//   SHA-512/256 | sha512_256_streaming      | GCRY_MD_SHA512_256 (arg 1 of gcry_md_open, flags 0)       | CryptoFunction=digest
//   SHA-512/256 | sha512_256_by_name        | gcry_md_map_name("SHA512_256")                            | CryptoFunction=digest
//   SHA-512/256 | hmac_sha512_256_md_flag   | GCRY_MD_SHA512_256 (arg 1 of gcry_md_open, GCRY_MD_FLAG_HMAC) | CryptoFunction=mac
//   SHA-512/256 | hmac_sha512_256_mac_api   | GCRY_MAC_HMAC_SHA512_256 (arg 1 of gcry_mac_open)         | CryptoFunction=mac
//   SHA-512/256 | pbkdf2_sha512_256         | GCRY_MD_SHA512_256 (arg 3 = subalgo of gcry_kdf_derive)   | CryptoFunction unset (KDF)
//   SHA-512/256 | hkdf_sha512_256           | GCRY_MAC_HMAC_SHA512_256 (arg 2 = subalgo of gcry_kdf_open) | CryptoFunction unset (KDF)
//   SHA-512/256 | kDigestAlgo (constexpr)   | GCRY_MD_SHA512_256 (constant later passed to gcry_md_hash_buffer) | CryptoFunction=digest
// Expected NOT detected:
//   gcry_md_write / gcry_md_read / gcry_md_close / gcry_mac_write / gcry_mac_read | generic plumbing
//   GCRY_KDF_PBKDF2 / GCRY_KDF_HKDF | the KDF, not the hash

#include <gcrypt.h>

#include <memory>
#include <string>
#include <vector>

namespace {

constexpr int kDigestAlgo = GCRY_MD_SHA512_256;

}

std::vector<unsigned char> sha512_256_oneshot(const std::string &data)
{
    std::vector<unsigned char> out(gcry_md_get_algo_dlen(kDigestAlgo));
    gcry_md_hash_buffer(GCRY_MD_SHA512_256, out.data(), data.data(), data.size());
    return out;
}

std::vector<unsigned char> sha512_256_streaming(const std::vector<std::string> &chunks)
{
    gcry_md_hd_t hd = nullptr;
    gcry_md_open(&hd, GCRY_MD_SHA512_256, 0);
    for (const auto &chunk : chunks) {
        gcry_md_write(hd, chunk.data(), chunk.size());
    }
    const unsigned char *digest = gcry_md_read(hd, 0);
    std::vector<unsigned char> out(digest, digest + 32);
    gcry_md_close(hd);
    return out;
}

std::vector<unsigned char> sha512_256_by_name(const std::string &data)
{
    int algo = gcry_md_map_name("SHA512_256");
    std::vector<unsigned char> out(32);
    gcry_md_hash_buffer(algo, out.data(), data.data(), data.size());
    return out;
}

std::vector<unsigned char> sha512_256_from_constant(const std::string &data)
{
    std::vector<unsigned char> out(32);
    gcry_md_hash_buffer(kDigestAlgo, out.data(), data.data(), data.size());
    return out;
}

std::vector<unsigned char> hmac_sha512_256_md_flag(const std::vector<unsigned char> &key, const std::string &msg)
{
    gcry_md_hd_t hd = nullptr;
    gcry_md_open(&hd, GCRY_MD_SHA512_256, GCRY_MD_FLAG_HMAC);
    gcry_md_setkey(hd, key.data(), key.size());
    gcry_md_write(hd, msg.data(), msg.size());
    const unsigned char *mac = gcry_md_read(hd, 0);
    std::vector<unsigned char> out(mac, mac + 32);
    gcry_md_close(hd);
    return out;
}

std::vector<unsigned char> hmac_sha512_256_mac_api(const std::vector<unsigned char> &key, const std::string &msg)
{
    gcry_mac_hd_t hd = nullptr;
    gcry_mac_open(&hd, GCRY_MAC_HMAC_SHA512_256, 0, nullptr);
    gcry_mac_setkey(hd, key.data(), key.size());
    gcry_mac_write(hd, msg.data(), msg.size());
    std::vector<unsigned char> out(32);
    size_t len = out.size();
    gcry_mac_read(hd, out.data(), &len);
    gcry_mac_close(hd);
    return out;
}

std::vector<unsigned char> pbkdf2_sha512_256(const std::string &password, const std::vector<unsigned char> &salt)
{
    std::vector<unsigned char> out(32);
    gcry_kdf_derive(password.data(), password.size(), GCRY_KDF_PBKDF2, GCRY_MD_SHA512_256, salt.data(), salt.size(),
                    600000, out.size(), out.data());
    return out;
}

std::vector<unsigned char> hkdf_sha512_256(const std::vector<unsigned char> &ikm, const std::vector<unsigned char> &salt,
                                           const std::string &info)
{
    gcry_kdf_hd_t hd = nullptr;
    const unsigned long params[] = {32};
    gcry_kdf_open(&hd, GCRY_KDF_HKDF, GCRY_MAC_HMAC_SHA512_256, params, 1, ikm.data(), ikm.size(), salt.data(),
                  salt.size(), nullptr, 0, info.data(), info.size());
    gcry_kdf_compute(hd, nullptr);
    std::vector<unsigned char> out(32);
    gcry_kdf_final(hd, out.size(), out.data());
    gcry_kdf_close(hd);
    return out;
}
