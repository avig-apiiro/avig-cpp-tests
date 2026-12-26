// False-positive traps for standalone/vendored MD5 detection (no MD5 header included here).
//
// Expected EncryptionAlgorithm usages:
//   (none with label MD5)
// Expected NOT detected:
//   MD4Init / MD4Update / MD4Final          | RFC 1320 MD4 (same shape, different algorithm)
//   MD2Init / MD2Update / MD2Final          | RFC 1319 MD2
//   compute_md5_column / FileEntry::md5     | user identifiers that contain "md5"
//   md5 (user function, not from md5.h)     | a project helper named md5 that hashes with SHA-256 (name-only rules over-match)
//   "md5" / "Content-MD5" strings           | protocol/config strings
//   boost::uuids::name_generator_md5        | UUID v3 generator (MD5 internally; not counted in other LIM languages)

#include <boost/uuid/name_generator_md5.hpp>
#include <boost/uuid/uuid.hpp>

#include <cstddef>
#include <cstdint>
#include <string>

typedef struct {
    uint32_t state[4];
    uint32_t count[2];
    unsigned char buffer[64];
} MD4_CTX;

extern "C" void MD4Init(MD4_CTX *);
extern "C" void MD4Update(MD4_CTX *, const unsigned char *, unsigned int);
extern "C" void MD4Final(unsigned char[16], MD4_CTX *);

typedef struct {
    unsigned char state[16];
    unsigned char checksum[16];
    unsigned int count;
    unsigned char buffer[16];
} MD2_CTX;

extern "C" void MD2Init(MD2_CTX *);
extern "C" void MD2Update(MD2_CTX *, const unsigned char *, unsigned int);
extern "C" void MD2Final(unsigned char[16], MD2_CTX *);

std::string sha256_hex(const std::string &data);

namespace util {
std::string md5(const std::string &data)
{
    return sha256_hex(data);
}
} // namespace util

struct FileEntry {
    std::string path;
    std::string md5;
};

void md4_digest(const std::string &data, unsigned char out[16])
{
    MD4_CTX ctx;
    MD4Init(&ctx);
    MD4Update(&ctx, reinterpret_cast<const unsigned char *>(data.data()), static_cast<unsigned int>(data.size()));
    MD4Final(out, &ctx);
}

void md2_digest(const std::string &data, unsigned char out[16])
{
    MD2_CTX ctx;
    MD2Init(&ctx);
    MD2Update(&ctx, reinterpret_cast<const unsigned char *>(data.data()), static_cast<unsigned int>(data.size()));
    MD2Final(out, &ctx);
}

std::string compute_md5_column(const FileEntry &entry)
{
    return entry.md5.empty() ? util::md5(entry.path) : entry.md5;
}

std::string checksum_header()
{
    return "Content-MD5";
}

boost::uuids::uuid stable_id(const std::string &name)
{
    boost::uuids::name_generator_md5 gen(boost::uuids::ns::url());
    return gen(name);
}
