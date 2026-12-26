// False-positive traps for standalone/vendored and Boost SHA-1 detection (no vendored sha1 header included here).
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA-1)
// Expected NOT detected:
//   boost::uuids::name_generator_sha1        | UUID v5 (SHA-1 internally; also `name_generator`, an alias for it); not counted
//                                            | in other LIM languages (Java/Python UUID helpers are not in any config)
//   boost::uuids::string_generator           | UUID string parser
//   SHA0Init                                 | SHA-0 (FIPS 180, withdrawn) - same shape, different algorithm
//   GitObjectId / git_oid-like structs, `sha1` fields, parse_sha1_hex() | git object ids: hex identifiers, no hashing
//   "sha1" / "X-Hub-Signature" strings       | protocol/config strings
//   sha1 (user function, not from sha1.h)    | a project helper named sha1 that is not SHA-1 (name-only rules over-match)

#include <boost/uuid/name_generator_sha1.hpp>
#include <boost/uuid/string_generator.hpp>
#include <boost/uuid/uuid.hpp>

#include <cstdint>
#include <cstring>
#include <functional>
#include <string>

boost::uuids::uuid stable_id_v5(const std::string &name)
{
    boost::uuids::string_generator parse;
    const boost::uuids::uuid ns = parse("6ba7b810-9dad-11d1-80b4-00c04fd430c8");
    boost::uuids::name_generator_sha1 gen(ns);
    return gen(name);
}

struct Sha0Ctx {
    uint32_t state[5];
};

void SHA0Init(Sha0Ctx *ctx)
{
    std::memset(ctx, 0, sizeof(*ctx));
}

struct GitObjectId {
    unsigned char id[20];
};

struct Commit {
    std::string sha1;
    GitObjectId tree;
};

bool parse_sha1_hex(const std::string &hex, GitObjectId &out)
{
    if (hex.size() != 40) {
        return false;
    }
    for (std::size_t i = 0; i < 20; ++i) {
        out.id[i] = static_cast<unsigned char>(std::stoi(hex.substr(i * 2, 2), nullptr, 16));
    }
    return true;
}

std::string short_commit(const Commit &commit)
{
    return commit.sha1.substr(0, 7);
}

namespace util {
std::string sha1(const std::string &data)
{
    // Project helper that is not SHA-1 at all (misleading name kept for compatibility).
    return std::to_string(std::hash<std::string>{}(data));
}
} // namespace util

const char *signature_header()
{
    return "X-Hub-Signature";
}
