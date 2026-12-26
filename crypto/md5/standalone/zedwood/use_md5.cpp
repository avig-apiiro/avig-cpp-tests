// Frank Thilo / zedwood C++ MD5 class. The algorithm is named only by the class name `MD5` (global namespace) and the
// free function `md5`. Both names are generic: user code often has its own `md5()` helper or an `MD5` struct, so a
// rule should require the include ("md5.h" -> Import "md5") or the hexdigest()/finalize() member shape.
//
// Expected EncryptionAlgorithm usages:
//   MD5 | md5_hex_free_function         | md5(str) (free function from md5.h)           | CryptoFunction=digest
//   MD5 | md5_hex_temporary             | MD5(str).hexdigest()                          | CryptoFunction=digest
//   MD5 | md5_incremental               | MD5 local + update / finalize / hexdigest     | CryptoFunction=digest
//   MD5 | md5_auto_heap                 | auto h = std::make_unique<MD5>()              | CryptoFunction=digest
// Expected NOT detected:
//   (nothing else in this file)

#include "md5.h"

#include <memory>
#include <string>
#include <vector>

std::string md5_hex_free_function(const std::string &data)
{
    return md5(data);
}

std::string md5_hex_temporary(const std::string &data)
{
    return MD5(data).hexdigest();
}

std::string md5_incremental(const std::vector<std::string> &parts)
{
    MD5 hasher;
    for (const auto &part : parts) {
        hasher.update(part.data(), static_cast<MD5::size_type>(part.size()));
    }
    hasher.finalize();
    return hasher.hexdigest();
}

std::string md5_auto_heap(const std::string &data)
{
    auto hasher = std::make_unique<MD5>();
    hasher->update(data.data(), static_cast<MD5::size_type>(data.size()));
    return hasher->finalize().hexdigest();
}
