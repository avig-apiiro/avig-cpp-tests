// False-positive traps for Qt SHA-512 detection.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA-512)
// Expected NOT detected:
//   QCryptographicHash::Sha384                       | SHA-384, adjacent enumerator (value 5)
//   QCryptographicHash::Sha3_512 / RealSha3_512      | SHA3-512 (value 14): a regex like `Sha\w*512` or `Sha.?512` would match it
//   QCryptographicHash::Keccak_512                   | Keccak-512 (value 10); also what Sha3_512 means under QT_SHA3_KECCAK_COMPAT
//   QCryptographicHash::Blake2b_512                  | BLAKE2b-512 (Qt 6.0+, value 18)
//   QCryptographicHash::hashLength(QCryptographicHash::Sha512)      | size query, no hashing
//   QCryptographicHash::supportsAlgorithm(QCryptographicHash::Sha512) | capability query, no hashing (Qt 6.5+)
//   QSslCertificate::digest() with no argument       | defaults to Md5 (MD5 label, not SHA-512)
//   "sha512-" Subresource-Integrity prefix / sha512Column settings key | strings/identifiers containing "sha512"

#include <QtCore/QByteArray>
#include <QtCore/QCryptographicHash>
#include <QtCore/QSettings>
#include <QtNetwork/QSslCertificate>

QByteArray sha384_digest(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::Sha384);
}

QByteArray sha3_512_digest(const QByteArray &data)
{
    QCryptographicHash hasher(QCryptographicHash::Sha3_512);
    hasher.addData(data);
    return hasher.result();
}

QByteArray real_sha3_512_digest(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::RealSha3_512);
}

QByteArray keccak_512_digest(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::Keccak_512);
}

#if QT_VERSION >= QT_VERSION_CHECK(6, 0, 0)
QByteArray blake2b_512_digest(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::Blake2b_512);
}
#endif

int sha512_length()
{
    return QCryptographicHash::hashLength(QCryptographicHash::Sha512);
}

#if QT_VERSION >= QT_VERSION_CHECK(6, 5, 0)
bool sha512_available()
{
    return QCryptographicHash::supportsAlgorithm(QCryptographicHash::Sha512);
}
#endif

QByteArray default_fingerprint(const QSslCertificate &certificate)
{
    return certificate.digest();
}

QString sha512Column(const QSettings &settings)
{
    return settings.value("sha512").toString();
}

QByteArray integrity_prefix()
{
    return QByteArrayLiteral("sha512-");
}
