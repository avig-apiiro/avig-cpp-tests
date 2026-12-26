// False-positive traps for Qt SHA-384 detection.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA-384)
// Expected NOT detected:
//   QCryptographicHash::Sha512                       | SHA-512, adjacent enumerator (value 6)
//   QCryptographicHash::Sha3_384 / RealSha3_384      | SHA3-384 (value 13): a regex like `Sha\w*384` or `Sha.?384` would match it
//   QCryptographicHash::Keccak_384                   | Keccak-384 (value 9); also what Sha3_384 means under QT_SHA3_KECCAK_COMPAT
//   QCryptographicHash::Blake2b_384                  | BLAKE2b-384 (Qt 6.0+)
//   QCryptographicHash::hashLength(QCryptographicHash::Sha384)      | size query, no hashing
//   QCryptographicHash::supportsAlgorithm(QCryptographicHash::Sha384) | capability query, no hashing
//   QSslCertificate::digest() with no argument       | defaults to Md5 (MD5 label, not SHA-384)
//   "sha384-" Subresource-Integrity prefix / sha384Column settings key | strings/identifiers containing "sha384"

#include <QtCore/QByteArray>
#include <QtCore/QCryptographicHash>
#include <QtCore/QSettings>
#include <QtNetwork/QSslCertificate>

QByteArray sha512_digest(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::Sha512);
}

QByteArray sha3_384_digest(const QByteArray &data)
{
    QCryptographicHash hasher(QCryptographicHash::Sha3_384);
    hasher.addData(data);
    return hasher.result();
}

QByteArray real_sha3_384_digest(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::RealSha3_384);
}

QByteArray keccak_384_digest(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::Keccak_384);
}

QByteArray blake2b_384_digest(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::Blake2b_384);
}

int sha384_length()
{
    return QCryptographicHash::hashLength(QCryptographicHash::Sha384);
}

bool sha384_available()
{
    return QCryptographicHash::supportsAlgorithm(QCryptographicHash::Sha384);
}

QByteArray default_fingerprint(const QSslCertificate &certificate)
{
    return certificate.digest();
}

QString sha384Column(const QSettings &settings)
{
    return settings.value("sha384").toString();
}

QByteArray integrity_prefix()
{
    return QByteArrayLiteral("sha384-");
}
