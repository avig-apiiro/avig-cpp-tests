// Qt false-positive traps for SHA-256. Every enumerator below sits next to Sha256 in QCryptographicHash::Algorithm or
// contains "256", but is a different algorithm or is not a hashing call.
//
// Expected EncryptionAlgorithm usages:
//   SHA-224    | sha224_hash             | QCryptographicHash::Sha224          | -
//   SHA3-256   | sha3_256_hash           | QCryptographicHash::Sha3_256 (Keccak_256 when QT_SHA3_KECCAK_COMPAT is defined) | -
//   SHA3-256   | real_sha3_256_hash      | QCryptographicHash::RealSha3_256    | -
//   MD5        | default_certificate_digest | QSslCertificate::digest() (default argument is Md5) | -
// Expected NOT detected (as SHA-256):
//   QCryptographicHash::Sha224 / Sha512 / Sha3_256 / RealSha3_256 | other SHA family members
//   QCryptographicHash::Keccak_256          | Keccak-256 (pre-standard SHA-3), not SHA-256
//   QCryptographicHash::Blake2s_256 / Blake2b_256 | BLAKE2, contains "256" only
//   QCryptographicHash::hashLength(QCryptographicHash::Sha256) | size query, no hashing
//   QCryptographicHash::supportsAlgorithm(QCryptographicHash::Sha256) | capability query, no hashing
//   hasher.algorithm() == QCryptographicHash::Sha256 | comparison, not a use
//   QSslCertificate::digest()               | defaults to MD5, not SHA-256
//   QStringLiteral("sha256") / ".sha256" file suffix | strings, not API uses

#include <QtCore/QByteArray>
#include <QtCore/QCryptographicHash>
#include <QtCore/QString>
#include <QtNetwork/QSslCertificate>

QByteArray sha224_hash(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::Sha224);
}

QByteArray sha512_hash(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::Sha512);
}

QByteArray sha3_256_hash(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::Sha3_256);
}

QByteArray real_sha3_256_hash(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::RealSha3_256);
}

QByteArray keccak_256_hash(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::Keccak_256);
}

QByteArray blake2s_256_hash(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::Blake2s_256);
}

int sha256_length()
{
    return QCryptographicHash::hashLength(QCryptographicHash::Sha256);
}

bool sha256_supported()
{
    return QCryptographicHash::supportsAlgorithm(QCryptographicHash::Sha256);
}

bool is_sha256(const QCryptographicHash &hasher)
{
    return hasher.algorithm() == QCryptographicHash::Sha256;
}

QByteArray default_certificate_digest(const QSslCertificate &cert)
{
    return cert.digest();
}

QString checksum_file_for(const QString &artifact)
{
    return artifact + QStringLiteral(".sha256");
}

QString algorithm_label()
{
    return QStringLiteral("sha256");
}
