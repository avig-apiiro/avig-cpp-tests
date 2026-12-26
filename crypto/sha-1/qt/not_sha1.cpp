// False-positive traps for Qt SHA-1 detection.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA-1)
// Expected NOT detected:
//   QCryptographicHash::Sha224 / Sha256 / Sha512    | SHA-2; a regex like ^Sha\d*$ or Sha1\w* over-matches (Sha1 is a prefix of nothing, but Sha\d+ is)
//   QCryptographicHash::Sha3_256 / RealSha3_256 / Keccak_256 | SHA-3 / Keccak
//   QCryptographicHash::Blake2b_160 / Blake2s_160   | 160-bit BLAKE2 (same digest size as SHA-1, different algorithm)
//   QCryptographicHash::Md5                         | MD5
//   QCryptographicHash::hashLength(QCryptographicHash::Sha1)      | size query, no hashing
//   QCryptographicHash::supportsAlgorithm(QCryptographicHash::Sha1) | capability query, no hashing
//   QUuid::createUuidV5(ns, name)                   | name-based UUID v5 (SHA-1 internally); not counted in any other LIM language
//   QSslCertificate::digest() with no argument      | defaults to MD5, not SHA-1
//   commitSha1 / "sha1" settings key / "X-Hub-Signature" header | identifiers/strings containing "sha1"

#include <QtCore/QByteArray>
#include <QtCore/QCryptographicHash>
#include <QtCore/QSettings>
#include <QtCore/QString>
#include <QtCore/QUuid>
#include <QtNetwork/QNetworkRequest>
#include <QtNetwork/QSslCertificate>

QByteArray sha2_family(const QByteArray &data)
{
    QByteArray out = QCryptographicHash::hash(data, QCryptographicHash::Sha224);
    out += QCryptographicHash::hash(data, QCryptographicHash::Sha256);
    out += QCryptographicHash::hash(data, QCryptographicHash::Sha512);
    return out;
}

QByteArray sha3_family(const QByteArray &data)
{
    QByteArray out = QCryptographicHash::hash(data, QCryptographicHash::Sha3_256);
    out += QCryptographicHash::hash(data, QCryptographicHash::RealSha3_256);
    out += QCryptographicHash::hash(data, QCryptographicHash::Keccak_256);
    return out;
}

#if QT_VERSION >= QT_VERSION_CHECK(6, 0, 0)
QByteArray blake2_160(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::Blake2b_160);
}
#endif

QByteArray md5_checksum(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::Md5);
}

int sha1_size()
{
    return QCryptographicHash::hashLength(QCryptographicHash::Sha1);
}

#if QT_VERSION >= QT_VERSION_CHECK(5, 15, 0)
bool sha1_available()
{
    return QCryptographicHash::supportsAlgorithm(QCryptographicHash::Sha1);
}
#endif

QUuid stable_id(const QUuid &ns, const QByteArray &name)
{
    return QUuid::createUuidV5(ns, name);
}

QByteArray default_certificate_digest(const QSslCertificate &cert)
{
    return cert.digest();
}

QString commit_sha1(QSettings &settings)
{
    const QString commitSha1 = settings.value(QStringLiteral("sha1")).toString();
    return commitSha1.left(7);
}

QByteArray signature_header(const QNetworkRequest &request)
{
    return request.rawHeader("X-Hub-Signature");
}
