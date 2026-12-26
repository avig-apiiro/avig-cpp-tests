// False-positive traps for Qt MD5 detection.
//
// Expected EncryptionAlgorithm usages:
//   (none with label MD5)
// Expected NOT detected:
//   QCryptographicHash::Md4                         | MD4, adjacent enumerator (value 0)
//   QCryptographicHash::Sha1 / Sha256               | other hashes
//   QCryptographicHash::hashLength(QCryptographicHash::Md5)      | size query, no hashing
//   QCryptographicHash::supportsAlgorithm(QCryptographicHash::Md5) | capability query, no hashing
//   QUuid::createUuidV3(ns, name)                   | name-based UUID v3 (MD5 internally); not counted in any other LIM language
//   QNetworkRequest raw header "Content-MD5"        | HTTP header name
//   md5Column / "md5" settings key                  | identifiers/strings containing "md5"

#include <QtCore/QByteArray>
#include <QtCore/QCryptographicHash>
#include <QtCore/QSettings>
#include <QtCore/QUuid>
#include <QtNetwork/QNetworkRequest>

QByteArray md4_digest(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::Md4);
}

QByteArray sha1_digest(const QByteArray &data)
{
    QCryptographicHash hasher(QCryptographicHash::Sha1);
    hasher.addData(data);
    return hasher.result();
}

QByteArray sha256_digest(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::Sha256);
}

int md5_length()
{
    return QCryptographicHash::hashLength(QCryptographicHash::Md5);
}

bool md5_available()
{
    return QCryptographicHash::supportsAlgorithm(QCryptographicHash::Md5);
}

QUuid stable_id(const QString &name)
{
    return QUuid::createUuidV3(QUuid(), name);
}

void tag_request(QNetworkRequest &request, const QByteArray &checksum)
{
    request.setRawHeader("Content-MD5", checksum);
}

QString md5Column(const QSettings &settings)
{
    return settings.value("md5").toString();
}
