// Qt 5.9.2+ / 6.x. SHA3-256 is named by the enumerators QCryptographicHash::Sha3_256 and
// QCryptographicHash::RealSha3_256 (enum QCryptographicHash::Algorithm; RealSha3_256 = 12, Sha3_256 = RealSha3_256),
// passed to the hashing, HMAC, PBKDF2 and certificate-digest APIs below. Includes come in three spellings:
// <QCryptographicHash>, <QtCore/QCryptographicHash>, <qcryptographichash.h>.
// KECCAK TRAP: Qt 5.0 - 5.9.1 computed Keccak-256 (pre-FIPS padding) for Sha3_256. Since 5.9.2, Sha3_256 is FIPS 202
// SHA3-256 unless the project defines QT_SHA3_KECCAK_COMPAT, which makes Sha3_256 an alias of Keccak_256 (see
// not_sha3_256_keccak_compat.cpp). RealSha3_256 is always SHA3-256; Keccak_256 is always Keccak.
//
// Expected EncryptionAlgorithm usages:
//   SHA3-256 | sha3_256_hex_oneshot          | QCryptographicHash::hash(data, QCryptographicHash::Sha3_256) | CryptoFunction=digest
//   SHA3-256 | sha3_256_real_enumerator      | QCryptographicHash::hash(data, QCryptographicHash::RealSha3_256) | CryptoFunction=digest
//   SHA3-256 | sha3_256_streaming            | QCryptographicHash hasher(QCryptographicHash::Sha3_256)       | CryptoFunction=digest
//   SHA3-256 | sha3_256_file                 | QCryptographicHash hasher(QCryptographicHash::RealSha3_256) + addData(QIODevice*) | CryptoFunction=digest
//   SHA3-256 | sha3_256_into_buffer          | QCryptographicHash::hashInto(buf, data, QCryptographicHash::Sha3_256) (Qt 6.8+) | CryptoFunction=digest
//   SHA3-256 | sha3_256_via_alias            | Hash::Sha3_256 (using Hash = QCryptographicHash)              | CryptoFunction=digest
//   SHA3-256 | sha3_256_from_constant (kSha3Algorithm) | constexpr QCryptographicHash::Algorithm = QCryptographicHash::Sha3_256 | CryptoFunction=digest
//   SHA3-256 | sha3_256_heap                 | std::make_unique<QCryptographicHash>(QCryptographicHash::Sha3_256) | CryptoFunction=digest
//   SHA3-256 | Sha3ContentHasher member init | hash_{QCryptographicHash::Sha3_256}                           | CryptoFunction=digest
//   SHA3-256 | certificate_pin_sha3         | QSslCertificate::digest(QCryptographicHash::Sha3_256)         | CryptoFunction=digest
//   SHA3-256 | hmac_sha3_256_oneshot         | QMessageAuthenticationCode::hash(msg, key, QCryptographicHash::Sha3_256) | CryptoFunction=mac
//   SHA3-256 | hmac_sha3_256_streaming       | QMessageAuthenticationCode mac(QCryptographicHash::Sha3_256, key) | CryptoFunction=mac
//   SHA3-256 | pbkdf2_sha3_256               | QPasswordDigestor::deriveKeyPbkdf2(QCryptographicHash::Sha3_256, ...) | CryptoFunction unset (KDF)
// Expected NOT detected:
//   QCryptographicHash::addData / result / reset  | plumbing; the constructor argument decides
//   QByteArray::toHex                             | encoding

#include <QtCore/QByteArray>
#include <QtCore/QCryptographicHash>
#include <QtCore/QFile>
#include <QtCore/QMessageAuthenticationCode>
#include <QtCore/QString>
#include <QtNetwork/QPasswordDigestor>
#include <QtNetwork/QSslCertificate>

#include <array>
#include <memory>

QByteArray sha3_256_hex_oneshot(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::Sha3_256).toHex();
}

QByteArray sha3_256_real_enumerator(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::RealSha3_256);
}

QByteArray sha3_256_streaming(const QList<QByteArray> &chunks)
{
    QCryptographicHash hasher(QCryptographicHash::Sha3_256);
    for (const QByteArray &chunk : chunks) {
        hasher.addData(chunk);
    }
    return hasher.result();
}

QByteArray sha3_256_file(const QString &path)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        return {};
    }
    QCryptographicHash hasher(QCryptographicHash::RealSha3_256);
    hasher.addData(&file);
    return hasher.result().toHex();
}

QByteArrayView sha3_256_into_buffer(QByteArrayView data, std::array<char, 32> &buffer)
{
    return QCryptographicHash::hashInto(buffer, data, QCryptographicHash::Sha3_256);
}

using Hash = QCryptographicHash;

QByteArray sha3_256_via_alias(const QByteArray &data)
{
    Hash hasher(Hash::Sha3_256);
    hasher.addData(data);
    return hasher.result();
}

constexpr QCryptographicHash::Algorithm kSha3Algorithm = QCryptographicHash::Sha3_256;

QByteArray sha3_256_from_constant(const QByteArray &data)
{
    return QCryptographicHash::hash(data, kSha3Algorithm);
}

QByteArray sha3_256_heap(const QByteArray &data)
{
    auto hasher = std::make_unique<QCryptographicHash>(QCryptographicHash::Sha3_256);
    hasher->addData(data);
    return hasher->result();
}

class Sha3ContentHasher
{
public:
    void feed(const QByteArray &data) { hash_.addData(data); }
    QByteArray digest() const { return hash_.result(); }

private:
    QCryptographicHash hash_{QCryptographicHash::Sha3_256};
};

bool certificate_pin_sha3(const QSslCertificate &cert, const QByteArray &expected)
{
    return cert.digest(QCryptographicHash::Sha3_256) == expected;
}

QByteArray hmac_sha3_256_oneshot(const QByteArray &message, const QByteArray &key)
{
    return QMessageAuthenticationCode::hash(message, key, QCryptographicHash::Sha3_256).toHex();
}

QByteArray hmac_sha3_256_streaming(const QByteArray &key, const QList<QByteArray> &parts)
{
    QMessageAuthenticationCode mac(QCryptographicHash::Sha3_256, key);
    for (const QByteArray &part : parts) {
        mac.addData(part);
    }
    return mac.result();
}

QByteArray pbkdf2_sha3_256(const QByteArray &password, const QByteArray &salt)
{
    return QPasswordDigestor::deriveKeyPbkdf2(QCryptographicHash::Sha3_256, password, salt, 600000, 32);
}
