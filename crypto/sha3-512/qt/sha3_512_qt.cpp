// Qt 5.9.2+ / 6.x. SHA3-512 is named by the enumerators QCryptographicHash::Sha3_512 and
// QCryptographicHash::RealSha3_512 (enum QCryptographicHash::Algorithm; RealSha3_512 = 14, Sha3_512 = RealSha3_512),
// passed to the hashing, HMAC, PBKDF2 and certificate-digest APIs below. Includes come in three spellings:
// <QCryptographicHash>, <QtCore/QCryptographicHash>, <qcryptographichash.h>.
// KECCAK TRAP: Qt 5.0 - 5.9.1 computed Keccak-512 (pre-FIPS padding) for Sha3_512. Since 5.9.2, Sha3_512 is FIPS 202
// SHA3-512 unless the project defines QT_SHA3_KECCAK_COMPAT, which makes Sha3_512 an alias of Keccak_512 (see
// not_sha3_512_keccak_compat.cpp). RealSha3_512 is always SHA3-512; Keccak_512 is always Keccak.
//
// Expected EncryptionAlgorithm usages:
//   SHA3-512 | sha3_512_hex_oneshot          | QCryptographicHash::hash(data, QCryptographicHash::Sha3_512) | CryptoFunction=digest
//   SHA3-512 | sha3_512_real_enumerator      | QCryptographicHash::hash(data, QCryptographicHash::RealSha3_512) | CryptoFunction=digest
//   SHA3-512 | sha3_512_streaming            | QCryptographicHash hasher(QCryptographicHash::Sha3_512)       | CryptoFunction=digest
//   SHA3-512 | sha3_512_file                 | QCryptographicHash hasher(QCryptographicHash::RealSha3_512) + addData(QIODevice*) | CryptoFunction=digest
//   SHA3-512 | sha3_512_into_buffer          | QCryptographicHash::hashInto(buf, data, QCryptographicHash::Sha3_512) (Qt 6.8+) | CryptoFunction=digest
//   SHA3-512 | sha3_512_via_alias            | Hash::Sha3_512 (using Hash = QCryptographicHash)              | CryptoFunction=digest
//   SHA3-512 | sha3_512_from_constant (kSha3Algorithm) | constexpr QCryptographicHash::Algorithm = QCryptographicHash::Sha3_512 | CryptoFunction=digest
//   SHA3-512 | sha3_512_heap                 | std::make_unique<QCryptographicHash>(QCryptographicHash::Sha3_512) | CryptoFunction=digest
//   SHA3-512 | Sha3ContentHasher member init | hash_{QCryptographicHash::Sha3_512}                           | CryptoFunction=digest
//   SHA3-512 | certificate_pin_sha3         | QSslCertificate::digest(QCryptographicHash::Sha3_512)         | CryptoFunction=digest
//   SHA3-512 | hmac_sha3_512_oneshot         | QMessageAuthenticationCode::hash(msg, key, QCryptographicHash::Sha3_512) | CryptoFunction=mac
//   SHA3-512 | hmac_sha3_512_streaming       | QMessageAuthenticationCode mac(QCryptographicHash::Sha3_512, key) | CryptoFunction=mac
//   SHA3-512 | pbkdf2_sha3_512               | QPasswordDigestor::deriveKeyPbkdf2(QCryptographicHash::Sha3_512, ...) | CryptoFunction unset (KDF)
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

QByteArray sha3_512_hex_oneshot(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::Sha3_512).toHex();
}

QByteArray sha3_512_real_enumerator(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::RealSha3_512);
}

QByteArray sha3_512_streaming(const QList<QByteArray> &chunks)
{
    QCryptographicHash hasher(QCryptographicHash::Sha3_512);
    for (const QByteArray &chunk : chunks) {
        hasher.addData(chunk);
    }
    return hasher.result();
}

QByteArray sha3_512_file(const QString &path)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        return {};
    }
    QCryptographicHash hasher(QCryptographicHash::RealSha3_512);
    hasher.addData(&file);
    return hasher.result().toHex();
}

QByteArrayView sha3_512_into_buffer(QByteArrayView data, std::array<char, 64> &buffer)
{
    return QCryptographicHash::hashInto(buffer, data, QCryptographicHash::Sha3_512);
}

using Hash = QCryptographicHash;

QByteArray sha3_512_via_alias(const QByteArray &data)
{
    Hash hasher(Hash::Sha3_512);
    hasher.addData(data);
    return hasher.result();
}

constexpr QCryptographicHash::Algorithm kSha3Algorithm = QCryptographicHash::Sha3_512;

QByteArray sha3_512_from_constant(const QByteArray &data)
{
    return QCryptographicHash::hash(data, kSha3Algorithm);
}

QByteArray sha3_512_heap(const QByteArray &data)
{
    auto hasher = std::make_unique<QCryptographicHash>(QCryptographicHash::Sha3_512);
    hasher->addData(data);
    return hasher->result();
}

class Sha3ContentHasher
{
public:
    void feed(const QByteArray &data) { hash_.addData(data); }
    QByteArray digest() const { return hash_.result(); }

private:
    QCryptographicHash hash_{QCryptographicHash::Sha3_512};
};

bool certificate_pin_sha3(const QSslCertificate &cert, const QByteArray &expected)
{
    return cert.digest(QCryptographicHash::Sha3_512) == expected;
}

QByteArray hmac_sha3_512_oneshot(const QByteArray &message, const QByteArray &key)
{
    return QMessageAuthenticationCode::hash(message, key, QCryptographicHash::Sha3_512).toHex();
}

QByteArray hmac_sha3_512_streaming(const QByteArray &key, const QList<QByteArray> &parts)
{
    QMessageAuthenticationCode mac(QCryptographicHash::Sha3_512, key);
    for (const QByteArray &part : parts) {
        mac.addData(part);
    }
    return mac.result();
}

QByteArray pbkdf2_sha3_512(const QByteArray &password, const QByteArray &salt)
{
    return QPasswordDigestor::deriveKeyPbkdf2(QCryptographicHash::Sha3_512, password, salt, 600000, 64);
}
