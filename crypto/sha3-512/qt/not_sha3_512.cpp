// False-positive traps for SHA3-512 in Qt. Nothing here should produce an EncryptionAlgorithm usage with algorithm
// "SHA3-512".
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA3-512)
// Expected NOT detected:
//   QCryptographicHash::Keccak_512          | Keccak-512 (pre-FIPS padding; what "Sha3_512" computed before Qt 5.9.2), no LIM label
//   QMessageAuthenticationCode(Keccak_512)  | HMAC over Keccak-512
//   QCryptographicHash::Sha512              | SHA-512 (label SHA-512)
//   QCryptographicHash::Sha3_384 / RealSha3_256 | other SHA3 sizes (labels SHA3-384 / SHA3-256)
//   QCryptographicHash::Blake2b_512 / Blake2s_256 | BLAKE2 (no LIM label today); Blake2b_512 has the same 64-byte digest
//   QCryptographicHash::hashLength(Sha3_512) | size query, not a use
//   QCryptographicHash::supportsAlgorithm(Sha3_512) | capability check (Qt 6.5+)
//   hasher.algorithm() == Sha3_512          | comparison (Qt 6.5+)
//   QPasswordDigestor::deriveKeyPbkdf1(Sha3_512, ...) | Qt rejects anything but Sha1/Md5 for PBKDF1 at runtime
//                                             (qWarning + empty result) - optional: may be reported, never computes SHA3
//   QStringLiteral("sha3-512")              | user string, not an API argument

#include <QtCore/QByteArray>
#include <QtCore/QCryptographicHash>
#include <QtCore/QMessageAuthenticationCode>
#include <QtCore/QString>
#include <QtNetwork/QPasswordDigestor>

QByteArray ethereum_keccak512(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::Keccak_512);
}

QByteArray hmac_keccak512(const QByteArray &message, const QByteArray &key)
{
    QMessageAuthenticationCode mac(QCryptographicHash::Keccak_512, key);
    mac.addData(message);
    return mac.result();
}

QByteArray other_algorithms(const QByteArray &data, int which)
{
    switch (which) {
    case 0:
        return QCryptographicHash::hash(data, QCryptographicHash::Sha512);
    case 1:
        return QCryptographicHash::hash(data, QCryptographicHash::Sha3_384);
    case 2:
        return QCryptographicHash::hash(data, QCryptographicHash::RealSha3_256);
    case 3:
        return QCryptographicHash::hash(data, QCryptographicHash::Blake2b_512);
    default:
        return QCryptographicHash::hash(data, QCryptographicHash::Blake2s_256);
    }
}

int sha3_512_length()
{
    return QCryptographicHash::hashLength(QCryptographicHash::Sha3_512);
}

bool sha3_512_available()
{
    return QCryptographicHash::supportsAlgorithm(QCryptographicHash::Sha3_512);
}

bool is_sha3_512(const QCryptographicHash &hasher)
{
    return hasher.algorithm() == QCryptographicHash::Sha3_512;
}

QByteArray pbkdf1_rejected(const QByteArray &password, const QByteArray &salt)
{
    return QPasswordDigestor::deriveKeyPbkdf1(QCryptographicHash::Sha3_512, password, salt, 1000, 16);
}

QString algorithm_label()
{
    return QStringLiteral("sha3-512");
}
