import Foundation

/// The two primitives the SDK needs. Apple platforms use CryptoKit and
/// Security. Tests on other systems supply a reviewed implementation.
package protocol Cryptography: Sendable {
    func sha256(_ data: Data) throws -> Data
    /// Verifies RSASSA-PKCS1-v1_5 with SHA-256. `key` is a DER RSAPublicKey.
    func verifyRS256(_ signature: Data, of message: Data, key: Data) throws -> Bool
}

#if canImport(CryptoKit) && canImport(Security)
import CryptoKit
import Security

package struct AppleCryptography: Cryptography {
    package init() {}

    package func sha256(_ data: Data) -> Data {
        Data(SHA256.hash(data: data))
    }

    package func verifyRS256(_ signature: Data, of message: Data, key: Data) throws -> Bool {
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass: kSecAttrKeyClassPublic,
        ]
        guard let key = SecKeyCreateWithData(key as CFData, attributes as CFDictionary, nil) else {
            throw AuthikaError.invalidToken
        }
        return SecKeyVerifySignature(
            key, .rsaSignatureMessagePKCS1v15SHA256, message as CFData, signature as CFData, nil)
    }
}
#endif
