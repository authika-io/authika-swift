import Foundation

/// What survives a restart. The access token stays in memory only.
package struct StoredSession: Codable, Sendable, Equatable {
    package let issuer: String
    package let clientID: String
    package let subject: String
    package let refreshToken: Secret

    package init(issuer: String, clientID: String, subject: String, refreshToken: Secret) {
        self.issuer = issuer
        self.clientID = clientID
        self.subject = subject
        self.refreshToken = refreshToken
    }
}

/// Storage for one realm and client. A missing session is nil. Any failure
/// to answer must throw, so that it is never mistaken for a missing session.
package protocol SessionStorage: Sendable {
    func load() throws -> StoredSession?
    func save(_ session: StoredSession) throws
    func delete() throws
}

#if canImport(Security)
import Security

/// The data protection Keychain. The item is readable only while the device
/// is unlocked, and it never leaves the device through a backup or iCloud.
package struct KeychainStorage: SessionStorage {
    private let account: String
    static let service = "io.authika.session"

    package init(_ configuration: Configuration) {
        account = configuration.issuer + "|" + configuration.clientID
    }

    private var item: [CFString: Any] {
        [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: Self.service,
            kSecAttrAccount: account,
            kSecAttrSynchronizable: false,
            kSecUseDataProtectionKeychain: true,
        ]
    }

    package func load() throws -> StoredSession? {
        var query = item
        query[kSecReturnData] = true
        query[kSecMatchLimit] = kSecMatchLimitOne
        var result: CFTypeRef?
        switch SecItemCopyMatching(query as CFDictionary, &result) {
        case errSecSuccess:
            guard let data = result as? Data else { throw AuthikaError.storageUnavailable }
            // A record this version cannot read is useless, so it counts as missing.
            return try? JSONDecoder().decode(StoredSession.self, from: data)
        case errSecItemNotFound:
            return nil
        default:
            throw AuthikaError.storageUnavailable
        }
    }

    package func save(_ session: StoredSession) throws {
        let values: [CFString: Any] = [
            kSecValueData: try JSONEncoder().encode(session),
            kSecAttrAccessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]
        var status = SecItemUpdate(item as CFDictionary, values as CFDictionary)
        if status == errSecItemNotFound {
            status = SecItemAdd(item.merging(values) { $1 } as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw AuthikaError.storageUnavailable }
    }

    package func delete() throws {
        let status = SecItemDelete(item as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw AuthikaError.storageUnavailable
        }
    }
}
#endif
