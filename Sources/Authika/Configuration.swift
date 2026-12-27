import Foundation

/// The trusted registration of this app at one realm.
///
/// Only the synthetic loopback issuer is supported. Choose the realm in code,
/// never from a callback, a token or user input.
public struct Configuration: Sendable, Equatable {
    public enum Realm: String, Sendable, CaseIterable {
        case east, west
    }

    public let issuer: String
    public let clientID: String
    public let redirectURI: String

    /// The demo issuer on this machine. A simulator shares the loopback
    /// interface of its Mac. A physical device does not.
    public static func demo(_ realm: Realm, port: UInt16 = 8081) -> Configuration {
        Configuration(
            issuer: "http://127.0.0.1:\(port)/\(realm.rawValue)",
            clientID: realm.rawValue + "-native",
            redirectURI: "io.authika.demo:/callback"
        )
    }

    var callbackScheme: String {
        String(redirectURI.prefix { $0 != ":" })
    }

    func endpoint(_ name: String) -> URL {
        // The issuer is a constant plus a port, so this cannot fail.
        URL(string: issuer + "/" + name)!
    }

    /// True only for URLs below the issuer. Compares parsed parts, because
    /// text prefixes miss user info, dot segments and encoded separators.
    func owns(_ url: URL) -> Bool {
        guard let own = URLComponents(string: issuer),
              let other = URLComponents(url: url, resolvingAgainstBaseURL: true),
              other.user == nil, other.password == nil,
              other.scheme?.lowercased() == own.scheme,
              other.host == own.host, other.port == own.port,
              other.percentEncodedPath.hasPrefix(own.path + "/")
        else { return false }
        let path = other.percentEncodedPath.lowercased()
        guard !path.contains("%2f"), !path.contains("%5c"), !path.contains("\\") else { return false }
        return !other.path.split(separator: "/").contains { $0 == "." || $0 == ".." }
    }
}
