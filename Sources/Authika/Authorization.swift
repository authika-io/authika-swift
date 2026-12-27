import Foundation

/// One sign-in attempt. It lives in memory only, because the system browser
/// session ends with the app that started it.
struct Authorization: Sendable {
    let configuration: Configuration
    let state = Secret(Self.random())
    let nonce = Secret(Self.random())
    let verifier = Secret(Self.random())
    let url: URL

    init(_ configuration: Configuration, cryptography: any Cryptography) throws {
        self.configuration = configuration
        let challenge = Base64URL.encode(try cryptography.sha256(Data(verifier.value.utf8)))
        var components = URLComponents(url: configuration.endpoint("authorize"), resolvingAgainstBaseURL: false)!
        components.percentEncodedQuery = Form.encode([
            ("client_id", configuration.clientID), ("redirect_uri", configuration.redirectURI),
            ("response_type", "code"), ("scope", "openid"),
            ("state", state.value), ("nonce", nonce.value),
            ("code_challenge_method", "S256"), ("code_challenge", challenge),
        ])
        url = components.url!
    }

    /// Returns the code only from the exact callback of this attempt.
    func code(from callback: URL) throws(AuthikaError) -> Secret {
        let text = callback.absoluteString
        guard text.utf8.count <= 8192, text.hasPrefix(configuration.redirectURI + "?"), !text.contains("#"),
              let items = URLComponents(string: text)?.queryItems
        else { throw .invalidCallback }

        func single(_ name: String) -> String? {
            let values = items.filter { $0.name == name }
            guard values.count == 1, let value = values[0].value, !value.isEmpty else { return nil }
            return value
        }
        // Check the binding first, so a foreign callback cannot report an outcome.
        guard single("state") == state.value, single("iss") == configuration.issuer else {
            throw .invalidCallback
        }
        if items.contains(where: { $0.name == "error" }) { throw .denied }
        guard let code = single("code").map(Secret.init), code.isWellFormed else { throw .invalidCallback }
        return code
    }

    private static func random() -> String {
        // The system generator is cryptographically secure on Apple platforms and Linux.
        var generator = SystemRandomNumberGenerator()
        return Base64URL.encode(Data((0..<32).map { _ in UInt8.random(in: .min ... .max, using: &generator) }))
    }
}

enum Form {
    private static let unreserved = CharacterSet(
        charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")

    static func encode(_ fields: [(String, String)]) -> String {
        fields.map { name, value in
            name + "=" + value.addingPercentEncoding(withAllowedCharacters: unreserved)!
        }.joined(separator: "&")
    }
}
