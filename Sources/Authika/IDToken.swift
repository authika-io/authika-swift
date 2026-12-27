import Foundation

/// Validates the ID token of one sign-in and returns its subject.
struct IDToken {
    let configuration: Configuration
    let cryptography: any Cryptography

    /// Clock difference tolerated between the device and the issuer.
    static let leeway = 60
    static let maximumLifetime = 120

    private struct KeySet: Decodable {
        struct Key: Decodable {
            let kty, alg, kid, n, e: String
            let use: String?
            // Present only if the issuer leaked a private key.
            let d, p, q: String?
        }
        let keys: [Key]
    }

    private struct Claims: Decodable {
        let iss, aud, sub, nonce: String
        let iat, exp: Int
    }

    func subject(of token: Secret, nonce: Secret, keys: Data, now: Date) throws(AuthikaError) -> String {
        guard token.value.utf8.count <= 8192 else { throw .invalidToken }
        let parts = token.value.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3,
              let header = Base64URL.decode(parts[0]).flatMap({ try? JSONDecoder().decode([String: String].self, from: $0) }),
              header.count == 3, header["alg"] == "RS256", header["typ"] == "JWT", let kid = header["kid"],
              let signature = Base64URL.decode(parts[2]),
              let key = try trusted(keys)[kid],
              (try? cryptography.verifyRS256(
                signature, of: Data((parts[0] + "." + parts[1]).utf8), key: key)) == true,
              let claims = Base64URL.decode(parts[1]).flatMap({ try? JSONDecoder().decode(Claims.self, from: $0) })
        else { throw .invalidToken }

        let time = Int(now.timeIntervalSince1970)
        let (lifetime, overflow) = claims.exp.subtractingReportingOverflow(claims.iat)
        guard claims.iss == configuration.issuer, claims.aud == configuration.clientID,
              claims.nonce == nonce.value, (1...255).contains(claims.sub.utf8.count),
              !overflow, (1...Self.maximumLifetime).contains(lifetime),
              claims.iat <= time + Self.leeway, time - Self.leeway < claims.exp
        else { throw .invalidToken }
        return claims.sub
    }

    /// Accepts one key, or two during a rotation. One unexpected member
    /// rejects the whole set.
    private func trusted(_ data: Data) throws(AuthikaError) -> [String: Data] {
        guard let set = try? JSONDecoder().decode(KeySet.self, from: data), (1...2).contains(set.keys.count) else {
            throw .invalidToken
        }
        var trusted: [String: Data] = [:]
        for key in set.keys {
            guard key.kty == "RSA", key.alg == "RS256", key.use == nil || key.use == "sig",
                  key.d == nil, key.p == nil, key.q == nil,
                  !key.kid.isEmpty, trusted[key.kid] == nil,
                  let modulus = Base64URL.decode(key.n), (256...512).contains(modulus.count),
                  modulus.first! & 0x80 != 0, Base64URL.decode(key.e) == Data([1, 0, 1])
            else { throw .invalidToken }
            trusted[key.kid] = Self.der(modulus: modulus)
        }
        return trusted
    }

    /// RSAPublicKey from RFC 8017 appendix A.1.1 with exponent 65537.
    private static func der(modulus: Data) -> Data {
        func field(_ tag: UInt8, _ content: Data) -> Data {
            // Every length here is between 3 and 65535.
            let count = content.count
            let length: [UInt8] = count < 128 ? [UInt8(count)] : [0x82, UInt8(count >> 8), UInt8(count & 0xff)]
            return Data([tag] + length) + content
        }
        return field(0x30, field(0x02, Data([0]) + modulus) + field(0x02, Data([1, 0, 1])))
    }
}
