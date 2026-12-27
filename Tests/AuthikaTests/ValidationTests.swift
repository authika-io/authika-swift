import Foundation
import Testing
@testable import Authika

@Suite struct ValidationTests {
    let configuration = Configuration.demo(.east)

    @Test func authorizationRequestCarriesFreshS256Proof() throws {
        let first = try Authorization(configuration, cryptography: testCryptography)
        let second = try Authorization(configuration, cryptography: testCryptography)
        let query = fields(first.url.query(percentEncoded: true))
        #expect(first.url.absoluteString.hasPrefix("http://127.0.0.1:8081/east/authorize?"))
        #expect(query["client_id"] == "east-native" && query["redirect_uri"] == "io.authika.demo:/callback")
        #expect(query["response_type"] == "code" && query["scope"] == "openid")
        #expect(query["code_challenge_method"] == "S256")
        let digest = try OpenSSLCryptography().sha256(Data(first.verifier.value.utf8))
        #expect(query["code_challenge"] == Base64URL.encode(digest))
        #expect(!first.url.absoluteString.contains(first.verifier.value))
        #expect(Set([first.state, first.nonce, first.verifier, second.state, second.nonce, second.verifier]).count == 6)
        #expect(first.verifier.value.count == 43)
    }

    @Test func rfc7636Vector() throws {
        let digest = try testCryptography.sha256(Data("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".utf8))
        #expect(Base64URL.encode(digest) == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
    }

    @Test func callbackMustMatchThisAttempt() throws {
        let attempt = try Authorization(configuration, cryptography: testCryptography)
        let state = attempt.state.value, iss = "http%3A%2F%2F127.0.0.1%3A8081%2Feast"
        let base = "io.authika.demo:/callback"
        let valid = "\(base)?code=abc&state=\(state)&iss=\(iss)"
        #expect(try attempt.code(from: URL(string: valid)!).value == "abc")
        for text in [
            "\(base)?code=abc&state=other&iss=\(iss)",
            "\(base)?code=abc&state=\(state)&iss=http%3A%2F%2F127.0.0.1%3A8081%2Fwest",
            "\(base)?code=abc&state=\(state)",
            "\(base)?code=&state=\(state)&iss=\(iss)",
            "\(base)?state=\(state)&iss=\(iss)",
            valid + "&code=second", valid + "&state=\(state)", valid + "&iss=\(iss)", valid + "#fragment",
            "io.authika.demo://callback?code=abc&state=\(state)&iss=\(iss)",
            "io.authika.demo:/callback/x?code=abc&state=\(state)&iss=\(iss)",
            "io.authika.other:/callback?code=abc&state=\(state)&iss=\(iss)",
            "http://127.0.0.1:9000/callback?code=abc&state=\(state)&iss=\(iss)",
            "\(base)?code=a%0Ab&state=\(state)&iss=\(iss)",
            "\(base)?error=access_denied&state=other&iss=\(iss)",
            "\(base)?code=\(String(repeating: "a", count: 9000))&state=\(state)&iss=\(iss)",
            base,
        ] {
            #expect(throws: AuthikaError.invalidCallback, "\(text.prefix(80))") {
                try attempt.code(from: URL(string: text)!)
            }
        }
        #expect(throws: AuthikaError.denied) {
            try attempt.code(from: URL(string: "\(base)?error=access_denied&state=\(state)&iss=\(iss)")!)
        }
    }

    @Test func idTokenRequiresEveryBinding() throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let time = 1_800_000_000
        let nonce = Secret("nonce")
        let verifier = IDToken(configuration: configuration, cryptography: testCryptography)
        let good: [String: Any] = [
            "iss": configuration.issuer, "aud": "east-native", "sub": "east-alice", "nonce": "nonce",
            "iat": time, "exp": time + 120,
        ]
        let keys = json(["keys": [SigningKey.shared.jwk]])
        func subject(_ token: Secret, _ keys: Data) throws -> String {
            try verifier.subject(of: token, nonce: nonce, keys: keys, now: now)
        }
        #expect(try subject(SigningKey.shared.token(good), keys) == "east-alice")
        // A rotation publishes two keys.
        let both = json(["keys": [SigningKey.second.jwk, SigningKey.shared.jwk]])
        #expect(try subject(SigningKey.shared.token(good), both) == "east-alice")
        // The device clock may differ a little.
        for shift in [60, -179] {
            let shifted = good.merging(["iat": time + shift, "exp": time + shift + 120]) { $1 }
            #expect(try subject(SigningKey.shared.token(shifted), keys) == "east-alice")
        }

        let changes: [[String: Any]] = [
            ["iss": "http://127.0.0.1:8081/west"], ["aud": "west-native"], ["aud": "east-web"],
            ["aud": ["east-native"]], ["nonce": "other"], ["sub": ""], ["sub": String(repeating: "a", count: 256)],
            ["exp": time + 121], ["exp": time], ["exp": "soon"], ["iat": Int.min, "exp": Int.max],
            ["iat": time + 61, "exp": time + 181], ["iat": time - 180, "exp": time - 60],
        ]
        for change in changes {
            let token = SigningKey.shared.token(good.merging(change) { $1 })
            #expect(throws: AuthikaError.invalidToken, "\(change)") { try subject(token, keys) }
        }
        for header in [["alg": "none"], ["alg": "HS256"], ["typ": "at+jwt"], ["kid": "unknown"], ["jku": "http://x"]] {
            let token = SigningKey.shared.token(good, header: header)
            #expect(throws: AuthikaError.invalidToken, "\(header)") { try subject(token, keys) }
        }
        let token = SigningKey.shared.token(good).value
        let parts = token.split(separator: ".").map(String.init)
        // Signed by another key under the trusted key ID.
        let forged = SigningKey.second.token(good, header: ["kid": "first"])
        let other = Base64URL.encode(json(good.merging(["sub": "mallory"]) { $1 }))
        for bad in [forged.value, "\(parts[0]).\(other).\(parts[2])", "\(parts[0]).\(parts[1]).", token + "=",
                    token + ".x", "", "..", String(repeating: "a", count: 9000)] {
            #expect(throws: AuthikaError.invalidToken) { try subject(Secret(bad), keys) }
        }
    }

    @Test func oneUnexpectedKeyRejectsTheSet() throws {
        let verifier = IDToken(configuration: configuration, cryptography: testCryptography)
        let good = SigningKey.shared.jwk
        let now = Int(Date().timeIntervalSince1970)
        let token = SigningKey.shared.token([
            "iss": configuration.issuer, "aud": "east-native", "sub": "a", "nonce": "n", "iat": now, "exp": now + 60,
        ])
        let short = Base64URL.encode(Data(repeating: 0xff, count: 128))
        let sets: [Any] = [
            [], [good, good], [good, SigningKey.second.jwk, SigningKey(id: "third").jwk],
            [good, SigningKey.second.jwk.merging(["alg": "RS512"]) { $1 }],
            [good.merging(["use": "enc"]) { $1 }], [good.merging(["kty": "EC"]) { $1 }],
            [good.merging(["d": "AQAB"]) { $1 }], [good.merging(["e": "Aw"]) { $1 }],
            [good.merging(["n": short]) { $1 }], [good.merging(["n": good["n"]! + "="]) { $1 }], "none",
        ]
        for set in sets {
            #expect(throws: AuthikaError.invalidToken) {
                try verifier.subject(of: token, nonce: Secret("n"), keys: json(["keys": set]), now: Date())
            }
        }
    }

    @Test func bearerIsLimitedToTheIssuer() {
        for good in ["http://127.0.0.1:8081/east/userinfo", "http://127.0.0.1:8081/east/a?b=c", "HTTP://127.0.0.1:8081/east/a"] {
            #expect(configuration.owns(URL(string: good)!), "\(good)")
        }
        for bad in [
            "http://127.0.0.1:8081/west/userinfo", "http://127.0.0.1:8081/eastern/a", "http://127.0.0.1:8081/east",
            "http://127.0.0.1:8081/east/../west/a", "http://127.0.0.1:8081/east/%2e%2e/west/a",
            "http://127.0.0.1:8081/east/%2E./west/a", "http://127.0.0.1:8081/east/a%2F..%2F..%2Fwest",
            "http://127.0.0.1:8081@other.test/east/a", "http://user@127.0.0.1:8081/east/a",
            "https://127.0.0.1:8081/east/a", "http://127.0.0.1:8082/east/a", "http://127.0.0.1/east/a",
            "http://localhost:8081/east/a", "http://other.test/east/a", "/east/a",
        ] {
            #expect(!configuration.owns(URL(string: bad)!), "\(bad)")
        }
    }

    @Test func credentialsStayOutOfText() throws {
        let session = StoredSession(issuer: "i", clientID: "c", subject: "s", refreshToken: Secret("hidden-value"))
        let attempt = try Authorization(configuration, cryptography: testCryptography)
        var dumped = ""
        dump(session, to: &dumped)
        for text in ["\(session)", String(reflecting: session), dumped, "\(Secret("hidden-value"))"] {
            #expect(!text.contains("hidden-value"))
        }
        // The state and nonce are public parts of the URL. The verifier is not.
        #expect(!"\(attempt)".contains(attempt.verifier.value))
        #expect(try JSONDecoder().decode(StoredSession.self, from: JSONEncoder().encode(session)) == session)
    }
}
