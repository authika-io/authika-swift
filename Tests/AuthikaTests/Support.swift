import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
@testable import Authika

// Synthetic data only. These helpers are never part of a product.

/// A value shared with test doubles.
final class Box<Value: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Value
    init(_ value: Value) { self.value = value }
    func get() -> Value { lock.withLock { value } }
    func set(_ next: Value) { lock.withLock { value = next } }
    @discardableResult
    func update<Result>(_ change: (inout Value) throws -> Result) rethrows -> Result {
        try lock.withLock { try change(&value) }
    }
}

extension Process {
    /// Starts the process and returns a semaphore that signals its exit.
    ///
    /// Use it in place of `waitUntilExit()`, which needs the run loop of the
    /// thread that started the process. Tests move between threads, and on
    /// macOS that call then sometimes never returned.
    func start() throws -> DispatchSemaphore {
        let exited = DispatchSemaphore(value: 0)
        terminationHandler = { _ in exited.signal() }
        try run()
        return exited
    }
}

/// Runs the OpenSSL command. Tests use it as an implementation that is
/// independent of the SDK, and as the only one on Linux.
enum OpenSSL {
    struct Failure: Error {}

    // Files instead of pipes. A pipe never ends while another test's child
    // process has inherited it.
    static func run(_ arguments: [String], input: Data = Data()) throws -> (status: Int32, output: Data) {
        try withFiles([input, Data()]) { paths in
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
            process.arguments = ["openssl"] + arguments
            process.standardInput = FileHandle(forReadingAtPath: paths[0])
            process.standardOutput = FileHandle(forWritingAtPath: paths[1])
            process.standardError = FileHandle.nullDevice
            try process.start().wait()
            return (process.terminationStatus, try Data(contentsOf: URL(fileURLWithPath: paths[1])))
        }
    }

    static func withFiles<T>(_ contents: [Data], _ body: ([String]) throws -> T) throws -> T {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let paths = try contents.enumerated().map { index, data in
            let url = directory.appendingPathComponent("\(index)")
            try data.write(to: url)
            return url.path
        }
        return try body(paths)
    }
}

struct OpenSSLCryptography: Cryptography {
    func sha256(_ data: Data) throws -> Data {
        let result = try OpenSSL.run(["dgst", "-sha256", "-binary"], input: data)
        guard result.status == 0 else { throw OpenSSL.Failure() }
        return result.output
    }

    func verifyRS256(_ signature: Data, of message: Data, key: Data) throws -> Bool {
        let pem = "-----BEGIN RSA PUBLIC KEY-----\n" + key.base64EncodedString(options: .lineLength64Characters)
            + "\n-----END RSA PUBLIC KEY-----\n"
        return try OpenSSL.withFiles([Data(pem.utf8), signature]) { paths in
            try OpenSSL.run(
                ["dgst", "-sha256", "-verify", paths[0], "-signature", paths[1]], input: message
            ).status == 0
        }
    }
}

#if canImport(CryptoKit)
let testCryptography: any Cryptography = AppleCryptography()
#else
let testCryptography: any Cryptography = OpenSSLCryptography()
#endif

/// An RSA key that exists only for one test run.
struct SigningKey: Sendable {
    let id: String
    private let pem: Data
    let modulus: String

    init(id: String) {
        self.id = id
        pem = try! OpenSSL.run(["genrsa", "2048"]).output
        let text = String(decoding: try! OpenSSL.run(["rsa", "-noout", "-modulus"], input: pem).output, as: UTF8.self)
        let hex = Array(text.split(separator: "=")[1].filter(\.isHexDigit))
        let bytes = stride(from: 0, to: hex.count, by: 2).map { UInt8(String(hex[$0...$0 + 1]), radix: 16)! }
        modulus = Base64URL.encode(Data(bytes))
    }

    static let shared = SigningKey(id: "first")
    static let second = SigningKey(id: "second")

    var jwk: [String: String] {
        ["kty": "RSA", "alg": "RS256", "use": "sig", "kid": id, "n": modulus, "e": "AQAB"]
    }

    func token(_ claims: [String: Any], header: [String: String] = [:]) -> Secret {
        let header = ["alg": "RS256", "typ": "JWT", "kid": id].merging(header) { $1 }
        let content = [header as Any, claims]
            .map { Base64URL.encode(try! JSONSerialization.data(withJSONObject: $0)) }
            .joined(separator: ".")
        let signature = try! OpenSSL.withFiles([pem]) {
            try OpenSSL.run(["dgst", "-sha256", "-sign", $0[0]], input: Data(content.utf8)).output
        }
        return Secret(content + "." + Base64URL.encode(signature))
    }
}

/// Storage that can be locked, like the Keychain of a locked device.
final class FakeStorage: SessionStorage {
    let session = Box<StoredSession?>(nil)
    let failures = Box<Set<String>>([])
    struct Locked: Error {}

    private func check(_ operation: String) throws {
        if failures.get().contains(operation) { throw Locked() }
    }
    func load() throws -> StoredSession? { try check("load"); return session.get() }
    func save(_ next: StoredSession) throws { try check("save"); session.set(next) }
    func delete() throws { try check("delete"); session.set(nil) }
}

func json(_ value: Any) -> Data { try! JSONSerialization.data(withJSONObject: value) }

func fields(_ text: String?) -> [String: String] {
    var components = URLComponents()
    components.percentEncodedQuery = text
    return Dictionary(uniqueKeysWithValues: (components.queryItems ?? []).map { ($0.name, $0.value ?? "") })
}

/// An issuer in memory that enforces one-use codes and refresh tokens, and
/// that can misbehave on request.
final class FakeIssuer: Transport, Browser {
    struct State: Sendable {
        var nonce = "", challenge = ""
        var codes: Set<String> = []
        /// Refresh tokens by generation. Only the last one is current.
        var refresh: [String] = []
        var access: String?
        var issued = 0
        var requests: [String] = []
        var opened = 0
    }
    // Untyped, because Swift 6.4 crashes on closures with typed throws here.
    typealias Override = @Sendable (URLRequest) async throws -> Response?

    let configuration: Configuration
    let state = Box(State())
    /// Runs before the normal answer. Returning nil continues normally.
    let before = Box<Override?>(nil)
    /// Replaces a normal answer after the issuer has acted.
    let after = Box<(@Sendable (URLRequest, Response) throws -> Response)?>(nil)
    let onBrowser = Box<(@Sendable (URL, URL) async throws -> URL)?>(nil)
    let claims = Box<[String: String]>([:])

    init(_ configuration: Configuration = .demo(.east)) { self.configuration = configuration }

    var requests: [String] { state.get().requests }
    var alive: Bool { state.get().access != nil }

    func authenticate(_ url: URL, callbackScheme: String) async throws(AuthikaError) -> URL {
        let query = fields(URLComponents(url: url, resolvingAgainstBaseURL: false)?.percentEncodedQuery)
        let code = state.update { state -> String in
            state.opened += 1
            state.nonce = query["nonce"]!
            state.challenge = query["code_challenge"]!
            let code = "code-\(state.opened)"
            state.codes.insert(code)
            return code
        }
        let callback = URL(string: configuration.redirectURI + "?" + Form.encode([
            ("code", code), ("state", query["state"]!), ("iss", configuration.issuer),
        ]))!
        guard let hook = onBrowser.get() else { return callback }
        do { return try await hook(url, callback) } catch { throw error as! AuthikaError }
    }

    func send(_ request: URLRequest) async throws(TransportError) -> Response {
        let name = request.url!.lastPathComponent
        state.update { $0.requests.append(name) }
        do {
            if let before = before.get(), let response = try await before(request) { return response }
            let response = answer(name, request)
            guard let after = after.get() else { return response }
            return try after(request, response)
        } catch {
            throw error as! TransportError
        }
    }

    private func answer(_ name: String, _ request: URLRequest) -> Response {
        let form = fields(request.httpBody.map { String(decoding: $0, as: UTF8.self) })
        switch name {
        case "keys":
            return Response(status: 200, body: json(["keys": [SigningKey.shared.jwk]]))
        case "userinfo":
            let bearer = state.get().access.map { "Bearer " + $0 }
            guard bearer != nil, request.value(forHTTPHeaderField: "Authorization") == bearer else {
                return Response(status: 401)
            }
            return Response(status: 200, body: json(["sub": "east-alice"]))
        case "revoke":
            state.update { state in
                if state.refresh.contains(form["token"]!) { state.access = nil; state.refresh = [] }
            }
            return Response(status: 200)
        case "token":
            return token(form)
        default:
            return Response(status: 404)
        }
    }

    private func token(_ form: [String: String]) -> Response {
        let refused = Response(status: 400, body: json(["error": "invalid_grant"]))
        guard form["client_id"] == configuration.clientID else { return refused }
        var body: [String: Any] = ["token_type": "Bearer", "expires_in": 120]
        if form["grant_type"] == "authorization_code" {
            let challenge = Base64URL.encode(try! OpenSSLCryptography().sha256(Data(form["code_verifier"]!.utf8)))
            guard state.update({ $0.codes.remove(form["code"]!) != nil && $0.challenge == challenge }) else {
                return refused
            }
            let now = Int(Date().timeIntervalSince1970)
            var token: [String: Any] = [
                "iss": configuration.issuer, "aud": configuration.clientID, "sub": "east-alice",
                "nonce": state.get().nonce, "iat": now, "exp": now + 120,
            ]
            token.merge(claims.get()) { $1 }
            body["id_token"] = SigningKey.shared.token(token).value
            state.update { $0.refresh = [] }
        } else {
            let accepted = state.update { state -> Bool in
                if state.refresh.last == form["refresh_token"], state.access != nil { return true }
                // Reuse ends the grant.
                if state.refresh.contains(form["refresh_token"]!) { state.access = nil; state.refresh = [] }
                return false
            }
            guard accepted else { return refused }
        }
        state.update { state in
            state.issued += 1
            state.access = "access-\(state.issued)"
            state.refresh.append("refresh-\(state.issued)")
            body["access_token"] = state.access
            body["refresh_token"] = state.refresh.last
        }
        return Response(status: 200, body: json(body))
    }
}

/// One client with its doubles.
struct Fixture {
    let issuer = FakeIssuer()
    let storage: FakeStorage
    let elapsed = Box(Duration.zero)
    let client: AuthikaClient

    init(storage: FakeStorage = FakeStorage()) {
        self.storage = storage
        client = Self.client(issuer, storage, elapsed)
    }

    /// A second launch of the app with the same Keychain and issuer.
    func relaunched() -> AuthikaClient { Self.client(issuer, storage, elapsed) }

    private static func client(_ issuer: FakeIssuer, _ storage: FakeStorage, _ elapsed: Box<Duration>) -> AuthikaClient {
        let start = ContinuousClock.now
        return AuthikaClient(
            configuration: issuer.configuration, browser: issuer, storage: storage, transport: issuer,
            cryptography: testCryptography, clock: { start.advanced(by: elapsed.get()) })
    }

    var userinfo: URL { issuer.configuration.endpoint("userinfo") }
    func token() async throws -> String { try await client.accessToken(for: userinfo) }
}

/// Waits for work that runs independently of the caller.
func eventually(_ condition: @Sendable () async -> Bool) async -> Bool {
    for _ in 0..<500 {
        if await condition() { return true }
        try? await Task.sleep(for: .milliseconds(10))
    }
    return false
}

/// Lets a test hold a request until it has arranged the next step.
actor Gate {
    private var open = false
    private var arrived = 0
    private var waiting: [CheckedContinuation<Void, Never>] = []

    func pass() async {
        arrived += 1
        guard !open else { return }
        await withCheckedContinuation { waiting.append($0) }
    }
    func release() {
        open = true
        waiting.forEach { $0.resume() }
        waiting = []
    }
    var arrivals: Int { arrived }
}
