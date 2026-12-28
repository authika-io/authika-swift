import Foundation
import Testing
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
@testable import Authika

#if os(Linux) || os(macOS)
private let binary = ProcessInfo.processInfo.environment["AUTHIKA_ISSUER"]

/// The real synthetic issuer from authika-io/authika, on a free port.
private final class LiveIssuer {
    private let process = Process()
    private let exited: DispatchSemaphore
    private let input = Pipe(), errors = Pipe()
    let port: UInt16

    init() throws {
        process.executableURL = URL(fileURLWithPath: binary!)
        process.arguments = ["--port", "0", "--console"]
        process.standardInput = input
        process.standardError = errors
        process.standardOutput = FileHandle.nullDevice
        exited = try process.start()
        let line = Self.line(errors)
        port = UInt16(line.split(separator: ":").last!)!
    }

    private static func line(_ pipe: Pipe) -> String {
        var bytes: [UInt8] = []
        while let byte = try? pipe.fileHandleForReading.read(upToCount: 1)?.first, byte != 10 { bytes.append(byte) }
        return String(decoding: bytes, as: UTF8.self)
    }

    func operate(_ command: String) throws {
        try input.fileHandleForWriting.write(contentsOf: Data((command + "\n").utf8))
        #expect(Self.line(errors) == "Applied")
    }

    func stop() {
        // SIGKILL, because a child started from a worker thread can inherit a
        // mask that blocks SIGTERM.
        kill(process.processIdentifier, SIGKILL)
        exited.wait()
    }
}

/// Follows the authorization request to its redirect, like the system browser.
private struct RedirectBrowser: Browser {
    let last = Box<URL?>(nil)

    func authenticate(_ url: URL, callbackScheme: String) async throws(AuthikaError) -> URL {
        final class Stop: NSObject, URLSessionTaskDelegate {
            func urlSession(
                _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void
            ) { completionHandler(nil) }
        }
        let session = URLSession(configuration: .ephemeral, delegate: Stop(), delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        guard let (_, response) = try? await session.data(from: url) else { throw .browserUnavailable }
        guard let location = (response as? HTTPURLResponse)?.value(forHTTPHeaderField: "Location"),
              let callback = URL(string: location), callback.scheme == callbackScheme
        else { throw .denied }
        last.set(callback)
        return callback
    }
}

@Suite(.enabled(if: binary != nil), .serialized)
struct LiveTests {
    private func client(
        _ realm: Configuration.Realm, _ issuer: LiveIssuer, _ storage: FakeStorage,
        _ elapsed: Box<Duration> = Box(.zero), _ browser: RedirectBrowser = RedirectBrowser()
    ) -> AuthikaClient {
        let start = ContinuousClock.now
        return AuthikaClient(
            configuration: .demo(realm, port: issuer.port), browser: browser, storage: storage,
            transport: NetworkTransport(timeout: 5), cryptography: testCryptography,
            clock: { start.advanced(by: elapsed.get()) })
    }

    private func status(_ configuration: Configuration, _ bearer: String) async throws -> Int {
        var request = URLRequest(url: configuration.endpoint("userinfo"))
        request.setValue("Bearer " + bearer, forHTTPHeaderField: "Authorization")
        return try await NetworkTransport().send(request).status
    }

    @Test(arguments: Configuration.Realm.allCases)
    func signInRotateRestoreAndSignOut(realm: Configuration.Realm) async throws {
        let issuer = try LiveIssuer()
        defer { issuer.stop() }
        let storage = FakeStorage(), elapsed = Box(Duration.zero), browser = RedirectBrowser()
        let client = client(realm, issuer, storage, elapsed, browser)
        let url = client.configuration.endpoint("userinfo")
        let session = try await client.signIn()
        #expect(session.subject == realm.rawValue + "-alice")
        #expect(try await client.validate())

        let old = try await client.accessToken(for: url)
        elapsed.set(.seconds(115))
        async let first = client.accessToken(for: url)
        async let second = client.accessToken(for: url)
        let renewed = try await first
        #expect(try await second == renewed && renewed != old)
        #expect(try await status(client.configuration, old) == 401)
        #expect(try await status(client.configuration, renewed) == 200)
        // The other realm does not know this session.
        let other = Configuration.demo(realm == .east ? .west : .east, port: issuer.port)
        #expect(try await status(other, renewed) == 401)

        let next = self.client(realm, issuer, storage)
        #expect(try await next.restore() == session)
        let current = try await next.accessToken(for: url)
        try await next.signOut()
        #expect(try await status(client.configuration, current) == 401)
        #expect(storage.session.get() == nil)
        #expect(try await client.validate() == false)
    }

    @Test func administrativeActionsEndOnlyTheAffectedRealm() async throws {
        let issuer = try LiveIssuer()
        defer { issuer.stop() }
        let east = client(.east, issuer, FakeStorage()), west = client(.west, issuer, FakeStorage())
        _ = try await east.signIn()
        _ = try await west.signIn()
        try issuer.operate("rotate east keys")
        #expect(try await east.validate())
        try issuer.operate("disable east east-native")
        #expect(try await east.validate() == false)
        #expect(try await west.validate())
        await #expect(throws: AuthikaError.denied) { try await east.signIn() }
        try issuer.operate("enable east east-native")
        // Two keys are published now.
        #expect(try await east.signIn().subject == "east-alice")
        try issuer.operate("disable west realm")
        #expect(try await west.validate() == false)
        #expect(try await east.validate())
    }

    @Test func outageAndRestart() async throws {
        let issuer = try LiveIssuer()
        let storage = FakeStorage()
        let client = client(.east, issuer, storage)
        _ = try await client.signIn()
        issuer.stop()
        await #expect(throws: AuthikaError.unavailable) { try await client.validate() }
        #expect(await client.session != nil)
        let next = self.client(.east, issuer, storage)
        await #expect(throws: AuthikaError.unavailable) { try await next.restore() }
        #expect(storage.session.get() != nil)
        await #expect(throws: AuthikaError.signOutUnconfirmed) { try await next.signOut() }
        #expect(storage.session.get() == nil)
    }

    @Test func transportRefusesRedirectsAndHidesNothing() async throws {
        let issuer = try LiveIssuer()
        defer { issuer.stop() }
        let configuration = Configuration.demo(.east, port: issuer.port)
        let attempt = try Authorization(configuration, cryptography: testCryptography)
        #expect(try await NetworkTransport().send(URLRequest(url: attempt.url)).status == 303)
        #expect(try await NetworkTransport().send(URLRequest(url: configuration.endpoint("missing"))).status == 404)
    }
}
#endif
