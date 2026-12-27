import Foundation
import Testing
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
@testable import Authika

@Suite struct ClientTests {
    // MARK: Sign-in

    @Test func signInStoresOnlyTheRefreshToken() async throws {
        let f = Fixture()
        #expect(try await f.client.restore() == nil)
        let session = try await f.client.signIn()
        #expect(session == Session(subject: "east-alice", issuer: "http://127.0.0.1:8081/east"))
        #expect(await f.client.session == session)
        #expect(f.storage.session.get()?.refreshToken.value == "refresh-1")
        #expect(try await f.token() == "access-1")
        await #expect(throws: AuthikaError.alreadySignedIn) { try await f.client.signIn() }
        #expect(f.issuer.requests == ["token", "keys"])
    }

    @Test func concurrentSignInsShareOneBrowser() async throws {
        let f = Fixture()
        async let first = f.client.signIn()
        async let second = f.client.signIn()
        async let third = f.client.signIn()
        #expect(try await Set([first, second, third]).count == 1)
        #expect(f.issuer.state.get().opened == 1)
    }

    @Test func closingTheBrowserLeavesNoTrace() async throws {
        let f = Fixture()
        f.issuer.onBrowser.set { _, _ throws(AuthikaError) in throw .cancelled }
        await #expect(throws: AuthikaError.cancelled) { try await f.client.signIn() }
        #expect(f.issuer.requests.isEmpty && f.storage.session.get() == nil)
        // The next attempt works.
        f.issuer.onBrowser.set(nil)
        _ = try await f.client.signIn()
    }

    @Test func foreignCallbacksNeverReachTheTokenEndpoint() async throws {
        let f = Fixture()
        f.issuer.onBrowser.set { _, callback in
            URL(string: callback.absoluteString.replacingOccurrences(of: "state=", with: "state=x"))!
        }
        await #expect(throws: AuthikaError.invalidCallback) { try await f.client.signIn() }
        #expect(f.issuer.requests.isEmpty)
        // A callback of an earlier attempt is refused as well.
        let old = Box<URL?>(nil)
        f.issuer.onBrowser.set { _, callback throws(AuthikaError) in old.set(callback); throw .cancelled }
        await #expect(throws: AuthikaError.cancelled) { try await f.client.signIn() }
        f.issuer.onBrowser.set { _, _ in old.get()! }
        await #expect(throws: AuthikaError.invalidCallback) { try await f.client.signIn() }
        #expect(f.issuer.requests.isEmpty)
    }

    @Test(arguments: ["iss", "aud", "nonce"])
    func rejectedIDTokenRevokesTheGrant(claim: String) async throws {
        let f = Fixture()
        f.issuer.claims.set([claim: "other"])
        await #expect(throws: AuthikaError.invalidToken) { try await f.client.signIn() }
        #expect(await f.client.session == nil && f.storage.session.get() == nil)
        #expect(await eventually { !f.issuer.alive })
    }

    @Test func cancellingDuringTheExchangeRevokesTheGrant() async throws {
        let f = Fixture()
        let gate = Gate()
        f.issuer.before.set { request in
            if request.url!.lastPathComponent == "keys" { await gate.pass() }
            return nil
        }
        let task = Task { try await f.client.signIn() }
        #expect(await eventually { await gate.arrivals == 1 })
        await f.client.cancelSignIn()
        await gate.release()
        await #expect(throws: AuthikaError.cancelled) { try await task.value }
        #expect(await f.client.session == nil && f.storage.session.get() == nil)
        #expect(await eventually { !f.issuer.alive })
    }

    @Test func lockedStorageStopsBeforeTheBrowser() async throws {
        let f = Fixture()
        f.storage.failures.set(["load"])
        await #expect(throws: AuthikaError.storageUnavailable) { try await f.client.signIn() }
        #expect(f.issuer.state.get().opened == 0)
        // Storage that fails later must not leave a grant behind.
        f.storage.failures.set(["save"])
        await #expect(throws: AuthikaError.storageUnavailable) { try await f.client.signIn() }
        #expect(await f.client.session == nil)
        #expect(await eventually { !f.issuer.alive })
    }

    @Test func outageDuringSignInIsReported() async throws {
        let f = Fixture()
        f.issuer.before.set { _ throws(TransportError) in throw .notSent }
        await #expect(throws: AuthikaError.unavailable) { try await f.client.signIn() }
        f.issuer.before.set { _ in Response(status: 429) }
        await #expect(throws: AuthikaError.unavailable) { try await f.client.signIn() }
        f.issuer.before.set { _ in Response(status: 400) }
        await #expect(throws: AuthikaError.denied) { try await f.client.signIn() }
        f.issuer.before.set { _ in Response(status: 200, body: Data("{}".utf8)) }
        await #expect(throws: AuthikaError.invalidToken) { try await f.client.signIn() }
        #expect(await f.client.session == nil && f.storage.session.get() == nil)
    }

    // MARK: Rotation

    @Test func concurrentCallersShareOneRotation() async throws {
        let f = Fixture()
        _ = try await f.client.signIn()
        f.elapsed.set(.seconds(111))
        let tokens = try await withThrowingTaskGroup(of: String.self) { group in
            for _ in 0..<20 { group.addTask { try await f.token() } }
            return try await group.reduce(into: Set()) { $0.insert($1) }
        }
        #expect(tokens == ["access-2"])
        #expect(f.issuer.requests.filter { $0 == "token" }.count == 2)
        #expect(f.storage.session.get()?.refreshToken.value == "refresh-2")
        #expect(try await f.client.validate())
    }

    @Test func aCancelledCallerDoesNotLoseTheRotation() async throws {
        let f = Fixture()
        _ = try await f.client.signIn()
        f.elapsed.set(.seconds(120))
        let gate = Gate()
        f.issuer.before.set { _ in await gate.pass(); return nil }
        let task = Task { try await f.token() }
        #expect(await eventually { await gate.arrivals == 1 })
        task.cancel()
        await gate.release()
        _ = try? await task.value
        #expect(await eventually { f.storage.session.get()?.refreshToken.value == "refresh-2" })
        #expect(try await f.token() == "access-2")
    }

    @Test func outageBeforeSendingKeepsTheSession() async throws {
        let f = Fixture()
        _ = try await f.client.signIn()
        f.elapsed.set(.seconds(120))
        f.issuer.before.set { _ throws(TransportError) in throw .notSent }
        await #expect(throws: AuthikaError.unavailable) { try await f.token() }
        f.issuer.before.set { _ in Response(status: 429) }
        await #expect(throws: AuthikaError.unavailable) { try await f.token() }
        #expect(f.storage.session.get()?.refreshToken.value == "refresh-1")
        f.issuer.before.set(nil)
        #expect(try await f.token() == "access-2")
    }

    @Test func aLostAnswerEndsTheSessionWithoutReplay() async throws {
        let f = Fixture()
        _ = try await f.client.signIn()
        f.elapsed.set(.seconds(120))
        f.issuer.after.set { request, response throws(TransportError) in
            if request.url!.lastPathComponent == "token" { throw .unknownOutcome }
            return response
        }
        await #expect(throws: AuthikaError.sessionEnded) { try await f.token() }
        #expect(await f.client.session == nil && f.storage.session.get() == nil)
        // The spent token still ends the successor that never arrived.
        #expect(await eventually { !f.issuer.alive })
        #expect(f.issuer.requests.filter { $0 == "token" }.count == 2)
        await #expect(throws: AuthikaError.notSignedIn) { try await f.token() }
    }

    @Test(arguments: [
        Response(status: 400), Response(status: 500), Response(status: 200, body: Data("[]".utf8)),
        Response(status: 200, body: json([
            "access_token": "a", "refresh_token": "refresh-1", "token_type": "Bearer", "expires_in": 120,
        ])),
        Response(status: 200, body: json([
            "access_token": "a\r\nX: y", "refresh_token": "b", "token_type": "Bearer", "expires_in": 120,
        ])),
    ])
    func unusableRotationAnswersEndTheSession(answer: Response) async throws {
        let f = Fixture()
        _ = try await f.client.signIn()
        f.elapsed.set(.seconds(120))
        f.issuer.before.set { $0.url!.lastPathComponent == "token" ? answer : nil }
        await #expect(throws: AuthikaError.sessionEnded) { try await f.token() }
        #expect(await f.client.session == nil && f.storage.session.get() == nil)
    }

    @Test func lockedStorageDoesNotSpendTheToken() async throws {
        let f = Fixture()
        _ = try await f.client.signIn()
        f.elapsed.set(.seconds(120))
        f.storage.failures.set(["load"])
        await #expect(throws: AuthikaError.storageUnavailable) { try await f.token() }
        #expect(f.issuer.requests == ["token", "keys"])
        f.storage.failures.set([])
        #expect(try await f.token() == "access-2")
        // A failure to save ends the session, because the stored token is spent.
        f.elapsed.set(.seconds(240))
        f.storage.failures.set(["save"])
        await #expect(throws: AuthikaError.storageUnavailable) { try await f.token() }
        #expect(await f.client.session == nil && f.storage.session.get() == nil)
        #expect(await eventually { !f.issuer.alive })
    }

    @Test func foreignURLsNeverReceiveTheBearer() async throws {
        let f = Fixture()
        _ = try await f.client.signIn()
        await #expect(throws: AuthikaError.foreignURL) {
            try await f.client.accessToken(for: URL(string: "http://127.0.0.1:8081/west/userinfo")!)
        }
    }

    // MARK: Restore and validation

    @Test func relaunchRestoresAndRotates() async throws {
        let f = Fixture()
        let session = try await f.client.signIn()
        let next = f.relaunched()
        async let first = next.restore()
        async let second = next.restore()
        #expect(try await first == session)
        #expect(try await second == session)
        #expect(f.storage.session.get()?.refreshToken.value == "refresh-2")
        #expect(f.issuer.requests.filter { $0 == "token" }.count == 2)
    }

    @Test func relaunchDuringAnOutageKeepsTheStoredSession() async throws {
        let f = Fixture()
        let session = try await f.client.signIn()
        let next = f.relaunched()
        f.issuer.before.set { _ throws(TransportError) in throw .notSent }
        await #expect(throws: AuthikaError.unavailable) { try await next.restore() }
        #expect(await next.session == nil)
        f.issuer.before.set(nil)
        #expect(try await next.restore() == session)
        // Locked storage behaves the same way.
        let third = f.relaunched()
        f.storage.failures.set(["load"])
        await #expect(throws: AuthikaError.storageUnavailable) { try await third.restore() }
        f.storage.failures.set([])
        #expect(try await third.restore() == session)
    }

    @Test func recordsOfAnotherRealmOrClientAreIgnored() async throws {
        for (issuer, client) in [("http://127.0.0.1:8081/west", "east-native"), ("http://127.0.0.1:8081/east", "east-web")] {
            let f = Fixture()
            f.storage.session.set(StoredSession(
                issuer: issuer, clientID: client, subject: "x", refreshToken: Secret("foreign")))
            #expect(try await f.client.restore() == nil)
            #expect(f.issuer.requests.isEmpty)
        }
    }

    @Test func revokedSessionsEndOnValidation() async throws {
        let f = Fixture()
        _ = try await f.client.signIn()
        #expect(try await f.client.validate())
        f.issuer.state.update { $0.access = nil; $0.refresh = [] }
        #expect(try await f.client.validate() == false)
        #expect(await f.client.session == nil && f.storage.session.get() == nil)
        #expect(try await f.client.validate() == false)
        #expect(try await f.relaunched().restore() == nil)
    }

    @Test func validationRenewsAnEarlyExpiredToken() async throws {
        let f = Fixture()
        _ = try await f.client.signIn()
        f.issuer.state.update { $0.access = "expired-early" }
        #expect(try await f.client.validate())
        #expect(try await f.token() == "access-2")
    }

    @Test func validationNeverTurnsAnOutageIntoASignOut() async throws {
        let f = Fixture()
        _ = try await f.client.signIn()
        for status in [429, 500, 503, 302] {
            f.issuer.before.set { _ in Response(status: status) }
            await #expect(throws: AuthikaError.unavailable) { try await f.client.validate() }
        }
        #expect(await f.client.session != nil)
    }

    @Test func anAnswerForSomebodyElseEndsTheSession() async throws {
        let f = Fixture()
        _ = try await f.client.signIn()
        f.issuer.before.set {
            $0.url!.lastPathComponent == "userinfo" ? Response(status: 200, body: json(["sub": "mallory"])) : nil
        }
        #expect(try await f.client.validate() == false)
        #expect(await f.client.session == nil && f.storage.session.get() == nil)
    }

    // MARK: Sign-out

    @Test func signOutErasesAndRevokes() async throws {
        let f = Fixture()
        _ = try await f.client.signIn()
        async let first: Void = f.client.signOut()
        async let second: Void = f.client.signOut()
        _ = try await (first, second)
        #expect(await f.client.session == nil && f.storage.session.get() == nil && !f.issuer.alive)
        await #expect(throws: AuthikaError.notSignedIn) { try await f.token() }
        // Signing in again starts a separate grant.
        _ = try await f.client.signIn()
        #expect(f.issuer.alive)
    }

    @Test func signOutDuringRotationWins() async throws {
        let f = Fixture()
        _ = try await f.client.signIn()
        f.elapsed.set(.seconds(120))
        let gate = Gate()
        f.issuer.before.set { request in
            if request.url!.lastPathComponent == "token" { await gate.pass() }
            return nil
        }
        let rotation = Task { try await f.token() }
        #expect(await eventually { await gate.arrivals == 1 })
        try await f.client.signOut()
        await gate.release()
        await #expect(throws: AuthikaError.sessionEnded) { try await rotation.value }
        #expect(await f.client.session == nil && f.storage.session.get() == nil && !f.issuer.alive)
    }

    @Test func signOutDuringSignInWins() async throws {
        let f = Fixture()
        let gate = Gate()
        f.issuer.onBrowser.set { _, callback in await gate.pass(); return callback }
        let task = Task { try await f.client.signIn() }
        #expect(await eventually { await gate.arrivals == 1 })
        try await f.client.signOut()
        await gate.release()
        await #expect(throws: AuthikaError.cancelled) { try await task.value }
        #expect(await f.client.session == nil && f.storage.session.get() == nil && !f.issuer.alive)
    }

    @Test func offlineSignOutCanBeRetried() async throws {
        let f = Fixture()
        _ = try await f.client.signIn()
        f.issuer.before.set { _ throws(TransportError) in throw .notSent }
        await #expect(throws: AuthikaError.signOutUnconfirmed) { try await f.client.signOut() }
        #expect(await f.client.session == nil && f.storage.session.get() == nil && f.issuer.alive)
        f.issuer.before.set(nil)
        try await f.client.signOut()
        #expect(!f.issuer.alive)
    }

    @Test func signOutStillRevokesWhenStorageIsLocked() async throws {
        let f = Fixture()
        _ = try await f.client.signIn()
        f.storage.failures.set(["load", "delete"])
        await #expect(throws: AuthikaError.storageUnavailable) { try await f.client.signOut() }
        #expect(await f.client.session == nil && !f.issuer.alive)
        // The record that could not be erased is worthless.
        f.storage.failures.set([])
        #expect(try await f.relaunched().restore() == nil)
        #expect(f.storage.session.get() == nil)
    }

    @Test func signOutAfterRelaunchRevokesTheStoredSession() async throws {
        let f = Fixture()
        _ = try await f.client.signIn()
        try await f.relaunched().signOut()
        #expect(f.storage.session.get() == nil && !f.issuer.alive)
    }
}
