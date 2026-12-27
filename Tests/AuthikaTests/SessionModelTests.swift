import Foundation
import Testing
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
@testable import Authika
@testable import AuthikaUI

@MainActor
@Suite struct SessionModelTests {
    @Test func lifecycle() async throws {
        let f = Fixture()
        let model = SessionModel(client: f.client)
        #expect(model.state == .loading)
        await model.start()
        #expect(model.state == .signedOut && model.problem == nil)
        await model.signIn()
        let session = Session(subject: "east-alice", issuer: f.issuer.configuration.issuer)
        #expect(model.state == .signedIn(session))
        await model.validate()
        #expect(model.state == .signedIn(session))
        // A second interface restores the same session.
        let next = SessionModel(client: f.relaunched())
        await next.start()
        #expect(next.state == .signedIn(session))
        await next.signOut()
        #expect(next.state == .signedOut && next.problem == nil && !f.issuer.alive)
        // The first one notices when it is checked.
        await model.validate()
        #expect(model.state == .signedOut && model.problem == .sessionEnded)
    }

    @Test func cancellationIsNotAProblem() async {
        let f = Fixture()
        let model = SessionModel(client: f.client)
        await model.start()
        f.issuer.onBrowser.set { _, _ throws(AuthikaError) in throw .cancelled }
        await model.signIn()
        #expect(model.state == .signedOut && model.problem == nil)
        f.issuer.onBrowser.set { _, _ throws(AuthikaError) in throw .denied }
        await model.signIn()
        #expect(model.state == .signedOut && model.problem == .denied)
        f.issuer.onBrowser.set(nil)
        await model.signIn()
        #expect(model.problem == nil)
    }

    @Test func outageAtLaunchCanBeRetriedOrDiscarded() async throws {
        let f = Fixture()
        _ = try await f.client.signIn()
        f.issuer.before.set { _ throws(TransportError) in throw .notSent }
        let model = SessionModel(client: f.relaunched())
        await model.start()
        #expect(model.state == .unavailable && model.problem == .unavailable)
        await model.signIn()
        #expect(model.state == .unavailable)
        f.issuer.before.set(nil)
        await model.start()
        guard case .signedIn = model.state else { Issue.record("not restored"); return }

        f.issuer.before.set { _ throws(TransportError) in throw .notSent }
        await model.validate()
        guard case .signedIn = model.state else { Issue.record("outage ended the session"); return }
        await model.signOut()
        #expect(model.state == .signedOut && model.problem == .signOutUnconfirmed)
        f.issuer.before.set(nil)
        await model.signOut()
        #expect(model.problem == nil && !f.issuer.alive)
    }

    @Test func signOutDuringSignInWins() async {
        let f = Fixture()
        let model = SessionModel(client: f.client)
        await model.start()
        let gate = Gate()
        f.issuer.onBrowser.set { _, callback in await gate.pass(); return callback }
        let task = Task { await model.signIn() }
        #expect(await eventually { await gate.arrivals == 1 })
        #expect(model.state == .signingIn)
        await model.signOut()
        await gate.release()
        await task.value
        #expect(model.state == .signedOut && model.problem == nil)
    }

    @Test func lateValidationCannotEndTheNextSession() async {
        let f = Fixture()
        let model = SessionModel(client: f.client)
        await model.start()
        await model.signIn()
        let gate = Gate()
        f.issuer.before.set { request in
            if request.url!.lastPathComponent == "userinfo" { await gate.pass() }
            return nil
        }
        let check = Task { await model.validate() }
        #expect(await eventually { await gate.arrivals == 1 })
        await model.signOut()
        await model.signIn()
        let next = model.state
        await gate.release()
        await check.value
        #expect(model.state == next && next != .signedOut && model.problem == nil)
        #expect(await f.client.session != nil)
    }

    @Test func aSessionLostWhileValidatingIsShown() async {
        let f = Fixture()
        let model = SessionModel(client: f.client)
        await model.start()
        await model.signIn()
        // Locked storage keeps the session. A failed save ends it.
        f.elapsed.set(.seconds(120))
        f.storage.failures.set(["load"])
        await model.validate()
        #expect(model.state != .signedOut)
        f.storage.failures.set(["save"])
        await model.validate()
        #expect(await f.client.session == nil)
        #expect(model.state == .signedOut && model.problem == .storageUnavailable)
        f.storage.failures.set([])
        await model.signIn()
        #expect(model.state != .signedOut)
    }
}
