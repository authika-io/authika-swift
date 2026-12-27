import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// The signed-in person. It holds no credentials.
public struct Session: Sendable, Hashable {
    /// The issuer's stable identifier. Unique only together with the issuer.
    public let subject: String
    public let issuer: String
}

/// Signs one person in at one realm and keeps that session.
///
/// Create one client per realm and share it, because two clients for the same
/// realm would compete for one stored refresh token.
public actor AuthikaClient {
    public nonisolated let configuration: Configuration
    private let browser: any Browser
    private let storage: any SessionStorage
    private let transport: any Transport
    private let cryptography: any Cryptography
    private let clock: @Sendable () -> ContinuousClock.Instant

    private struct Active {
        let session: Session
        var refreshToken: Secret
        var access: (token: Secret, expires: ContinuousClock.Instant)?
    }

    private struct Tokens {
        let access: Secret
        let refresh: Secret
        let id: Secret?
        let expires: ContinuousClock.Instant
    }

    private var active: Active?
    /// Changes whenever a session starts or ends. Work that finishes under an
    /// older value must not install its result.
    private var generation = 0
    private var signingIn: Task<Session, any Error>?
    private var restoring: Task<Session?, any Error>?
    private var renewing: (generation: Int, task: Task<Secret, any Error>)?
    private var signingOut: Task<Void, any Error>?
    /// Grants the issuer has not confirmed as revoked.
    private var unrevoked: Set<Secret> = []

    package init(
        configuration: Configuration, browser: any Browser, storage: any SessionStorage,
        transport: any Transport, cryptography: any Cryptography,
        clock: @escaping @Sendable () -> ContinuousClock.Instant = { ContinuousClock.now }
    ) {
        self.configuration = configuration
        self.browser = browser
        self.storage = storage
        self.transport = transport
        self.cryptography = cryptography
        self.clock = clock
    }

    #if canImport(AuthenticationServices) && canImport(Security)
    /// Uses the system browser and the Keychain.
    ///
    /// - Parameter sharesBrowserSession: By default the browser starts without
    ///   cookies and forgets them afterwards. Pass true to share the person's
    ///   browser session. The system then asks for permission first.
    public init(configuration: Configuration, sharesBrowserSession: Bool = false) {
        self.init(
            configuration: configuration, browser: SystemBrowser(ephemeral: !sharesBrowserSession),
            storage: KeychainStorage(configuration), transport: NetworkTransport(),
            cryptography: AppleCryptography())
    }
    #endif

    /// The current session, without asking the issuer.
    public var session: Session? { active?.session }

    // MARK: Sign-in

    /// Opens the system browser. Concurrent calls share one attempt.
    public func signIn() async throws -> Session {
        if let signingIn { return try await signingIn.value }
        guard active == nil, restoring == nil else { throw AuthikaError.alreadySignedIn }
        generation += 1
        let current = generation
        let task = Task { try await performSignIn(current) }
        signingIn = task
        defer { signingIn = nil }
        return try await task.value
    }

    /// Ends a running sign-in. Its callers receive `cancelled`.
    public func cancelSignIn() {
        signingIn?.cancel()
    }

    private func performSignIn(_ current: Int) async throws -> Session {
        // Find out before the person signs in that the result can be kept.
        let previous = try stored()
        let attempt = try Authorization(configuration, cryptography: cryptography)
        let callback = try await browser.authenticate(
            attempt.url, callbackScheme: configuration.callbackScheme)
        guard !Task.isCancelled else { throw AuthikaError.cancelled }
        let code = try attempt.code(from: callback)
        let tokens = try await exchange(code, attempt)
        do {
            let subject = try await verify(tokens, attempt)
            guard current == generation, !Task.isCancelled else { throw AuthikaError.cancelled }
            try save(tokens.refresh, subject: subject)
            let session = Session(subject: subject, issuer: configuration.issuer)
            active = Active(
                session: session, refreshToken: tokens.refresh, access: (tokens.access, tokens.expires))
            // The new grant replaced one that was never restored.
            if let previous { abandon(previous.refreshToken) }
            return session
        } catch {
            // Do not leave a grant behind that nobody can use.
            abandon(tokens.refresh)
            throw error
        }
    }

    private func exchange(_ code: Secret, _ attempt: Authorization) async throws -> Tokens {
        let started = clock()
        let response: Response
        do {
            response = try await transport.send(form("token", [
                ("grant_type", "authorization_code"), ("code", code.value),
                ("code_verifier", attempt.verifier.value), ("redirect_uri", configuration.redirectURI),
            ]))
        } catch {
            throw Task.isCancelled ? AuthikaError.cancelled : AuthikaError.unavailable
        }
        switch response.status {
        case 200: return try tokens(response, since: started)
        case 400, 401: throw AuthikaError.denied
        default: throw AuthikaError.unavailable
        }
    }

    private func verify(_ tokens: Tokens, _ attempt: Authorization) async throws -> String {
        guard let id = tokens.id else { throw AuthikaError.invalidToken }
        guard let keys = try? await transport.send(URLRequest(url: configuration.endpoint("keys"))),
              keys.status == 200
        else { throw Task.isCancelled ? AuthikaError.cancelled : AuthikaError.unavailable }
        return try IDToken(configuration: configuration, cryptography: cryptography)
            .subject(of: id, nonce: attempt.nonce, keys: keys.body, now: Date())
    }

    // MARK: Restore

    /// Continues the stored session after a launch, or returns nil.
    ///
    /// The issuer must confirm the session first. When it cannot be reached
    /// this throws `unavailable` and keeps the stored session for a later try.
    public func restore() async throws -> Session? {
        if let signingIn { return try await signingIn.value }
        if let restoring { return try await restoring.value }
        if let active { return active.session }
        let task = Task { try await performRestore() }
        restoring = task
        defer { restoring = nil }
        return try await task.value
    }

    private func performRestore() async throws -> Session? {
        guard let stored = try stored() else { return nil }
        generation += 1
        let current = generation
        let session = Session(subject: stored.subject, issuer: configuration.issuer)
        active = Active(session: session, refreshToken: stored.refreshToken, access: nil)
        do {
            guard try await validate() else { return nil }
            return current == generation ? session : nil
        } catch {
            guard current == generation else { return nil }
            // Not confirmed, so not signed in. The Keychain keeps the session.
            generation += 1
            active = nil
            throw error
        }
    }

    // MARK: Use

    /// Returns the bearer token for a request to the issuer, renewing it when
    /// it is about to expire. Any other destination is refused. Do not store
    /// or log the result.
    public func accessToken(for url: URL) async throws -> String {
        guard configuration.owns(url) else { throw AuthikaError.foreignURL }
        return try await bearer().value
    }

    /// Asks the issuer whether the session is still valid. Returns false after
    /// it ended, for example because an administrator disabled the account.
    public func validate() async throws -> Bool {
        do {
            for attempt in 0..<2 {
                let current = generation
                let token = try await bearer()
                guard let expected = active?.session.subject, current == generation else { return false }
                var request = URLRequest(url: configuration.endpoint("userinfo"))
                request.setValue("Bearer " + token.value, forHTTPHeaderField: "Authorization")
                guard let response = try? await transport.send(request) else { throw AuthikaError.unavailable }
                guard current == generation else { return false }
                switch response.status {
                case 200:
                    struct Profile: Decodable { let sub: String }
                    if (try? JSONDecoder().decode(Profile.self, from: response.body))?.sub == expected { return true }
                    // The issuer answered for somebody else. Trust nothing.
                    end()
                    return false
                case 401 where attempt == 0:
                    // The access token may have expired early. Another caller
                    // may also have replaced it already.
                    if active?.access?.token == token { active?.access = nil }
                case 401, 404:
                    end()
                    return false
                default:
                    throw AuthikaError.unavailable
                }
            }
            return false
        } catch AuthikaError.sessionEnded, AuthikaError.notSignedIn {
            return false
        }
    }

    private func bearer() async throws -> Secret {
        guard let active else { throw AuthikaError.notSignedIn }
        if let access = active.access, access.expires > clock().advanced(by: .seconds(10)) { return access.token }
        // A refresh token works once. Concurrent callers must share its use.
        if let renewing, renewing.generation == generation { return try await renewing.task.value }
        let current = generation
        // An independent task, so a cancelled caller cannot lose the new tokens.
        let task = Task { try await renew(current) }
        renewing = (current, task)
        defer { if renewing?.generation == current { renewing = nil } }
        return try await task.value
    }

    private func renew(_ current: Int) async throws -> Secret {
        guard current == generation, let active else { throw AuthikaError.sessionEnded }
        // Read first. While storage is locked the new token could not be saved,
        // and the old one would be spent.
        guard let stored = try stored(), stored.subject == active.session.subject else {
            end()
            throw AuthikaError.sessionEnded
        }
        let old = stored.refreshToken
        let started = clock()
        let response: Response
        do {
            response = try await transport.send(form("token", [
                ("grant_type", "refresh_token"), ("refresh_token", old.value),
            ]))
        } catch TransportError.notSent {
            throw current == generation ? AuthikaError.unavailable : AuthikaError.sessionEnded
        } catch {
            // The old token may be spent, and the issuer treats a second use
            // as theft. Sign in again instead of retrying.
            if current == generation { end() }
            throw AuthikaError.sessionEnded
        }
        // Signing out revoked this grant together with its successors.
        guard current == generation else { throw AuthikaError.sessionEnded }
        // Admission control answers before it reads the token.
        if response.status == 429 { throw AuthikaError.unavailable }
        guard response.status == 200, let tokens = try? tokens(response, since: started), tokens.refresh != old else {
            end()
            throw AuthikaError.sessionEnded
        }
        self.active?.refreshToken = tokens.refresh
        do {
            try save(tokens.refresh, subject: active.session.subject)
        } catch {
            end()
            throw error
        }
        self.active?.access = (tokens.access, tokens.expires)
        return tokens.access
    }

    // MARK: Sign-out

    /// Ends the session here at once, then revokes it at the issuer.
    ///
    /// `signOutUnconfirmed` means that the issuer did not answer. The session
    /// is gone from this device. Calling this again retries the revocation.
    public func signOut() async throws {
        signingIn?.cancel()
        var failed = false
        if let active {
            unrevoked.insert(active.refreshToken)
        } else {
            do {
                if let stored = try stored() { unrevoked.insert(stored.refreshToken) }
            } catch {
                failed = true
            }
        }
        active = nil
        generation += 1
        do { try storage.delete() } catch { failed = true }

        let previous = signingOut
        let task = Task {
            _ = try? await previous?.value
            try await revokeAll()
        }
        signingOut = task
        try await task.value
        if failed { throw AuthikaError.storageUnavailable }
    }

    private func revokeAll() async throws {
        for token in unrevoked where await revoke(token) { unrevoked.remove(token) }
        if !unrevoked.isEmpty { throw AuthikaError.signOutUnconfirmed }
    }

    /// The issuer accepts current and spent refresh tokens and ends the whole
    /// grant. This also covers a renewal that is still under way.
    private func revoke(_ token: Secret) async -> Bool {
        let response = try? await transport.send(form("revoke", [("token", token.value)]))
        // A disabled realm (404) or client (400) has already dropped its grants.
        return response.map { [200, 400, 404].contains($0.status) } ?? false
    }

    /// Ends the session after a failure. Revocation is attempted once.
    private func end() {
        if let token = active?.refreshToken { abandon(token) }
        active = nil
        generation += 1
        // A record that survives holds a spent or revoked token.
        try? storage.delete()
    }

    private func abandon(_ token: Secret) {
        // Independent of the caller, which may already be cancelled.
        Task { _ = await revoke(token) }
    }

    // MARK: Helpers

    private func stored() throws -> StoredSession? {
        let stored: StoredSession?
        do { stored = try storage.load() } catch { throw AuthikaError.storageUnavailable }
        guard let stored, stored.issuer == configuration.issuer, stored.clientID == configuration.clientID,
              stored.refreshToken.isWellFormed
        else { return nil }
        return stored
    }

    private func save(_ token: Secret, subject: String) throws {
        do {
            try storage.save(StoredSession(
                issuer: configuration.issuer, clientID: configuration.clientID,
                subject: subject, refreshToken: token))
        } catch {
            throw AuthikaError.storageUnavailable
        }
    }

    private func form(_ endpoint: String, _ fields: [(String, String)]) -> URLRequest {
        var request = URLRequest(url: configuration.endpoint(endpoint))
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.httpBody = Data(Form.encode([("client_id", configuration.clientID)] + fields).utf8)
        return request
    }

    private func tokens(_ response: Response, since started: ContinuousClock.Instant) throws -> Tokens {
        struct Body: Decodable {
            let access_token, refresh_token: Secret
            let token_type: String
            let expires_in: Int
            let id_token: Secret?
        }
        guard let body = try? JSONDecoder().decode(Body.self, from: response.body),
              body.token_type == "Bearer", body.access_token.isWellFormed, body.refresh_token.isWellFormed,
              (1...3600).contains(body.expires_in)
        else { throw AuthikaError.invalidToken }
        return Tokens(
            access: body.access_token, refresh: body.refresh_token, id: body.id_token,
            expires: started.advanced(by: .seconds(body.expires_in)))
    }
}
