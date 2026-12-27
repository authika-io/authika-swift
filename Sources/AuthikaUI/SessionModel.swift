import Authika
import Observation

/// Observable session state for user interfaces. It holds no credentials.
@MainActor
@Observable
public final class SessionModel {
    public enum State: Sendable, Equatable {
        /// The stored session is being checked.
        case loading
        case signedOut
        case signingIn
        case signedIn(Session)
        /// A stored session exists but could not be confirmed yet.
        case unavailable
    }

    public private(set) var state = State.loading
    /// The last problem worth telling the person about.
    public private(set) var problem: AuthikaError?

    @ObservationIgnored public let client: AuthikaClient
    @ObservationIgnored private var starting = false
    @ObservationIgnored private var validating = false
    /// Tells sessions of the same person apart.
    @ObservationIgnored private var lifecycle = 0

    public init(client: AuthikaClient) {
        self.client = client
    }

    /// Restores the stored session. Call it when the interface appears and to
    /// retry from `unavailable`. Other calls do nothing.
    public func start() async {
        guard !starting, state == .loading || state == .unavailable else { return }
        starting = true
        defer { starting = false }
        state = .loading
        problem = nil
        do {
            let session = try await client.restore()
            guard state == .loading else { return }
            state = session.map(State.signedIn) ?? .signedOut
        } catch {
            guard state == .loading else { return }
            state = .unavailable
            problem = Self.problem(error)
        }
    }

    public func signIn() async {
        guard state == .signedOut else { return }
        state = .signingIn
        problem = nil
        do {
            let session = try await client.signIn()
            guard state == .signingIn else { return }
            state = .signedIn(session)
        } catch {
            guard state == .signingIn else { return }
            state = .signedOut
            // Closing the browser is a choice, not a problem.
            let reason = Self.problem(error)
            problem = reason == .cancelled ? nil : reason
        }
    }

    public func cancelSignIn() async {
        await client.cancelSignIn()
    }

    /// Checks the session, for example when the app becomes active. An outage
    /// keeps the interface as it is, because every request is still authorized
    /// by the issuer.
    public func validate() async {
        guard case .signedIn = state, !validating else { return }
        validating = true
        defer { validating = false }
        let current = lifecycle
        var reason = AuthikaError.sessionEnded
        do {
            if try await client.validate() { return }
        } catch {
            reason = Self.problem(error)
        }
        // An error can also mean that the client had to end the session.
        guard await client.session == nil, current == lifecycle else { return }
        lifecycle += 1
        state = .signedOut
        problem = reason
    }

    /// Ends the session. Also retries after `signOutUnconfirmed`, and discards
    /// a stored session that is `unavailable`.
    public func signOut() async {
        lifecycle += 1
        state = .signedOut
        problem = nil
        do {
            try await client.signOut()
        } catch {
            guard state == .signedOut else { return }
            problem = Self.problem(error)
        }
    }

    private static func problem(_ error: any Error) -> AuthikaError {
        error as? AuthikaError ?? .unavailable
    }
}
