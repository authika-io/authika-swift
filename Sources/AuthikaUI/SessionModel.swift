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
        let before = state
        guard let valid = try? await client.validate(), !valid, state == before else { return }
        state = .signedOut
        problem = .sessionEnded
    }

    /// Ends the session. Also retries after `signOutUnconfirmed`, and discards
    /// a stored session that is `unavailable`.
    public func signOut() async {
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
