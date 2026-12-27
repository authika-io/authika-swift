/// Why an operation failed. Cases carry no server text, URL or credential,
/// so an error is safe to log.
public enum AuthikaError: Error, Sendable, Equatable, CaseIterable {
    /// The person closed the browser, or the app cancelled the sign-in.
    case cancelled
    /// The issuer refused the sign-in.
    case denied
    /// The callback does not belong to this sign-in.
    case invalidCallback
    /// The issuer's tokens or keys failed validation.
    case invalidToken
    /// The system browser could not open.
    case browserUnavailable
    /// The issuer could not be reached or is overloaded. Try again later.
    case unavailable
    /// Protected storage cannot be read or written, for example while the
    /// device is locked.
    case storageUnavailable
    /// The session is over. Sign in again.
    case sessionEnded
    /// There is no session.
    case notSignedIn
    /// Sign out before signing in again.
    case alreadySignedIn
    /// The URL is outside the issuer, so it must not receive the bearer.
    case foreignURL
    /// The session ended here, but the issuer did not confirm it. Calling
    /// `signOut()` again retries.
    case signOutUnconfirmed
}
