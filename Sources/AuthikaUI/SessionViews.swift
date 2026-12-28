#if canImport(SwiftUI)
import Authika
import SwiftUI

/// The words the components show. The defaults are looked up in the app's
/// own string catalog, so an app can translate them without code.
public struct SessionText: Sendable {
    public var title: LocalizedStringResource = "Sign in to continue"
    public var signIn: LocalizedStringResource = "Sign in"
    public var signOut: LocalizedStringResource = "Sign out"
    public var cancel: LocalizedStringResource = "Cancel"
    public var retry: LocalizedStringResource = "Try again"
    public var retrySignOut: LocalizedStringResource = "Finish signing out"
    public var loading: LocalizedStringResource = "Checking your session"
    public var signingIn: LocalizedStringResource = "Waiting for the browser"

    public init() {}

    /// Explains a problem in terms of what the person can do.
    public func explanation(of problem: AuthikaError) -> LocalizedStringResource {
        switch problem {
        case .unavailable: "The service can't be reached. Check your connection and try again."
        case .denied: "Sign-in was refused."
        case .sessionEnded: "Your session has ended. Sign in again."
        case .storageUnavailable: "Secure storage isn't available. Unlock your device and try again."
        case .browserUnavailable: "The browser couldn't open. Try again."
        case .signOutUnconfirmed: "You're signed out on this device, but the service didn't confirm it."
        default: "Something went wrong during sign-in. Try again."
        }
    }
}

/// Shows its content only during a session, and otherwise what the person
/// needs to get one.
///
/// This controls the interface only. The issuer must authorize every request.
public struct SessionGate<Content: View>: View {
    private let model: SessionModel
    private let text: SessionText
    private let content: (Session) -> Content
    @Environment(\.scenePhase) private var scenePhase

    public init(
        _ model: SessionModel, text: SessionText = SessionText(),
        @ViewBuilder content: @escaping (Session) -> Content
    ) {
        self.model = model
        self.text = text
        self.content = content
    }

    public var body: some View {
        // A stable container. The tasks below must not restart when the state changes.
        ZStack {
            switch model.state {
            case .loading:
                ProgressView { Text(text.loading) }
                    .accessibilityIdentifier("authika.loading")
            case .signedIn(let session):
                content(session)
            case .signedOut, .signingIn, .unavailable:
                SignInView(model, text: text)
            }
        }
        .task { await model.start() }
        .onChange(of: scenePhase) { _, phase in
            guard phase == .active else { return }
            Task {
                if model.state == .unavailable { await model.start() } else { await model.validate() }
            }
        }
        .onChange(of: model.problem) { _, problem in
            guard let problem else { return }
            // VoiceOver does not notice text that appears elsewhere on screen.
            AccessibilityNotification.Announcement(String(localized: text.explanation(of: problem))).post()
        }
    }
}

/// The sign-in screen with progress, problems and a way to retry. It asks for
/// no credentials, because sign-in happens in the system browser.
public struct SignInView: View {
    private let model: SessionModel
    private let text: SessionText

    public init(_ model: SessionModel, text: SessionText = SessionText()) {
        self.model = model
        self.text = text
    }

    public var body: some View {
        // Scrolls when large text does not fit.
        ScrollView {
            VStack(spacing: 20) {
                Text(text.title)
                    .font(.title2.bold())
                    .accessibilityAddTraits(.isHeader)
                if let problem = model.problem {
                    Label { Text(text.explanation(of: problem)) } icon: {
                        Image(systemName: "exclamationmark.triangle").accessibilityHidden(true)
                    }
                    .accessibilityIdentifier("authika.problem")
                }
                actions
            }
            .multilineTextAlignment(.center)
            .frame(maxWidth: .infinity)
            .padding()
        }
        .defaultScrollAnchor(.center)
    }

    @ViewBuilder private var actions: some View {
        switch model.state {
        case .signingIn:
            ProgressView { Text(text.signingIn) }
            Button { Task { await model.cancelSignIn() } } label: { Text(text.cancel) }
                .accessibilityIdentifier("authika.cancel")
        case .unavailable:
            Button { Task { await model.start() } } label: { Text(text.retry) }
                .prominent()
                .accessibilityIdentifier("authika.retry")
            SignOutButton(model, text: text)
        default:
            Button { Task { await model.signIn() } } label: { Text(text.signIn) }
                .prominent()
                .accessibilityIdentifier("authika.sign-in")
            if model.problem == .signOutUnconfirmed {
                Button { Task { await model.signOut() } } label: { Text(text.retrySignOut) }
                    .accessibilityIdentifier("authika.retry-sign-out")
            }
        }
    }
}

private extension View {
    /// The main action of a screen. White on the default blue has a contrast
    /// of only 4:1, which is enough for large bold text but not for body text.
    func prominent() -> some View {
        font(.title3.bold()).controlSize(.large).buttonStyle(.borderedProminent)
    }
}

/// Ends the session on this device at once and at the issuer.
public struct SignOutButton: View {
    private let model: SessionModel
    private let text: SessionText

    public init(_ model: SessionModel, text: SessionText = SessionText()) {
        self.model = model
        self.text = text
    }

    public var body: some View {
        Button(role: .destructive) { Task { await model.signOut() } } label: { Text(text.signOut) }
            .accessibilityIdentifier("authika.sign-out")
    }
}
#endif
