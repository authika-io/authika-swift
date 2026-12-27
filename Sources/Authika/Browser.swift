import Foundation

/// Opens the authorization URL and returns the callback that it produced.
package protocol Browser: Sendable {
    func authenticate(_ url: URL, callbackScheme: String) async throws(AuthikaError) -> URL
}

#if canImport(AuthenticationServices)
import AuthenticationServices
#if canImport(UIKit)
import UIKit
#else
import AppKit
#endif

/// The platform authentication session. The system returns the callback only
/// to the app that started it, even if another app claims the same scheme.
@MainActor
package final class SystemBrowser: NSObject, Browser, ASWebAuthenticationPresentationContextProviding {
    private let ephemeral: Bool
    private var session: ASWebAuthenticationSession?
    private var attempt = 0
    private var continuation: CheckedContinuation<Result<URL, AuthikaError>, Never>?

    nonisolated package init(ephemeral: Bool) {
        self.ephemeral = ephemeral
        super.init()
    }

    package func authenticate(_ url: URL, callbackScheme: String) async throws(AuthikaError) -> URL {
        guard continuation == nil else { throw .browserUnavailable }
        guard !Task.isCancelled else { throw .cancelled }
        let result = await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                self.continuation = continuation
                open(url, callbackScheme: callbackScheme)
            }
        } onCancel: {
            Task { @MainActor in self.cancel() }
        }
        return try result.get()
    }

    private func open(_ url: URL, callbackScheme: String) {
        // The system may call back on any queue, so the closure must not
        // inherit this actor.
        let current = attempt
        let session = ASWebAuthenticationSession(url: url, callbackURLScheme: callbackScheme) {
            @Sendable [weak self] callback, error in
            let result: Result<URL, AuthikaError> =
                if let callback {
                    .success(callback)
                } else if (error as? ASWebAuthenticationSessionError)?.code == .canceledLogin {
                    .failure(.cancelled)
                } else {
                    .failure(.browserUnavailable)
                }
            Task { @MainActor in self?.finish(result, attempt: current) }
        }
        session.presentationContextProvider = self
        session.prefersEphemeralWebBrowserSession = ephemeral
        self.session = session
        if !session.start() { finish(.failure(.browserUnavailable), attempt: current) }
    }

    private func cancel() {
        session?.cancel()
        // The system does not promise a callback after cancel().
        finish(.failure(.cancelled), attempt: attempt)
    }

    /// A late callback of a cancelled attempt must not end the next one.
    private func finish(_ result: Result<URL, AuthikaError>, attempt finished: Int) {
        guard finished == attempt else { return }
        attempt += 1
        continuation?.resume(returning: result)
        continuation = nil
        session = nil
    }

    package func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        #if canImport(UIKit)
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        let scene = scenes.first { $0.activationState == .foregroundActive } ?? scenes.first
        return scene?.keyWindow ?? scene.map(ASPresentationAnchor.init(windowScene:)) ?? ASPresentationAnchor()
        #else
        return NSApplication.shared.keyWindow ?? ASPresentationAnchor()
        #endif
    }
}
#endif
