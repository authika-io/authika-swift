import Authika
import AuthikaUI
import SwiftUI

/// Signs a synthetic person in at the demo issuer on the same Mac.
@main
struct ExampleApp: App {
    @State private var model = SessionModel(client: AuthikaClient(configuration: .demo(.east, port: Self.port)))

    var body: some Scene {
        WindowGroup {
            SessionGate(model) { session in
                VStack(spacing: 20) {
                    Text(session.subject)
                        .font(.title2.bold())
                        .accessibilityIdentifier("subject")
                    SignOutButton(model)
                }
            }
        }
    }

    /// The flow tests point the app at a port without an issuer to cause an outage.
    private static var port: UInt16 {
        ProcessInfo.processInfo.environment["AUTHIKA_PORT"].flatMap(UInt16.init) ?? 8081
    }
}
