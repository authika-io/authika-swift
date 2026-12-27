# Authika for iOS

A Swift SDK that signs people in through the system browser, keeps the session
in the Keychain and offers SwiftUI components. It needs iOS 17 or macOS 14 and
has no third-party dependencies.

> **Demo only.** The SDK talks only to the [synthetic issuer](https://github.com/authika-io/authika/blob/main/docs/oidc-demo.md)
> on the same Mac, with fictional users. It needs an independent security
> review before anyone uses it with real accounts.

## Try it

1. In a checkout of [authika](https://github.com/authika-io/authika), run
   `cargo run --locked --example oidc`.
2. Open `Example/AuthikaExample.xcodeproj` and run it in an iPhone simulator.
   A physical phone cannot reach the loopback issuer.

## Add it to an app

Add this package, then allow local networking in the app's `Info.plist`
(`NSAppTransportSecurity` > `NSAllowsLocalNetworking`), because the demo issuer
uses HTTP. The callback scheme needs no entry there.

```swift
import Authika
import AuthikaUI
import SwiftUI

@main
struct MyApp: App {
    @State private var model = SessionModel(client: AuthikaClient(configuration: .demo(.east)))

    var body: some Scene {
        WindowGroup {
            SessionGate(model) { session in
                Text("Hello, \(session.subject)")
                SignOutButton(model)
            }
        }
    }
}
```

`SessionGate` restores the session at launch, shows sign-in when there is none,
checks the session whenever the app becomes active and announces problems to
VoiceOver. `SignInView` and `SignOutButton` also work on their own.
To translate or reword the components, pass a `SessionText` or add its default
texts to your string catalog.

## Use the client directly

```swift
let client = AuthikaClient(configuration: .demo(.east))
let session = try await client.restore()          // nil without a stored session
let fresh = try await client.signIn()             // opens the system browser
var request = URLRequest(url: url)
let token = try await client.accessToken(for: url) // renews it when needed
request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
let active = try await client.validate()          // asks the issuer
try await client.signOut()
```

Create one client per realm and share it. Concurrent calls are safe: they share
one browser window and one token renewal.

| Error | What to do |
| --- | --- |
| `cancelled` | Nothing. The person closed the browser. |
| `unavailable` | Try again later. The session is kept. |
| `storageUnavailable` | Try again after the device is unlocked. |
| `sessionEnded`, `notSignedIn` | Sign in again. |
| `signOutUnconfirmed` | The device is signed out. Call `signOut()` again to retry the revocation. |
| `denied`, `invalidCallback`, `invalidToken` | The sign-in failed. Start a new one. |
| `foreignURL` | Send the token only to the issuer that granted it. |

Errors never contain server text, URLs or credentials. Never log the result of
`accessToken(for:)`. A session in the app only controls the interface. Every
API must check access itself.

[Design and limits](docs/design.md) explains the security decisions.

## Tests

```sh
swift test                                   # macOS or Linux
AUTHIKA_ISSUER=/path/to/oidc swift test      # also against the real issuer
bash Tests/simulator.sh /path/to/oidc result.xcresult   # macOS only
```

The first two need the `openssl` command. Without `AUTHIKA_ISSUER` the live
tests are skipped. The simulator tests cover the Keychain and the whole flow
through the system browser. They need port 8081.
