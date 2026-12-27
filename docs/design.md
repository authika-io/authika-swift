# Design and limits

For authika-io/authika issues [260](https://github.com/authika-io/authika/issues/260),
[261](https://github.com/authika-io/authika/issues/261),
[262](https://github.com/authika-io/authika/issues/262) and
[263](https://github.com/authika-io/authika/issues/263). It follows
[ADR 0003](https://github.com/authika-io/authika/blob/main/docs/adr/0003-protocol-security.md)
and the [SDK contract](https://github.com/authika-io/authika/blob/main/docs/sdk-contract.md).

## Sign-in

- `ASWebAuthenticationSession` opens the sign-in page. The app never sees a
  password. The system returns the callback only to the app that started the
  session, even if another app claims the same scheme.
- The browser session is ephemeral by default, so it shares no cookies.
- Each attempt has a new state, nonce and S256 verifier, in memory only. The
  callback must match the registered address, the state and the issuer exactly
  before anything is sent. An attempt accepts one callback.
- The ID token must have an RS256 signature by a key of the issuer, and the
  expected issuer, audience, nonce and lifetime. The clock of a device may
  differ by 60 seconds. This is wider than in the backend SDKs, because phones
  are less accurate. Keys are fetched for each sign-in and not cached.
- If anything fails after the issuer granted tokens, the SDK revokes them.

## Token storage

- Only the refresh token and the subject are stored. The access token stays in
  memory.
- The Keychain item is readable only while the device is unlocked. It is not
  synchronized and does not move to another device through a backup.
- Items are separate for each issuer and client, and a record of another realm
  is ignored.
- Before a renewal the SDK reads the Keychain. While it is locked, the renewal
  does not start, because the new token could not be saved.

| Event | Session on the device | Grant at the issuer |
| --- | --- | --- |
| Renewal not sent, or refused by a rate limit | Kept | Unchanged |
| Answer to a renewal lost | Ended | Revoked if reachable |
| New token cannot be saved | Ended | Revoked if reachable |
| Issuer rejects the token or names another person | Ended | Revoked if reachable |
| Launch while offline or locked | Kept, but not signed in until confirmed | Unchanged |
| Sign-out while offline | Ended | Active until a retry or its expiry |
| Sign-out while the Keychain is locked | Ended, and the leftover record is worthless | Revoked |

A lost answer ends the session because the issuer treats a second use of a
refresh token as theft.

## Limits

- Only the synthetic loopback issuer is supported. Production registration
  should prefer claimed HTTPS callbacks over a custom scheme.
- iOS can suspend the app during a renewal. The answer may then be lost, and
  the person has to sign in again.
- Keychain items survive deleting the app. A reinstalled app continues the
  session if the issuer still accepts it, for at most 30 minutes in the demo.
- App extensions and several clients for one realm in one app are unsupported.
- Swift cannot guarantee that a token is erased from memory.
- A test cannot lock a simulator. Locked storage is tested with a double.
