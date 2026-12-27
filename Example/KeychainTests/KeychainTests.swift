import Foundation
import Security
import XCTest
@testable import Authika

/// Runs inside the example app, because the Keychain needs an app identity.
final class KeychainTests: XCTestCase {
    private let east = KeychainStorage(.demo(.east, port: 1))
    private let west = KeychainStorage(.demo(.west, port: 1))

    override func setUpWithError() throws { try clear() }
    override func tearDownWithError() throws { try clear() }
    private func clear() throws { try east.delete(); try west.delete() }

    private func session(_ token: String) -> StoredSession {
        StoredSession(issuer: "i", clientID: "c", subject: "s", refreshToken: Secret(token))
    }

    private func query(_ extra: [CFString: Any]) -> CFDictionary {
        [
            kSecClass: kSecClassGenericPassword, kSecAttrService: KeychainStorage.service,
            kSecAttrAccount: "http://127.0.0.1:1/east|east-native", kSecUseDataProtectionKeychain: true,
        ].merging(extra) { $1 } as CFDictionary
    }

    func testRotationReplacesAndLogoutErases() throws {
        XCTAssertNil(try east.load())
        try east.save(session("first"))
        try east.save(session("second"))
        XCTAssertEqual(try east.load(), session("second"))
        var all: CFTypeRef?
        XCTAssertEqual(SecItemCopyMatching(
            query([kSecMatchLimit: kSecMatchLimitAll, kSecReturnAttributes: true]), &all), errSecSuccess)
        XCTAssertEqual((all as? [Any])?.count, 1)
        try east.delete()
        try east.delete()
        XCTAssertNil(try east.load())
    }

    func testRealmsAreSeparate() throws {
        try east.save(session("east"))
        XCTAssertNil(try west.load())
        try west.save(session("west"))
        try east.delete()
        XCTAssertEqual(try west.load(), session("west"))
    }

    func testItemStaysOnThisDeviceAndNeedsAnUnlockedOne() throws {
        try east.save(session("first"))
        // Also after an update.
        try east.save(session("second"))
        var result: CFTypeRef?
        XCTAssertEqual(SecItemCopyMatching(query([kSecReturnAttributes: true]), &result), errSecSuccess)
        let attributes = try XCTUnwrap(result as? [CFString: Any])
        XCTAssertEqual(
            attributes[kSecAttrAccessible] as? String, kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)
        XCTAssertNotEqual(attributes[kSecAttrSynchronizable] as? Bool, true)
    }

    func testUnreadableRecordCountsAsMissingAndCanBeReplaced() throws {
        XCTAssertEqual(SecItemAdd(query([kSecValueData: Data("broken".utf8)]), nil), errSecSuccess)
        XCTAssertNil(try east.load())
        try east.save(session("new"))
        XCTAssertEqual(try east.load(), session("new"))
    }
}
