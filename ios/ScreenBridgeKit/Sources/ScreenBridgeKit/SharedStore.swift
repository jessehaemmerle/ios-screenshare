#if canImport(Security)
import Foundation
import Security

/// Keychain storage shared by the app and the broadcast extension through a
/// keychain access group. Items are `WhenUnlockedThisDeviceOnly`: never in
/// backups, never migrated to another device, unreadable while locked.
public final class SharedStore {
    public enum StoreError: Error { case keychain(OSStatus), noTeamPrefix }

    private let service = "ScreenBridge"
    private let accessGroup: String

    /// - Parameter groupSuffix: the part after the team prefix, e.g.
    ///   "com.example.screenbridge.shared" (Info.plist key SBKeychainGroupSuffix).
    ///   The team prefix is looked up at runtime, so re-signing with another
    ///   team (e.g. sideloading) keeps working.
    public init(groupSuffix: String) throws {
        accessGroup = "\(try Self.teamPrefix()).\(groupSuffix)"
    }

    /// Convenience: reads SBKeychainGroupSuffix from the main bundle.
    public convenience init() throws {
        guard let suffix = Bundle.main.object(forInfoDictionaryKey: "SBKeychainGroupSuffix") as? String else {
            throw StoreError.noTeamPrefix
        }
        try self.init(groupSuffix: suffix)
    }

    /// Finds the app identifier prefix by writing a probe item to the default
    /// access group and reading back its group.
    static func teamPrefix() throws -> String {
        let probe: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "ScreenBridge.probe",
            kSecAttrAccount as String: "probe",
            kSecReturnAttributes as String: true,
        ]
        var result: CFTypeRef?
        var status = SecItemCopyMatching(probe as CFDictionary, &result)
        if status == errSecItemNotFound {
            var add = probe
            add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            status = SecItemAdd(add as CFDictionary, &result)
        }
        guard status == errSecSuccess, let attrs = result as? [String: Any],
              let group = attrs[kSecAttrAccessGroup as String] as? String,
              let prefix = group.split(separator: ".").first else {
            throw StoreError.noTeamPrefix
        }
        return String(prefix)
    }

    private func query(_ account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessGroup as String: accessGroup,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    func read(_ account: String) throws -> Data? {
        var q = query(account)
        q[kSecReturnData as String] = true
        var out: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &out)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw StoreError.keychain(status) }
        return out as? Data
    }

    func write(_ account: String, _ data: Data) throws {
        let q = query(account)
        let update = [kSecValueData as String: data]
        var status = SecItemUpdate(q as CFDictionary, update as CFDictionary)
        if status == errSecItemNotFound {
            var add = q
            add[kSecValueData as String] = data
            add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            status = SecItemAdd(add as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw StoreError.keychain(status) }
    }

    func delete(_ account: String) throws {
        let status = SecItemDelete(query(account) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw StoreError.keychain(status) }
    }

    /// The phone's static identity, created on first use.
    public func identity() throws -> X25519Key {
        if let d = try read("identity") { return try X25519Key(privateKey: [UInt8](d)) }
        let k = X25519Key()
        try write("identity", Data(k.privateKey))
        return k
    }

    public func pairings() throws -> [StoredPairing] {
        guard let d = try read("pairings") else { return [] }
        return try JSONDecoder().decode([StoredPairing].self, from: d)
    }

    public func savePairings(_ p: [StoredPairing]) throws {
        try write("pairings", try JSONEncoder().encode(p))
    }

    /// The PC the next broadcast goes to.
    public func selectedPairingID() throws -> String? {
        try read("selected").map { String(decoding: $0, as: UTF8.self) }
    }

    public func setSelectedPairingID(_ id: String?) throws {
        if let id { try write("selected", Data(id.utf8)) } else { try delete("selected") }
    }

    /// The pairing the extension should use: the selected one, else the newest.
    public func activePairing() throws -> StoredPairing? {
        let all = try pairings()
        if let id = try selectedPairingID(), let p = all.first(where: { $0.id == id }) { return p }
        return all.max(by: { $0.pairedAt < $1.pairedAt })
    }
}
#endif
