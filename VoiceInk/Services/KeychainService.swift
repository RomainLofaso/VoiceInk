import Foundation
import Security
import os

/// Securely stores and retrieves API keys using Keychain with iCloud sync.
/// Falls back to UserDefaults when Keychain is unavailable (e.g., unsigned/ad-hoc builds).
final class KeychainService {
    static let shared = KeychainService()

    private let logger = Logger(subsystem: "com.prakashjoshipax.voiceink", category: "KeychainService")
    private let service = "com.prakashjoshipax.VoiceInk"

    /// UserDefaults suite for fallback storage when Keychain is unavailable
    private let fallbackDefaults = UserDefaults.standard
    private let fallbackKeyPrefix = "KeychainFallback."

    /// Tracks whether we've already logged the Keychain unavailable warning this launch
    private var didLogKeychainUnavailableWarning = false

    /// Indicates whether Keychain is available (properly signed build with entitlements)
    private(set) var isKeychainAvailable: Bool = true

    private init() {
        checkKeychainAvailability()
    }

    /// Checks if Keychain is available by attempting a test operation
    private func checkKeychainAvailability() {
        let testKey = "__keychain_availability_test__"
        let testData = "test".data(using: .utf8)!

        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: testKey,
            kSecValueData as String: testData
        ]

        // Try to add a test item
        let addStatus = SecItemAdd(query as CFDictionary, nil)

        if addStatus == errSecSuccess {
            // Clean up test item
            query.removeValue(forKey: kSecValueData as String)
            SecItemDelete(query as CFDictionary)
            isKeychainAvailable = true
            logger.info("License storage: keychain")
        } else if addStatus == errSecMissingEntitlement || addStatus == -34018 {
            isKeychainAvailable = false
            logger.warning("License storage: fallback (reason: err \(addStatus) / missing entitlement)")
        } else if addStatus == errSecDuplicateItem {
            // Test item already exists, keychain is available
            query.removeValue(forKey: kSecValueData as String)
            SecItemDelete(query as CFDictionary)
            isKeychainAvailable = true
            logger.info("License storage: keychain")
        } else {
            // Other errors - assume keychain is available but log the status
            isKeychainAvailable = true
            logger.info("License storage: keychain (test status: \(addStatus))")
        }
    }

    // MARK: - Public API

    /// Saves a string value to Keychain (or fallback storage).
    @discardableResult
    func save(_ value: String, forKey key: String, syncable: Bool = true) -> Bool {
        guard let data = value.data(using: .utf8) else {
            logger.error("Failed to convert value to data for key: \(key)")
            return false
        }
        return save(data: data, forKey: key, syncable: syncable)
    }

    /// Saves data to Keychain (or fallback storage).
    @discardableResult
    func save(data: Data, forKey key: String, syncable: Bool = true) -> Bool {
        // If Keychain is known to be unavailable, use fallback directly
        if !isKeychainAvailable {
            return saveFallback(data: data, forKey: key)
        }

        // Try Keychain first with upsert behavior
        var query = baseQuery(forKey: key, syncable: syncable)

        // Try to update existing item first
        let updateAttributes: [String: Any] = [kSecValueData as String: data]
        var status = SecItemUpdate(query as CFDictionary, updateAttributes as CFDictionary)

        if status == errSecItemNotFound {
            // Item doesn't exist, add it
            query[kSecValueData as String] = data
            status = SecItemAdd(query as CFDictionary, nil)
        }

        if status == errSecSuccess {
            logger.info("Successfully saved keychain item for key: \(key)")
            // Also clear any fallback data for this key
            clearFallback(forKey: key)
            return true
        } else if status == errSecMissingEntitlement || status == -34018 {
            // Keychain unavailable - switch to fallback mode
            handleKeychainUnavailable(status: status)
            return saveFallback(data: data, forKey: key)
        } else {
            logger.error("Failed to save keychain item for key: \(key), status: \(status)")
            return false
        }
    }

    /// Retrieves a string value from Keychain (or fallback storage).
    func getString(forKey key: String, syncable: Bool = true) -> String? {
        guard let data = getData(forKey: key, syncable: syncable) else {
            return nil
        }
        return String(data: data, encoding: .utf8)
    }

    /// Retrieves data from Keychain (or fallback storage).
    func getData(forKey key: String, syncable: Bool = true) -> Data? {
        // If Keychain is known to be unavailable, use fallback directly
        if !isKeychainAvailable {
            return getFallback(forKey: key)
        }

        var query = baseQuery(forKey: key, syncable: syncable)
        query[kSecReturnData as String] = kCFBooleanTrue
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)

        if status == errSecSuccess {
            return result as? Data
        } else if status == errSecMissingEntitlement || status == -34018 {
            handleKeychainUnavailable(status: status)
            return getFallback(forKey: key)
        } else if status != errSecItemNotFound {
            logger.error("Failed to retrieve keychain item for key: \(key), status: \(status)")
        }

        // Also check fallback in case data was previously stored there
        return getFallback(forKey: key)
    }

    /// Deletes an item from Keychain (and fallback storage).
    @discardableResult
    func delete(forKey key: String, syncable: Bool = true) -> Bool {
        // Always clear fallback
        clearFallback(forKey: key)

        // If Keychain is known to be unavailable, we're done
        if !isKeychainAvailable {
            return true
        }

        let query = baseQuery(forKey: key, syncable: syncable)
        let status = SecItemDelete(query as CFDictionary)

        if status == errSecSuccess || status == errSecItemNotFound {
            if status == errSecSuccess {
                logger.info("Successfully deleted keychain item for key: \(key)")
            }
            return true
        } else if status == errSecMissingEntitlement || status == -34018 {
            handleKeychainUnavailable(status: status)
            return true // Fallback already cleared above
        } else {
            logger.error("Failed to delete keychain item for key: \(key), status: \(status)")
            return false
        }
    }

    /// Checks if a key exists in Keychain (or fallback storage).
    func exists(forKey key: String, syncable: Bool = true) -> Bool {
        // If Keychain is unavailable, check fallback
        if !isKeychainAvailable {
            return fallbackDefaults.data(forKey: fallbackKeyPrefix + key) != nil
        }

        var query = baseQuery(forKey: key, syncable: syncable)
        query[kSecReturnData as String] = kCFBooleanFalse

        let status = SecItemCopyMatching(query as CFDictionary, nil)

        if status == errSecSuccess {
            return true
        } else if status == errSecMissingEntitlement || status == -34018 {
            handleKeychainUnavailable(status: status)
            return fallbackDefaults.data(forKey: fallbackKeyPrefix + key) != nil
        }

        // Also check fallback
        return fallbackDefaults.data(forKey: fallbackKeyPrefix + key) != nil
    }

    // MARK: - Private Helpers

    /// Creates base Keychain query dictionary.
    private func baseQuery(forKey key: String, syncable: Bool) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key,
            kSecUseDataProtectionKeychain as String: true
        ]

        if syncable {
            query[kSecAttrSynchronizable as String] = kCFBooleanTrue
        }

        return query
    }

    // MARK: - Fallback Storage (UserDefaults)

    private func saveFallback(data: Data, forKey key: String) -> Bool {
        fallbackDefaults.set(data, forKey: fallbackKeyPrefix + key)
        logger.info("Saved to fallback storage for key: \(key)")
        return true
    }

    private func getFallback(forKey key: String) -> Data? {
        return fallbackDefaults.data(forKey: fallbackKeyPrefix + key)
    }

    private func clearFallback(forKey key: String) {
        fallbackDefaults.removeObject(forKey: fallbackKeyPrefix + key)
    }

    /// Logs a single warning when Keychain becomes unavailable and switches to fallback mode
    private func handleKeychainUnavailable(status: OSStatus) {
        if !didLogKeychainUnavailableWarning {
            didLogKeychainUnavailableWarning = true
            isKeychainAvailable = false
            logger.warning("Keychain unavailable (status: \(status)). Using UserDefaults fallback for license storage. This is expected for unsigned/ad-hoc builds.")
        }
    }
}
