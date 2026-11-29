import CryptoKit
import Foundation
import Security
import SwiftUI
import UIKit

// 3105 uses its own Supabase RPCs and Keychain namespace. These are deliberately
// separate from the 3106 license session and key table.
enum LicenseActivationResult {
    case success
    case failure(String)
}

private enum LicenseValidationOutcome {
    case active(LicenseServerResponse)
    case rejected(LicenseServerResponse)
    case transportFailure(String)
}

@MainActor
final class LicenseSession: ObservableObject {
    @Published private(set) var isAuthorized = false
    @Published private(set) var notice: String?
    @Published private(set) var isRestoring = false

    private let rpcURL = URL(string: "https://skarpahwcwkqdfxgtvlp.supabase.co/rest/v1/rpc/aura3105_validate")!
    // Supabase anon/publishable key from the supplied panel; no service-role key is embedded.
    private let anonKey = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6InNrYXJwYWh3Y3drcWRmeGd0dmxwIiwicm9sZSI6ImFub24iLCJpYXQiOjE3OTIwMjc3NTYsImV4cCI6MjEwNzYwMzc1Nn0.PUh5QIs_W61En2PdyML31uzMFG_8NvCAHeRp1qYBzFw"
    private let sessionVersionKey = "faxaura.3105.license.session-version"
    private let expirationKey = "faxaura.3105.license.expires-at"
    private var validationGeneration = 0
    private var explicitActivationInFlight = false
    private var cachedDeviceID: String?

    init() {
        isRestoring = LicenseKeychain.loadKey() != nil
    }

    func runForegroundSession(for phase: ScenePhase) async {
        guard phase == .active else { return }
        await restore()
        var nextHeartbeat = Date().addingTimeInterval(30)
        while !Task.isCancelled {
            do { try await Task.sleep(nanoseconds: 1_000_000_000) }
            catch { return }
            guard !Task.isCancelled else { return }
            if isAuthorized, localExpirationHasPassed {
                isAuthorized = false
                notice = "license.error.expired"
            }
            guard Date() >= nextHeartbeat,
                  LicenseKeychain.loadKey() != nil else { continue }
            if storedSessionVersion != nil {
                await heartbeat()
            } else {
                await restore()
            }
            nextHeartbeat = Date().addingTimeInterval(30)
        }
    }

    func activate(_ rawKey: String) async -> LicenseActivationResult {
        let key = normalized(rawKey)
        guard !key.isEmpty else { return .failure("license.error.empty") }
        explicitActivationInFlight = true
        isRestoring = false
        notice = nil
        let generation = beginValidation()
        defer { explicitActivationInFlight = false }
        let outcome = await validate(key, sessionVersion: storedSessionVersion, claim: true)
        guard generation == validationGeneration, !Task.isCancelled else {
            return .failure("license.error.superseded")
        }
        return apply(outcome, key: key)
    }

    private func restore() async {
        guard !explicitActivationInFlight else { return }
        let generation = beginValidation()
        guard let savedKey = LicenseKeychain.loadKey(), !savedKey.isEmpty else {
            isRestoring = false
            isAuthorized = false
            return
        }
        isRestoring = true
        defer { if generation == validationGeneration { isRestoring = false } }
        let key = normalized(savedKey)
        let version = storedSessionVersion
        // If UserDefaults was cleared by an app reinstall, the same secure
        // Keychain device ID may reclaim only its already-bound key.
        let outcome = await validate(key, sessionVersion: version, claim: version == nil)
        guard generation == validationGeneration, !Task.isCancelled else { return }
        _ = apply(outcome, key: key)
    }

    private func heartbeat() async {
        guard !explicitActivationInFlight,
              let key = LicenseKeychain.loadKey(),
              let version = storedSessionVersion else {
            isAuthorized = false
            notice = "license.error.resume"
            return
        }
        let generation = beginValidation()
        let outcome = await validate(normalized(key), sessionVersion: version, claim: false)
        guard generation == validationGeneration, !Task.isCancelled else { return }
        _ = apply(outcome, key: normalized(key))
    }

    private func validate(
        _ key: String,
        sessionVersion: Int?,
        claim: Bool
    ) async -> LicenseValidationOutcome {
        let keyHash = SHA256.hash(data: Data(normalized(key).utf8))
            .map { String(format: "%02x", $0) }.joined()
        guard let deviceID = deviceID else { return .transportFailure("license.error.storage") }
        let payload: [String: Any] = [
            "p_key_hash": keyHash,
            "p_device_id": deviceID,
            "p_device_model": UIDevice.current.model,
            "p_device_identifier": Self.machineIdentifier,
            "p_ios_version": UIDevice.current.systemVersion,
            "p_session_version": sessionVersion.map { $0 as Any } ?? NSNull(),
            "p_claim": claim
        ]
        var request = URLRequest(url: rpcURL)
        request.httpMethod = "POST"
        request.timeoutInterval = 20
        request.setValue(anonKey, forHTTPHeaderField: "apikey")
        request.setValue("Bearer \(anonKey)", forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        do {
            request.httpBody = try JSONSerialization.data(withJSONObject: payload)
            let (data, response) = try await URLSession.shared.data(for: request)
            guard let http = response as? HTTPURLResponse,
                  (200..<300).contains(http.statusCode) else {
                return .transportFailure("license.error.network")
            }
            let result = try JSONDecoder().decode(LicenseServerResponse.self, from: data)
            guard result.isValid else { return .transportFailure("license.error.network") }
            return result.ok ? .active(result) : .rejected(result)
        } catch is CancellationError {
            return .transportFailure("license.error.cancelled")
        } catch {
            return .transportFailure("license.error.network")
        }
    }

    private func apply(_ outcome: LicenseValidationOutcome, key: String) -> LicenseActivationResult {
        switch outcome {
        case .active(let response):
            do {
                try LicenseKeychain.saveKey(key)
                UserDefaults.standard.set(response.sessionVersion, forKey: sessionVersionKey)
                persistExpiration(response)
                isAuthorized = true
                notice = nil
                return .success
            } catch {
                isAuthorized = false
                notice = "license.error.storage"
                return .failure("license.error.storage")
            }
        case .rejected(let response):
            let code = response.code.lowercased()
            if code == "paused" {
                isAuthorized = false
                notice = "license.error.paused"
            } else {
                clearCredentials()
                notice = messageKey(for: code)
            }
            return .failure(notice ?? "license.error.denied")
        case .transportFailure(let message):
            isAuthorized = false
            notice = message
            return .failure(message)
        }
    }

    private func persistExpiration(_ response: LicenseServerResponse) {
        guard let expires = response.expiresAt.flatMap(Self.parseDate),
              let serverNow = Self.parseDate(response.serverNow) else {
            UserDefaults.standard.removeObject(forKey: expirationKey)
            return
        }
        let corrected = expires.addingTimeInterval(Date().timeIntervalSince(serverNow))
        guard corrected.timeIntervalSince1970.isFinite else {
            UserDefaults.standard.removeObject(forKey: expirationKey)
            return
        }
        UserDefaults.standard.set(corrected.timeIntervalSince1970, forKey: expirationKey)
    }

    private func clearCredentials() {
        LicenseKeychain.deleteKey()
        UserDefaults.standard.removeObject(forKey: sessionVersionKey)
        UserDefaults.standard.removeObject(forKey: expirationKey)
        isAuthorized = false
    }

    private var storedSessionVersion: Int? {
        let value = UserDefaults.standard.integer(forKey: sessionVersionKey)
        return value > 0 ? value : nil
    }

    private var localExpirationHasPassed: Bool {
        guard let value = UserDefaults.standard.object(forKey: expirationKey) as? NSNumber,
              value.doubleValue.isFinite else { return false }
        return value.doubleValue <= Date().timeIntervalSince1970
    }

    private var deviceID: String? {
        if let cachedDeviceID { return cachedDeviceID }
        if let existing = LicenseKeychain.loadDeviceID() {
            cachedDeviceID = existing
            return existing
        }
        let fresh = UUID().uuidString.lowercased()
        do {
            try LicenseKeychain.saveDeviceID(fresh)
            cachedDeviceID = fresh
            return fresh
        } catch {
            return nil
        }
    }

    private func beginValidation() -> Int {
        validationGeneration += 1
        return validationGeneration
    }

    private func normalized(_ value: String) -> String {
        value.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
    }

    private func messageKey(for code: String) -> String {
        switch code {
        case "paused": return "license.error.paused"
        case "revoked": return "license.error.revoked"
        case "expired": return "license.error.expired"
        case "invalid", "not_found": return "license.error.invalid"
        case "device_mismatch": return "license.error.device"
        case "session_released", "session_required": return "license.error.released"
        default: return "license.error.denied"
        }
    }

    private static func parseDate(_ value: String) -> Date? {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = formatter.date(from: value) { return date }
        formatter.formatOptions = [.withInternetDateTime]
        return formatter.date(from: value)
    }

    private static var machineIdentifier: String {
        var info = utsname()
        uname(&info)
        return withUnsafeBytes(of: &info.machine) { raw in
            let bytes = raw.bindMemory(to: UInt8.self)
            let end = bytes.firstIndex(of: 0) ?? bytes.endIndex
            return String(decoding: bytes[..<end], as: UTF8.self)
        }
    }
}

private enum LicenseKeychain {
    private static let service = "com.qingtang.3105.faxaura.license"
    private static let keyAccount = "activation-key"
    private static let deviceAccount = "device-id"

    static func loadKey() -> String? { load(account: keyAccount) }
    static func loadDeviceID() -> String? { load(account: deviceAccount) }
    static func saveKey(_ value: String) throws { try save(value, account: keyAccount) }
    static func saveDeviceID(_ value: String) throws { try save(value, account: deviceAccount) }

    private static func load(account: String) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    private static func save(_ value: String, account: String) throws {
        let identity: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(identity as CFDictionary)
        var item = identity
        item[kSecValueData as String] = Data(value.utf8)
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { throw LicenseStorageError.keychain(status) }
    }

    static func deleteKey() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: keyAccount
        ]
        SecItemDelete(query as CFDictionary)
    }
}

private enum LicenseStorageError: Error { case keychain(OSStatus) }

private struct LicenseServerResponse: Decodable {
    let ok: Bool
    let code: String
    let expiresAt: String?
    let serverNow: String
    let sessionVersion: Int
    let remainingSeconds: Double?

    enum CodingKeys: String, CodingKey {
        case ok, code
        case expiresAt = "expires_at"
        case serverNow = "server_now"
        case sessionVersion = "session_version"
        case remainingSeconds = "remaining_seconds"
    }

    var isValid: Bool {
        guard !code.isEmpty, LicenseSessionDate.parse(serverNow) != nil,
              sessionVersion >= 0 else { return false }
        if let expiresAt, LicenseSessionDate.parse(expiresAt) == nil { return false }
        if let remainingSeconds, !remainingSeconds.isFinite { return false }
        return !ok || (code == "active" && sessionVersion > 0)
    }
}

private enum LicenseSessionDate {
    static func parse(_ value: String) -> Date? {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = formatter.date(from: value) { return date }
        formatter.formatOptions = [.withInternetDateTime]
        return formatter.date(from: value)
    }
}

struct LicenseActivationView: View {
    @Environment(\.appLanguage) private var language
    @FocusState private var keyFieldFocused: Bool
    @State private var key = ""
    @State private var isLoading = false
    @State private var messageKey: String?
    @State private var isKeyVisible = false

    let sessionNotice: String?
    let isRestoring: Bool
    let onActivate: (String) async -> LicenseActivationResult

    private var canActivate: Bool {
        !key.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !isLoading
    }

    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()
            ScrollView {
                VStack(spacing: 22) {
                    VStack(spacing: 12) {
                        Image(systemName: "key.horizontal.fill")
                            .font(.system(size: 34, weight: .bold))
                            .foregroundStyle(AppTheme.accent)
                            .frame(width: 76, height: 76)
                            .background(AppTheme.accent.opacity(0.14), in: RoundedRectangle(cornerRadius: 24))
                        Text("FAX AURA · 3105")
                            .font(.system(size: 13, weight: .bold, design: .monospaced))
                            .tracking(2)
                            .foregroundStyle(.white.opacity(0.72))
                        Text(language.text("license.title"))
                            .font(.system(size: 28, weight: .bold, design: .rounded))
                            .foregroundStyle(.white)
                        Text(language.text("license.subtitle"))
                            .font(.system(size: 15, weight: .regular, design: .rounded))
                            .foregroundStyle(.white.opacity(0.65))
                            .multilineTextAlignment(.center)
                    }
                    .padding(.top, 54)
                    VStack(alignment: .leading, spacing: 12) {
                        Text(language.text("license.key_label"))
                            .font(.system(size: 12, weight: .semibold, design: .rounded))
                            .foregroundStyle(.white.opacity(0.75))
                        HStack(spacing: 10) {
                            Group {
                                if isKeyVisible {
                                    TextField(language.text("license.placeholder"), text: $key)
                                } else {
                                    SecureField(language.text("license.placeholder"), text: $key)
                                }
                            }
                            .textContentType(.oneTimeCode)
                            .textInputAutocapitalization(.characters)
                            .autocorrectionDisabled()
                            .keyboardType(.asciiCapable)
                            .focused($keyFieldFocused)
                            Button {
                                isKeyVisible.toggle()
                            } label: {
                                Image(systemName: isKeyVisible ? "eye.slash" : "eye")
                                    .foregroundStyle(.white.opacity(0.7))
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel(isKeyVisible ? "Hide key" : "Show key")
                        }
                        .padding(15)
                        .background(Color.white.opacity(0.08), in: RoundedRectangle(cornerRadius: 14))
                        .overlay(RoundedRectangle(cornerRadius: 14).stroke(.white.opacity(0.18)))

                        Button {
                            Task {
                                isLoading = true
                                messageKey = nil
                                let result = await onActivate(key)
                                isLoading = false
                                switch result {
                                case .success:
                                    keyFieldFocused = false
                                    key = ""
                                case .failure(let message):
                                    messageKey = message
                                }
                            }
                        } label: {
                            HStack(spacing: 10) {
                                if isLoading || isRestoring { ProgressView().tint(.black) }
                                Text(language.text(isLoading ? "license.verifying" : "license.activate"))
                                    .font(.system(size: 16, weight: .bold, design: .rounded))
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 15)
                            .foregroundStyle(.black)
                            .background(AppTheme.accent, in: RoundedRectangle(cornerRadius: 14))
                        }
                        .buttonStyle(.plain)
                        .disabled(!canActivate || isRestoring)
                        .opacity(canActivate && !isRestoring ? 1 : 0.55)

                        if let message = messageKey ?? sessionNotice {
                            Label(language.text(message), systemImage: "exclamationmark.triangle.fill")
                                .font(.system(size: 13, weight: .medium, design: .rounded))
                                .foregroundStyle(.orange)
                                .fixedSize(horizontal: false, vertical: true)
                                .padding(.top, 4)
                        }
                    }
                    .padding(20)
                    .background(Color.white.opacity(0.055), in: RoundedRectangle(cornerRadius: 22))
                    .overlay(RoundedRectangle(cornerRadius: 22).stroke(.white.opacity(0.12)))
                    .padding(.horizontal, 22)

                    Text(language.text("license.privacy_note"))
                        .font(.system(size: 12, weight: .medium, design: .rounded))
                        .foregroundStyle(.white.opacity(0.48))
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 28)
                    Spacer(minLength: 24)
                }
                .frame(maxWidth: 440)
                .frame(maxWidth: .infinity)
            }
            .scrollDismissesKeyboard(.interactively)
        }
        .preferredColorScheme(.dark)
    }
}
