import AppKit
import Foundation
import Security
import SwiftUI

// MARK: - Keychain Secret Storage

private enum KeychainHelper {
    private static let service = "dev.kryzentop.clipsync"

    static func save(account: String, value: String) {
        let data = Data(value.utf8)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(query as CFDictionary)

        guard !value.isEmpty else { return }
        var insert = query
        insert[kSecValueData as String] = data
        SecItemAdd(insert as CFDictionary, nil)
    }

    static func load(account: String) -> String {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else {
            return ""
        }
        return String(data: data, encoding: .utf8) ?? ""
    }
}

// MARK: - Language Heuristic

private enum LanguageDetector {
    static func detect(from text: String) -> String {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("{") || trimmed.hasPrefix("[") {
            if let data = trimmed.data(using: .utf8),
               (try? JSONSerialization.jsonObject(with: data)) != nil {
                return "json"
            }
        }
        if trimmed.contains("import SwiftUI") || trimmed.contains("func ") && trimmed.contains("->") && trimmed.contains("let ") {
            return "swift"
        }
        if trimmed.contains("SELECT ") || trimmed.contains("INSERT INTO") || trimmed.contains("CREATE TABLE") {
            return "sql"
        }
        if trimmed.contains("def ") && trimmed.contains(":") || trimmed.contains("import ") && trimmed.contains("from ") {
            return "python"
        }
        if trimmed.contains("interface ") || trimmed.contains("const ") && trimmed.contains(": ") || trimmed.contains("async function") {
            return "ts"
        }
        if trimmed.hasPrefix("#!/") || trimmed.hasPrefix("curl ") || trimmed.hasPrefix("git ") || trimmed.hasPrefix("docker ") {
            return "bash"
        }
        return "text"
    }
}

// MARK: - View Model & Pasteboard Watcher

public struct DecryptedClipItem: Identifiable, Sendable, Equatable {
    public let clip: RemoteClip
    public let plaintext: String?

    public var id: String { clip.id }
    public var isDecrypted: Bool { plaintext != nil }
}

@MainActor
final class ClipSyncStore: ObservableObject {
    @Published var serverURL: String
    @Published var apiToken: String
    @Published var passphrase: String
    @Published var deviceName: String
    @Published var autoSyncEnabled: Bool = true
    @Published var isSyncing: Bool = false
    @Published var statusMessage: String = "Configure token & passphrase to sync"
    @Published var searchQuery: String = ""
    @Published var items: [DecryptedClipItem] = []

    private let syncClient: SyncClient
    private var pollTimer: Timer?
    private var lastObservedChangeCount: Int = NSPasteboard.general.changeCount
    private var lastSyncedPlaintext: String?

    private enum DefaultsKey {
        static let serverURL = "clipsync.serverURL"
        static let deviceName = "clipsync.deviceName"
        static let autoSync = "clipsync.autoSync"
    }

    init() {
        let defaults = UserDefaults.standard
        let defaultURL = defaults.string(forKey: DefaultsKey.serverURL) ?? "http://localhost:8787"
        let defaultDevice = defaults.string(forKey: DefaultsKey.deviceName)
            ?? (Host.current().localizedName ?? "Mac")
        let savedAutoSync = defaults.object(forKey: DefaultsKey.autoSync) as? Bool ?? true

        let savedToken = KeychainHelper.load(account: "apiToken")
        let savedPassphrase = KeychainHelper.load(account: "vaultPassphrase")

        self.serverURL = defaultURL
        self.deviceName = defaultDevice
        self.apiToken = savedToken
        self.passphrase = savedPassphrase
        self.autoSyncEnabled = savedAutoSync
        self.syncClient = SyncClient(
            config: SyncConfig(serverURL: defaultURL, token: savedToken, deviceName: defaultDevice)
        )

        startPasteboardMonitor()

        if isConfigured {
            Task {
                await refreshClips()
            }
        }
    }

    var isConfigured: Bool {
        !serverURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && !apiToken.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && !passphrase.isEmpty
    }

    var filteredItems: [DecryptedClipItem] {
        let query = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !query.isEmpty else { return items }
        return items.filter { item in
            let textMatch = item.plaintext?.lowercased().contains(query) ?? false
            let langMatch = item.clip.language.lowercased().contains(query)
            let devMatch = item.clip.device.lowercased().contains(query)
            return textMatch || langMatch || devMatch
        }
    }

    func saveSettings() {
        let defaults = UserDefaults.standard
        defaults.set(serverURL, forKey: DefaultsKey.serverURL)
        defaults.set(deviceName, forKey: DefaultsKey.deviceName)
        defaults.set(autoSyncEnabled, forKey: DefaultsKey.autoSync)
        KeychainHelper.save(account: "apiToken", value: apiToken)
        KeychainHelper.save(account: "vaultPassphrase", value: passphrase)

        let config = SyncConfig(serverURL: serverURL, token: apiToken, deviceName: deviceName)
        Task {
            await syncClient.updateConfig(config)
            await refreshClips()
        }
    }

    func refreshClips() async {
        guard isConfigured else {
            statusMessage = "Enter Server URL, Token, and Vault Passphrase in Settings."
            return
        }

        isSyncing = true
        defer { isSyncing = false }

        do {
            let remoteClips = try await syncClient.fetchClips()
            let currentPass = passphrase
            let decrypted = remoteClips.map { clip -> DecryptedClipItem in
                let text = try? CryptoEngine.decrypt(payload: clip.encryptedPayload, passphrase: currentPass)
                return DecryptedClipItem(clip: clip, plaintext: text)
            }
            items = decrypted
            let okCount = decrypted.filter(\.isDecrypted).count
            statusMessage = "Synced \(okCount)/\(decrypted.count) clips (E2EE)"
        } catch {
            statusMessage = "Sync error: \(error.localizedDescription)"
        }
    }

    func copyToPasteboard(_ item: DecryptedClipItem) {
        guard let text = item.plaintext else { return }
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        pasteboard.setString(text, forType: .string)
        lastObservedChangeCount = pasteboard.changeCount
        lastSyncedPlaintext = text
        statusMessage = "Copied decrypted clip to Mac clipboard"
    }

    func togglePin(_ item: DecryptedClipItem) async {
        do {
            let updated = try await syncClient.updateClip(id: item.id, pinned: !item.clip.pinned)
            if let idx = items.firstIndex(where: { $0.id == item.id }) {
                items[idx] = DecryptedClipItem(clip: updated, plaintext: item.plaintext)
                sortItems()
            }
        } catch {
            statusMessage = "Pin failed: \(error.localizedDescription)"
        }
    }

    func deleteItem(_ item: DecryptedClipItem) async {
        do {
            try await syncClient.deleteClip(id: item.id)
            items.removeAll { $0.id == item.id }
            statusMessage = "Deleted clip"
        } catch {
            statusMessage = "Delete failed: \(error.localizedDescription)"
        }
    }

    func pushCurrentClipboardNow() async {
        guard let text = NSPasteboard.general.string(forType: .string) else {
            statusMessage = "Clipboard does not contain plain text"
            return
        }
        await uploadPlaintext(text)
    }

    private func startPasteboardMonitor() {
        pollTimer?.invalidate()
        pollTimer = Timer.scheduledTimer(withTimeInterval: 0.8, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.checkPasteboardChange()
            }
        }
    }

    private func checkPasteboardChange() {
        let pasteboard = NSPasteboard.general
        let currentCount = pasteboard.changeCount
        guard currentCount != lastObservedChangeCount else { return }
        lastObservedChangeCount = currentCount

        guard autoSyncEnabled, isConfigured else { return }
        guard let text = pasteboard.string(forType: .string) else { return }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, text != lastSyncedPlaintext else { return }

        Task {
            await uploadPlaintext(text)
        }
    }

    private func uploadPlaintext(_ text: String) async {
        guard isConfigured else { return }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }

        do {
            let encrypted = try CryptoEngine.encrypt(plaintext: text, passphrase: passphrase)
            let language = LanguageDetector.detect(from: text)
            let remote = try await syncClient.createClip(
                payload: encrypted,
                language: language,
                pinned: false
            )
            lastSyncedPlaintext = text
            items.insert(DecryptedClipItem(clip: remote, plaintext: text), at: 0)
            sortItems()
            statusMessage = "Encrypted & synced (\(language))"
        } catch {
            statusMessage = "Upload failed: \(error.localizedDescription)"
        }
    }

    private func sortItems() {
        items.sort { lhs, rhs in
            if lhs.clip.pinned != rhs.clip.pinned {
                return lhs.clip.pinned && !rhs.clip.pinned
            }
            return lhs.clip.createdAt > rhs.clip.createdAt
        }
    }
}

// MARK: - SwiftUI Popover UI

struct PopoverContentView: View {
    @ObservedObject var store: ClipSyncStore
    @State private var showSettings: Bool = false

    var body: some View {
        VStack(spacing: 0) {
            headerBar
            Divider()

            if showSettings || !store.isConfigured {
                settingsPane
            } else {
                clipsPane
            }

            Divider()
            footerBar
        }
        .frame(width: 390, height: 500)
        .background(Color(nsColor: .windowBackgroundColor))
    }

    private var headerBar: some View {
        HStack(spacing: 10) {
            Image(systemName: "lock.shield.fill")
                .foregroundStyle(.green)
            VStack(alignment: .leading, spacing: 1) {
                Text("ClipSync")
                    .font(.headline)
                Text("AES-256-GCM · Zero-Knowledge")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            Spacer()

            Toggle("", isOn: $store.autoSyncEnabled)
                .toggleStyle(.switch)
                .labelsHidden()
                .help("Auto-encrypt and sync macOS clipboard changes")
                .onChange(of: store.autoSyncEnabled) { _, _ in
                    store.saveSettings()
                }

            Button {
                Task { await store.refreshClips() }
            } label: {
                Image(systemName: "arrow.clockwise")
            }
            .buttonStyle(.borderless)
            .disabled(store.isSyncing)
            .help("Sync now")

            Button {
                showSettings.toggle()
            } label: {
                Image(systemName: showSettings ? "list.bullet" : "gearshape")
            }
            .buttonStyle(.borderless)
            .help("Vault settings")
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }

    private var clipsPane: some View {
        VStack(spacing: 8) {
            HStack(spacing: 6) {
                TextField("Search decrypted clips...", text: $store.searchQuery)
                    .textFieldStyle(.roundedBorder)
                Button("Push ⌘V") {
                    Task { await store.pushCurrentClipboardNow() }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .help("Encrypt and upload current macOS clipboard")
            }
            .padding(.horizontal, 12)
            .padding(.top, 10)

            if store.filteredItems.isEmpty {
                Spacer()
                VStack(spacing: 6) {
                    Image(systemName: "doc.on.clipboard")
                        .font(.title2)
                        .foregroundStyle(.secondary)
                    Text(store.items.isEmpty ? "No encrypted clips yet" : "No matching clips")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                Spacer()
            } else {
                ScrollView {
                    LazyVStack(spacing: 8) {
                        ForEach(store.filteredItems) { item in
                            clipRow(item)
                        }
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                }
            }
        }
    }

    private func clipRow(_ item: DecryptedClipItem) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                if item.clip.pinned {
                    Image(systemName: "pin.fill")
                        .font(.caption2)
                        .foregroundStyle(.orange)
                }
                Text(item.clip.language)
                    .font(.system(.caption2, design: .monospaced))
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(Color.accentColor.opacity(0.15))
                    .clipShape(RoundedRectangle(cornerRadius: 4))

                Text(item.clip.device)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)

                Spacer()

                Button {
                    store.copyToPasteboard(item)
                } label: {
                    Image(systemName: "doc.on.doc")
                }
                .buttonStyle(.borderless)
                .disabled(!item.isDecrypted)
                .help("Copy decrypted text to clipboard")

                Button {
                    Task { await store.togglePin(item) }
                } label: {
                    Image(systemName: item.clip.pinned ? "pin.slash" : "pin")
                }
                .buttonStyle(.borderless)
                .help(item.clip.pinned ? "Unpin" : "Pin")

                Button(role: .destructive) {
                    Task { await store.deleteItem(item) }
                } label: {
                    Image(systemName: "trash")
                }
                .buttonStyle(.borderless)
                .help("Delete clip")
            }

            Text(item.plaintext ?? "[Locked — encrypted with different passphrase]")
                .font(.system(.caption, design: .monospaced))
                .foregroundStyle(item.isDecrypted ? Color.primary : Color.orange)
                .lineLimit(4)
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
                .onTapGesture {
                    store.copyToPasteboard(item)
                }
        }
        .padding(10)
        .background(Color(nsColor: .controlBackgroundColor))
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .stroke(item.clip.pinned ? Color.orange.opacity(0.4) : Color.secondary.opacity(0.2), lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    private var settingsPane: some View {
        Form {
            Section("Server Connection") {
                TextField("Server URL", text: $store.serverURL)
                TextField("Device Name", text: $store.deviceName)
                SecureField("Bearer API Token", text: $store.apiToken)
            }
            Section("Zero-Knowledge Vault Key") {
                SecureField("Vault Passphrase (never leaves Mac)", text: $store.passphrase)
                Text("Derives AES-256-GCM keys via PBKDF2-SHA256 (100,000 iterations). Wire-compatible with ClipSync Web Dashboard.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            HStack {
                Spacer()
                Button("Save & Sync") {
                    store.saveSettings()
                    showSettings = false
                }
                .buttonStyle(.borderedProminent)
                .disabled(!store.isConfigured)
            }
        }
        .formStyle(.grouped)
        .padding(.vertical, 4)
    }

    private var footerBar: some View {
        HStack {
            Text(store.statusMessage)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(1)
            Spacer()
            Button("Quit") {
                NSApplication.shared.terminate(nil)
            }
            .buttonStyle(.borderless)
            .font(.caption)
            .foregroundStyle(.secondary)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
    }
}

// MARK: - AppKit Menu-Bar Delegate & Entrypoint

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    private var statusItem: NSStatusItem?
    private let popover = NSPopover()
    private var store: ClipSyncStore?

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)

        let clipStore = ClipSyncStore()
        self.store = clipStore

        popover.contentSize = NSSize(width: 390, height: 500)
        popover.behavior = .transient
        popover.contentViewController = NSHostingController(
            rootView: PopoverContentView(store: clipStore)
        )

        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let button = item.button {
            button.image = NSImage(
                systemSymbolName: "lock.doc.fill",
                accessibilityDescription: "ClipSync"
            )
            button.action = #selector(togglePopover(_:))
            button.target = self
        }
        self.statusItem = item
    }

    @objc private func togglePopover(_ sender: AnyObject?) {
        guard let button = statusItem?.button else { return }
        if popover.isShown {
            popover.performClose(sender)
        } else {
            popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
            NSApp.activate(ignoringOtherApps: true)
        }
    }
}

@main
enum ClipSyncMain {
    static func main() {
        if CommandLine.arguments.contains("--self-test") {
            do {
                let sample = "ClipSync Swift 6 E2EE test — ⌘🔐"
                let pass = "correct-horse-battery-staple"
                let encrypted = try CryptoEngine.encrypt(plaintext: sample, passphrase: pass)
                let decrypted = try CryptoEngine.decrypt(payload: encrypted, passphrase: pass)
                guard decrypted == sample else {
                    fputs("Self-test failed: round-trip mismatch\n", stderr)
                    exit(1)
                }
                let encoded = try JSONEncoder().encode(encrypted)
                if let json = String(data: encoded, encoding: .utf8) {
                    print(json)
                }
                exit(0)
            } catch {
                fputs("Self-test error: \(error.localizedDescription)\n", stderr)
                exit(1)
            }
        }

        MainActor.assumeIsolated {
            let app = NSApplication.shared
            let delegate = AppDelegate()
            app.delegate = delegate
            app.run()
        }
    }
}
