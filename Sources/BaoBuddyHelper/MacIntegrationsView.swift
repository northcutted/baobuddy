#if os(macOS)
import AppKit
import BaoBuddyCore
import BaoBuddySSH
import SwiftUI

struct MacIntegrationsView: View {
    @Bindable var state: MenuBarState
    @AppStorage("muteTaskNotices") private var muted = false
    @State private var client = "Codex"
    @State private var copied = ""
    @State private var result = ""
    @State private var checking = false
    @State private var publicKey = ""
    @State private var host = ""
    @State private var invitation: AgentPairing?
    @State private var paired: [ListenerKeyEntry] = []
    @State private var pairingError = ""
    @State private var showPairing = false
    @State private var example: AgentTask.State?
    @State private var confirmPair = false
    @State private var confirmClear = false
    @State private var confirmRemove: AgentPairing?
    private let config = ListenerConfigFile(url: ReceiveListener.configURL(base: ReceiverPaths.defaultBase))

    var body: some View {
        Form {
            Section("Connect an agent") {
                Picker("Client", selection: $client) {
                    ForEach(["Codex", "Claude Code", "Cursor", "Other MCP client"], id: \.self) { Text($0) }
                }.pickerStyle(.segmented)
                if let profile = state.profile {
                    Text(profile.promptServerDescription).font(.headline)
                    Text(client == "Codex" ? "Add the server block to your Codex configuration, then restart the client." :
                         "Add this stdio server to your client’s MCP settings, then restart the client.")
                    HStack {
                        Button("Copy configuration") { copy(configuration, "Configuration copied") }
                        Button("Copy project rules") { copy(BaoAgentPrompts.renderAgentsMarkdown(profile: profile), "Rules copied") }
                        Text(copied).foregroundStyle(.secondary).font(.caption)
                    }.disabled(state.isClipboardDisabled)
                    HStack {
                        Button("Test helper and server") { test(profile) }.disabled(checking)
                        if checking { ProgressView().controlSize(.small) }
                        Text(result).font(.callout).textSelection(.enabled)
                    }
                    Text("Ask for 15 minutes of read access first. Review the policies, reason and server before approving. A task can run several commands until you revoke it or it expires.")
                        .foregroundStyle(.secondary)
                } else {
                    Label("Add a server in Servers and register a signing key under Hardware Keys.", systemImage: "1.circle")
                }
                Toggle("Notify me about requests and cleanup", isOn: Binding(get: { !muted }, set: { muted = !$0 }))
            }
            AgencyIntegrationSection(readiness: .inspect(state.profiles, active: state.profile))
            Section("Try a sample approval") {
                if let example {
                    HStack {
                        Label("Check staging health", systemImage: "stethoscope").font(.headline)
                        Spacer()
                        Text(example.title).foregroundStyle(MacBaoTheme.brand)
                    }
                    Text("Demo server · app-read · 15 min").font(.callout.monospaced())
                    HStack {
                        if example == .waiting {
                            Button("Deny") { self.example = .denied }
                            Button("Simulate approval") { self.example = .active }.buttonStyle(.borderedProminent)
                        } else if example == .active {
                            Text("The agent resumes with this task’s grant.")
                            Button("End sample access") { self.example = .revoked }
                        } else {
                            Button("Try again") { self.example = .waiting }
                        }
                        Spacer()
                        Button("Close sample") { self.example = nil }
                    }
                } else {
                    Button("Start walkthrough") { example = .waiting }
                }
                Text("The walkthrough stays on this Mac. It uses no credentials and makes no network requests.").font(.caption)
            }
            Section("Paired iPhones") {
                ForEach(paired, id: \.key) { entry in
                    if let pairing = entry.pairing {
                        HStack {
                            Label(entry.comment.isEmpty ? "iPhone" : entry.comment, systemImage: "iphone")
                            Text(String(pairing.phoneKey.prefix(12))).font(.caption.monospaced())
                            Spacer()
                            Text(entry.tasksOnly ? "Tasks only" : "Tasks and shared grants").foregroundStyle(.secondary)
                            Button("Unpair", role: .destructive) { confirmRemove = pairing }
                        }
                    }
                }
                DisclosureGroup("Pair an iPhone", isExpanded: $showPairing) {
                    Text("On your iPhone open Requests, select the same server and copy its SSH public key. Paste that public key below. Check the fingerprint on both screens.")
                    TextField("iPhone public key", text: $publicKey)
                    TextField("Mac host or VPN address", text: $host)
                    if let key = try? SSHPublicKey.parse(publicKey) {
                        Text(AgentPairing.fingerprint(key.type + " " + key.blob)).font(.caption.monospaced()).textSelection(.enabled)
                    }
                    Button("Create pairing code…") { confirmPair = true }
                        .disabled(state.profile == nil || publicKey.isEmpty || host.isEmpty || state.areProfilesLocked)
                    if let invitation, let code = try? invitation.code(), let image = MacQRCode.makeImage(from: code, dimension: 280) {
                        HStack {
                            Image(nsImage: image).interpolation(.none).padding(10).background(.white)
                                .accessibilityLabel("iPhone pairing code")
                            VStack(alignment: .leading, spacing: 10) {
                                Text("Scan in Requests within 10 minutes.").font(.headline)
                                Text("\(invitation.target.host) · \(invitation.target.port)")
                                Text("Mac host key").font(.caption)
                                Text(AgentPairing.fingerprint(invitation.target.hostKey)).font(.caption.monospaced())
                                Button("Copy pairing code") { copy(code, "Code copied") }.disabled(state.isClipboardDisabled)
                            }
                        }
                    }
                    if state.areProfilesLocked { Text("Your organization manages pairing for this profile.") }
                }
                if !pairingError.isEmpty { Text(pairingError).foregroundStyle(.orange) }
                Text("Pairing enables the built-in SSH listener on all Mac network interfaces. Keep it on trusted networks. Unpair on this Mac to remove the phone’s task access.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            if !state.tasks.history.isEmpty {
                Section("Task history") {
                    if state.tasks.history.contains(where: { !$0.state.isOpen }) {
                        Button("Clear finished tasks…", role: .destructive) { confirmClear = true }
                    }
                    ForEach(state.tasks.history) { task in
                        HStack {
                            VStack(alignment: .leading) {
                                Text(task.reason).font(.headline)
                                Text(task.policies.joined(separator: ", ")).font(.caption.monospaced())
                                Text("\(task.created.formatted()) · \(task.minutes) min · \(task.id.uuidString.prefix(8))")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer()
                            Text(task.state.title)
                            if task.state == .active || task.state.needsAttention {
                                Button("End access", role: .destructive) { state.tasks.end(task.id) }
                            }
                        }
                    }
                }
            }
        }
        .formStyle(.grouped)
        .onAppear {
            if let executable = RunningExecutable.realURL() {
                host = ReceiveSetupEnvironment.live(executable: executable).localHostName()
            }
            reload()
        }
        .onChange(of: state.activeProfileID) { _, _ in
            invitation = nil
            publicKey = ""
            result = ""
            reload()
        }
        .confirmationDialog("Clear finished tasks on this Mac?", isPresented: $confirmClear) {
            Button("Clear finished tasks", role: .destructive) { state.tasks.clearHistory() }
        } message: { Text("Pending and active tasks, cleanup records and the activity log are kept.") }
        .confirmationDialog("Allow this phone to review and end tasks?", isPresented: $confirmPair) {
            Button("Enable listener and pair") { pair() }
        } message: {
            Text("The phone can see reasons and policies for this server. The listener accepts authenticated connections on every network. The phone still needs a registered approval key to issue grants.")
        }
        .confirmationDialog("Remove this phone’s task access?", isPresented: Binding(get: { confirmRemove != nil },
            set: { if !$0 { confirmRemove = nil } }), presenting: confirmRemove) { pairing in
            Button("Unpair", role: .destructive) { remove(pairing) }
        } message: { _ in Text("Existing shared delivery access and active grants are unchanged.") }
    }

    private var configuration: String {
        let path = RunningExecutable.realURL()?.path ?? "/Applications/BaoBuddyHelper.app/Contents/MacOS/BaoBuddyHelper"
        let quoted = (try? JSONEncoder().encode(path)).flatMap { String(data: $0, encoding: .utf8) } ?? "\"bao-buddy\""
        let escaped = String(quoted.dropFirst().dropLast()).replacingOccurrences(of: "\\/", with: "/")
        return client == "Codex" ? BaoAgentPrompts.renderCodexMCPConfigTOML(binaryPath: escaped)
            : BaoAgentPrompts.renderMCPConfigJSON(binaryPath: escaped)
    }

    private func copy(_ text: String, _ feedback: String) {
        guard !state.isClipboardDisabled else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        copied = feedback
    }

    private func test(_ profile: BaoProfile) {
        checking = true
        result = ""
        Task {
            defer { checking = false }
            guard let executable = RunningExecutable.realURL(), await MacMCPCommand.checkIntegration(executable: executable) else {
                result = "The helper did not advertise the task tools. Check the installed app."
                return
            }
            let health = await MenuBarState.connectionHealthResult(for: profile)
            guard state.profile == profile else { return }
            if !health.ok {
                result = health.message
            } else if state.tasks.problem != nil {
                result = "The task service needs attention. Check the menu bar."
            } else if MacSettingsLogic.scopedPublicKeyPEM(for: profile).isEmpty {
                result = "MCP tools ready. Server reachable. Create a signing key in Hardware Keys."
            } else {
                result = "MCP tools ready. Server reachable. Signing key present. Confirm registration with a short approval."
            }
        }
    }

    private func reload() {
        do {
            paired = try config.read().keys.filter { $0.profileID == state.profile?.id && $0.pairing != nil }
            pairingError = ""
        } catch { pairingError = error.localizedDescription }
    }

    private func pair() {
        do {
            guard let profile = state.profile, !state.areProfilesLocked, !profile.isDemoProfile else { throw AgentTaskError.invalidPairing }
            var file = try config.read()
            let key = try SSHPublicKey.parse(publicKey)
            let target = BaoT3GranterConfig(name: Host.current().localizedName ?? "Mac", host: host,
                port: file.port, user: NSUserName(), hostKey: try SSHHostKeyStore().loadOrCreate().openSSHPublicKey)
            try target.validateForSSH()
            let code = AgentPairing(profile: profile, target: target, phonePublicKey: publicKey)
            guard try code.code().utf8.count <= 2200 else { throw AgentTaskError.invalidPairing }
            try file.pair(key, invitation: code)
            try config.write(file)
            ReceiveListener.postChange()
            invitation = code
            reload()
        } catch { pairingError = error.localizedDescription }
    }

    private func remove(_ pairing: AgentPairing) {
        do {
            var file = try config.read()
            file.unpair(pairing.id)
            try config.write(file)
            ReceiveListener.postChange()
            invitation = nil
            reload()
        } catch { pairingError = error.localizedDescription }
    }
}
/// The sample has no reference to the real grant or delivery services.
private struct AgencyIntegrationSection: View {
    let readiness: AgencyProfileReadiness
    @State private var sample: AgencyPractice?

    var body: some View {
        Section("Agency workspace") {
            if case let .configured(profile, write) = readiness {
                Label("Profile checked locally", systemImage: "checkmark.shield")
                LabeledContent("Server", value: profile.displayName)
                LabeledContent("Issuer", value: profile.openbao.normalizedBaseEndpoint)
                LabeledContent("Receiver", value: profile.t3Granter.sshDestination)
                LabeledContent("Read only", value: profile.openbao.policies.read)
                if write {
                    LabeledContent("Read and write", value: [profile.openbao.policies.read, profile.openbao.policies.write].joined(separator: ", "))
                }
            }
            Text(readiness.guidance).fixedSize(horizontal: false, vertical: true)
            if let sample {
                review(sample)
            } else {
                HStack {
                    Button("Review read access") { sample = AgencyPractice() }
                    Button("Review write access") { sample = AgencyPractice(write: true) }
                }
            }
            Text("The walkthrough stays on this Mac. It uses no credentials and makes no network requests.").font(.caption)
        }
    }

    @ViewBuilder
    private func review(_ item: AgencyPractice) -> some View {
        Label("Practice mode", systemImage: "flask").font(.headline)
        LabeledContent("Workspace", value: item.workspace)
        LabeledContent("Duration") { Text("1 hour") }
        Label(item.write ? "Read and write" : "Read only", systemImage: item.write ? "pencil" : "eye")
        Text("All workloads in this workspace can use this access.").font(.callout)
        LabeledContent("Policies", value: item.policies.joined(separator: ", "))
        LabeledContent("Receiver", value: item.receiver)
        LabeledContent("Issuer", value: item.issuer)
        LabeledContent("Reason", value: item.reason)
        LabeledContent("Request ID", value: item.requestID).textSelection(.enabled)
        Text("In a live request, confirm in BaoBuddy and deny or revoke in Agency Ops.")
            .font(.caption).fixedSize(horizontal: false, vertical: true)
        switch item.stage {
        case .waiting:
            HStack {
                Button("Simulate approval") { sample?.decide(review: item.id, approve: true) }
                Button("Deny", role: .destructive) { sample?.decide(review: item.id, approve: false) }
                Spacer()
                Button("Close sample") { sample = nil }
            }
        case .active:
            Label("Sample access active", systemImage: "checkmark.shield")
            Button("End sample access", role: .destructive) { sample?.end() }
        case .denied, .ended:
            Label(item.stage == .denied ? "Request denied" : "Access ended", systemImage: "checkmark.shield")
            Button("Try again") { sample = nil }
        }
    }
}
#endif
