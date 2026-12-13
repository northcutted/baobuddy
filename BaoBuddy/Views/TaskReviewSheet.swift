import BaoBuddyCore
import SwiftUI

struct TaskReviewSheet: View {
    @Bindable var model: AppModel
    let task: AgentTask
    let example: Bool
    @Environment(\.dismiss) private var dismiss
    private var inbox: PhoneTaskInbox { model.taskInbox }
    private var accent: Color { task.elevated ? BaoTheme.elevated : BaoTheme.brand }

    private var valid: Bool {
        if example { return inbox.demo && inbox.sample.id == task.id }
        return inbox.rows.contains(task) && !inbox.offline && task.reviewDeadline > Date()
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    HStack(spacing: 14) {
                        BaoBuddyEmblem(tint: accent, size: 46)
                        VStack(alignment: .leading, spacing: 4) {
                            Text(task.elevated ? "Elevated access" : "Temporary access").font(.headline)
                            Text(example ? "Practice mode" : model.profile?.promptServerDescription ?? "Server unavailable")
                                .font(.subheadline).foregroundStyle(.secondary)
                        }
                    }
                    if let name = task.reportedClient {
                        LabeledContent("Client (self-reported)", value: name)
                    }
                    LabeledContent("Destination", value: example ? "Sample Mac" : inbox.selected?.target.displayName ?? "Unavailable")
                    if !example, let target = inbox.selected?.target {
                        LabeledContent("Host", value: target.sshDestination)
                        LabeledContent("Host key", value: target.hostKeyFingerprint)
                    }
                    LabeledContent("Maximum time", value: "\(task.minutes) min")
                    LabeledContent("Request", value: String(task.id.uuidString.prefix(8)))
                }
                Section("Reason supplied by the agent") { Text(task.reason).font(.body.weight(.medium)) }
                Section {
                    if !example, let pair = inbox.selected, let profile = model.profile,
                       let request = try? task.validated(profile: profile, pairedProfileID: pair.profileID) {
                        ForEach(request.grant.policyDetails(profile: profile)) { policy in
                            VStack(alignment: .leading, spacing: 5) {
                                if policy.isUncatalogued { Label("Outside catalog", systemImage: "exclamationmark.triangle") }
                                if policy.isElevated { Label("Elevated", systemImage: "exclamationmark.shield").foregroundStyle(.orange) }
                                Text(policy.name).font(.body.monospaced())
                                if !policy.path.isEmpty { Text(policy.path).font(.caption).foregroundStyle(.secondary) }
                            }
                        }
                    } else {
                        ForEach(task.policies, id: \.self) { Text($0).font(.body.monospaced()) }
                    }
                } header: { Text("Policies") } footer: {
                    Text("Commands on the Mac receive a reusable token. Other processes under that account may also use it.")
                }
                if !example {
                    TimelineView(.periodic(from: .now, by: 1)) { _ in
                        if valid {
                            LabeledContent("Review closes in") {
                                Text(timerInterval: task.created...task.reviewDeadline, countsDown: true)
                                    .monospacedDigit().multilineTextAlignment(.trailing)
                            }
                        } else {
                            Label("This request is no longer available.", systemImage: "clock.badge.exclamationmark")
                        }
                    }
                }
            }
            .navigationTitle("Review request")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Close") { dismiss() }.disabled(inbox.busy != nil) }
            }
            .safeAreaInset(edge: .bottom) {
                VStack(spacing: 10) {
                    Button { respond(approve: true) } label: {
                        HStack {
                            if inbox.busy != nil { ProgressView() } else if example { Label("Simulate approval", systemImage: "checkmark.shield") } else { Label(model.biometry.approveButtonTitle, systemImage: "lock.shield") }
                        }.frame(maxWidth: .infinity, minHeight: 44)
                    }.primaryBaoButton(tint: accent).accessibilityIdentifier("approveTask")
                    Button("Deny request", role: .destructive) { respond(approve: false) }
                        .frame(minHeight: 36).accessibilityIdentifier("denyTask")
                }
                .disabled(inbox.busy != nil || !valid)
                .padding(.horizontal, 20).padding(.vertical, 8).background(.bar)
            }
        }
        .interactiveDismissDisabled(inbox.busy != nil)
    }

    private func respond(approve: Bool) {
        guard valid else { dismiss(); return }
        if example {
            inbox.sample.state = approve ? .active : .denied
            inbox.sample.expires = approve ? Date().addingTimeInterval(900) : nil
            dismiss()
            return
        }
        Task {
            if approve { await inbox.approve(task, model: model) } else { await inbox.end(task, model: model) }
            dismiss()
        }
    }
}

struct PairMacView: View {
    @Bindable var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var scanning = false
    @State private var code = ""
    @State private var candidate: AgentPairing?
    @State private var problem: String?
    @State private var connecting = false
    @State private var copied = false

    var body: some View {
        NavigationStack {
            Form {
                Section("1 · Register this phone") {
                    Text("On the Mac, open BaoBuddy Settings → Integrations → Pair an iPhone. Use the same server on both devices.")
                    if model.sshPublicKey.isEmpty {
                        Button("Create SSH key") { model.ensureSSHKey(); problem = model.errorMessage }
                    } else {
                        if !model.isClipboardDisabled {
                            Button(copied ? "Public key copied" : "Copy SSH public key") {
                                UIPasteboard.general.string = model.sshPublicKey
                                copied = true
                            }
                        }
                        Text("Compare this fingerprint with the one beside the key on your Mac.").font(.caption)
                        Text(AgentPairing.fingerprint(model.sshPublicKey)).font(.caption.monospaced()).textSelection(.enabled)
                    }
                }
                if !model.sshPublicKey.isEmpty {
                    Section("2 · Scan the Mac’s code") {
                        Button { scanning = true } label: { Label("Scan pairing code", systemImage: "qrcode.viewfinder") }
                        if !model.isClipboardDisabled {
                            TextField("Or paste a pairing code", text: $code).textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                            Button("Review code") {
                                do { candidate = try model.taskInbox.inspect(code, model: model); problem = nil } catch { candidate = nil; problem = error.localizedDescription }
                            }.disabled(code.isEmpty)
                        }
                    }
                }
                if let candidate {
                    Section("3 · Verify the Mac") {
                        Text(candidate.target.displayName).font(.headline)
                        Text(candidate.target.sshDestination).font(.subheadline.monospaced())
                        Text("Compare the Mac host key with the code shown in Settings.")
                        Text(AgentPairing.fingerprint(candidate.target.hostKey)).font(.caption.monospaced())
                        Button {
                            connecting = true
                            Task {
                                defer { connecting = false }
                                do {
                                    try await model.taskInbox.confirm(candidate, model: model)
                                    dismiss()
                                } catch { problem = error.localizedDescription }
                            }
                        } label: {
                            if connecting { ProgressView() } else { Label("Verify and pair", systemImage: "checkmark.shield") }
                        }.disabled(connecting)
                    }
                }
                if let problem { Text(problem).foregroundStyle(.orange) }
            }
            .navigationTitle("Pair Mac")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Close") { dismiss() }.disabled(connecting) }
            }
            .sheet(isPresented: $scanning) {
                QRScannerSheetView(enforceTLSPinning: model.enforceTLSPinning, taskCode: { raw in
                    candidate = try model.taskInbox.inspect(raw, model: model)
                    problem = nil
                }, onScanned: { _ in })
            }
        }.interactiveDismissDisabled(connecting)
    }
}
