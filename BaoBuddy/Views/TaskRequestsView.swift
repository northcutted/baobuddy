import BaoBuddyCore
import SwiftUI
import UserNotifications

struct TaskRequestsView: View {
    @Bindable var model: AppModel
    private var inbox: PhoneTaskInbox { model.taskInbox }
    @State private var review: AgentTask?
    @State private var pairing = false
    @State private var settingUp = false
    @State private var forget: AgentPairing?
    @AppStorage("phoneTaskNotices") private var notices = false

    var body: some View {
        NavigationStack {
            Group {
                if model.isDemoMode {
                    AgencyPracticeList { sample }
                } else {
                    List {
                        if inbox.demo {
                            sample
                        } else {
                            if let profile = model.profile {
                                devices(profile)
                            } else {
                                setup
                            }
                            if let problem = inbox.problem {
                                Section { Label(problem, systemImage: "exclamationmark.triangle").foregroundStyle(.orange) }
                            }
                            if let message = inbox.message {
                                Section { Label(message, systemImage: "info.circle").foregroundStyle(BaoTheme.brand) }
                            }
                            if inbox.selected != nil { requests }
                            recovery
                            AgencySetupSection(model: model)
                            options
                        }
                    }
                }
            }
            .listSectionSpacing(20)
            .baoReadableWidth()
            .navigationTitle("Requests")
            .refreshable { if !inbox.demo { await inbox.refresh(model) } }
            .toolbar {
                if model.isDemoMode {
                    Button("Exit Demo Mode") { model.exitDemoMode() }
                        .tint(Color.primary)
                        .accessibilityIdentifier("exitRequestsDemo")
                } else if inbox.demo {
                    Button("Done") { inbox.demo = false }
                } else if !inbox.demo && model.profile != nil && !model.areProfilesLocked {
                    Button { pairing = true } label: { Label("Pair Mac", systemImage: "plus") }
                        .accessibilityIdentifier("pairMac")
                }
            }
            .sheet(isPresented: $settingUp) { SetupWizardView(model: model, purpose: .agent) }
            .sheet(isPresented: $pairing) { PairMacView(model: model) }
            .sheet(item: $review) { item in
                TaskReviewSheet(model: model, task: item, example: inbox.demo)
            }
            .confirmationDialog("Forget this Mac?", isPresented: Binding(get: { forget != nil },
                set: { if !$0 { forget = nil } }), presenting: forget) { pair in
                Button("Forget Mac", role: .destructive) { inbox.forget(pair, model: model) }
            } message: { _ in
                Text("Outstanding revocation records stay on this phone. Unpair in Mac Settings to remove access to the listener.")
            }
        }
    }

    private var setup: some View {
        Section {
            VStack(alignment: .leading, spacing: 14) {
                BaoBuddyEmblem(size: 50)
                Text("Approve from your iPhone").font(.title2.bold())
                Text("Connect the same OpenBao or Vault server on both devices. Pair a Mac to review a request and let the agent continue.")
                    .foregroundStyle(.secondary)
                if !model.areProfilesLocked {
                    Button("Set up a server") { settingUp = true }.buttonStyle(.borderedProminent)
                }
            }.padding(.vertical, 10)
        }
    }

    @ViewBuilder private func devices(_ profile: BaoProfile) -> some View {
        Section {
            if model.profiles.count > 1 {
                Picker("Server", selection: Binding(get: { profile.id }, set: { model.selectProfile(id: $0) })) {
                    ForEach(model.profiles) { Text($0.displayName).tag($0.id) }
                }.disabled(inbox.busy != nil)
            } else {
                Label(profile.displayName, systemImage: "server.rack")
            }
            if let mac = inbox.selected {
                Menu {
                    ForEach(inbox.pairs) { pair in
                        Button(pair.pairing.target.displayName) { inbox.choose(pair.pairing) }
                    }
                    Button("Forget this Mac", role: .destructive) { forget = mac }
                } label: {
                    HStack {
                        BaoIconBadge(symbol: "desktopcomputer", tint: BaoTheme.brand, size: 34)
                        VStack(alignment: .leading) {
                            Text(mac.target.displayName).font(.headline)
                            Text(mac.target.host).font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Image(systemName: "chevron.up.chevron.down").font(.caption)
                    }
                }.disabled(inbox.busy != nil)
            } else if !AgencyGrant.isProfileName(profile.name) {
                if model.areProfilesLocked {
                    Text("Pairing is managed by your organization.")
                } else {
                    Button { pairing = true } label: { Label("Pair your Mac", systemImage: "qrcode.viewfinder") }
                }
            }
        } footer: {
            if let date = inbox.lastChecked {
                Text("Last checked \(date.formatted(date: .omitted, time: .standard))")
            } else if inbox.selected != nil || !AgencyGrant.isProfileName(profile.name) {
                Text("Keep your Mac awake and BaoBuddy running on the same network or VPN.")
            }
        }
    }

    @ViewBuilder private var requests: some View {
        let waiting = inbox.rows.filter { $0.state == .waiting }
        let active = inbox.rows.filter { $0.state != .waiting }
        Section("Waiting for you") {
            if waiting.isEmpty {
                if inbox.fetching && inbox.lastChecked == nil {
                    ProgressView("Checking Mac…")
                } else if inbox.offline {
                    Text("Requests unavailable").foregroundStyle(.secondary)
                } else {
                    Label("All caught up", systemImage: "checkmark.circle").foregroundStyle(.secondary)
                }
            }
            ForEach(waiting) { task in
                Button { review = task } label: { TaskRow(task: task) }
                    .disabled(inbox.offline || inbox.busy != nil)
            }
        }
        if !active.isEmpty {
            Section("Task access") {
                ForEach(active) { task in
                    VStack(alignment: .leading, spacing: 12) {
                        TaskRow(task: task)
                        if task.state == .active || task.state.needsAttention {
                            Button(task.state.needsAttention ? "Retry cleanup" : "Revoke access", role: .destructive) {
                                Task { await inbox.end(task, model: model) }
                            }.disabled(inbox.busy != nil)
                        }
                    }
                }
            }
        }
    }

    @ViewBuilder private var recovery: some View {
        let remaining = inbox.receipts.filter { receipt in !inbox.rows.contains { $0.id == receipt.id } }
        if !remaining.isEmpty {
            Section {
                ForEach(remaining) { receipt in
                    VStack(alignment: .leading, spacing: 6) {
                        Text(receipt.pairing.target.displayName).font(.headline)
                        Text(receipt.task.reason)
                        Text("Original deadline \(receipt.expires.formatted())").font(.caption).foregroundStyle(.secondary)
                        Button("Revoke with server", role: .destructive) {
                            Task { await inbox.end(receipt.task, receipt: receipt, model: model) }
                        }.disabled(inbox.busy != nil)
                    }
                }
            } header: { Text("Revocation records") } footer: {
                Text("A record lets you revoke a grant directly with the server, even if the Mac is offline. The grant may have ended already.")
            }
        }
    }

    private var options: some View {
        Section {
            if inbox.selected != nil {
                Toggle("Task notifications", isOn: Binding(get: { notices }, set: { enabled in
                    if !enabled {
                        notices = false
                        PhoneTaskInbox.clearNotifications()
                        return
                    }
                    Task {
                        notices = (try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound])) == true
                        if !notices { inbox.problem = "Allow notifications for BaoBuddy in Settings." }
                    }
                }))
            }
            Button { inbox.sample = .sample(); inbox.demo = true } label: {
                Label("Try a sample request", systemImage: "play.circle")
            }.accessibilityIdentifier("sampleRequest")
        } footer: {
            if inbox.selected != nil {
                Text("BaoBuddy checks for requests while open. Expiry alerts for approved tasks can arrive while the app is closed.")
            }
        }
    }

    private var sample: some View {
        Section {
            Label("Practice mode", systemImage: "flask").font(.subheadline.weight(.medium)).foregroundStyle(BaoTheme.brand)
            if inbox.sample.state == .waiting {
                Button { review = inbox.sample } label: { TaskRow(task: inbox.sample) }
                    .accessibilityIdentifier("reviewSampleRequest")
            } else if inbox.sample.state == .active {
                TaskRow(task: inbox.sample)
                Text("The agent resumed with read access to staging. Other grants are unchanged.")
                Button("End sample access", role: .destructive) { inbox.sample.state = .revoked }
                    .accessibilityIdentifier("endSampleAccess")
            } else {
                Label(inbox.sample.state == .denied ? "Request denied" : "Access ended", systemImage: "checkmark.shield")
                Button("Try again") { inbox.sample = .sample() }
            }
        } footer: {
            Text("This example runs entirely on your phone. No credentials are issued.").foregroundStyle(BaoTheme.requestDetail)
        }
    }
}

private struct TaskRow: View {
    let task: AgentTask
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Label(task.elevated ? "Elevated access" : "Task request", systemImage: task.elevated ? "exclamationmark.triangle.fill" : "person.badge.key")
                    .font(.subheadline.weight(.semibold)).foregroundStyle(task.elevated ? BaoTheme.elevated : BaoTheme.brand)
                Spacer()
                Text("\(task.minutes) min").font(.subheadline.monospacedDigit()).foregroundStyle(BaoTheme.requestDetail)
            }
            Text(task.reason).font(.headline).foregroundStyle(.primary)
            Text(task.policies.joined(separator: ", ")).font(.caption.monospaced()).foregroundStyle(BaoTheme.requestDetail)
            if task.state == .waiting {
                Label("Review request", systemImage: "chevron.right.circle").font(.subheadline.weight(.medium))
            } else if let expiry = task.expires, expiry > task.created, task.state == .active {
                HStack {
                    Text("Time remaining")
                    Text(timerInterval: task.created...expiry, countsDown: true).monospacedDigit()
                }.font(.subheadline)
            } else {
                Text(task.state.needsAttention ? "Cleanup needs attention" : "In progress").font(.subheadline)
            }
        }.multilineTextAlignment(.leading).padding(.vertical, 6)
    }
}
