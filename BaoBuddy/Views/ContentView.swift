import BaoBuddyCore
import SwiftUI

struct ContentView: View {
    @Bindable var model: AppModel
    @Environment(\.scenePhase) private var scenePhase

    private var refreshKey: String {
        let profile = model.profile
        return [profile?.id, profile?.openbao.issuerBindingKey, model.taskInbox.selected?.id.uuidString,
                scenePhase == .active ? "active" : "idle", String(model.selectedTab), String(model.taskInbox.demo)]
            .compactMap { $0 }.joined(separator: "|")
    }

    var body: some View {
        ZStack {
            TabView(selection: $model.selectedTab) {
                DashboardView(model: model)
                    .tabItem {
                        Label("Grants", image: "BaoBuddyGlyph")
                    }
                    .tag(0)

                TaskRequestsView(model: model)
                    .tabItem { Label("Requests", systemImage: "tray") }
                    .badge(model.taskInbox.rows.filter { $0.state == .waiting }.count)
                    .tag(2)

                SettingsView(model: model)
                    .tabItem {
                        Label("Settings", systemImage: "gearshape")
                    }
                    .tag(1)
            }
            .tint(BaoTheme.brand)
            .task(id: refreshKey) {
                guard scenePhase == .active else { return }
                let inbox = model.taskInbox
                inbox.configure(model)
                while !Task.isCancelled, inbox.selected != nil, !inbox.demo {
                    await inbox.refresh(model)
                    do { try await Task.sleep(for: .seconds(model.selectedTab == 2 ? 5 : 15)) } catch { return }
                }
            }
            .alert("Sync Agency revocations?", isPresented: Binding(
                get: { model.pendingConnection != nil },
                set: { if !$0 { model.pendingConnection = nil } }
            ), presenting: model.pendingConnection) { plan in
                Button("Cancel", role: .cancel) {}
                Button("Connect") { Task { await model.connectAgency(plan) } }
            } message: { plan in
                Text("For \(plan.profile.name), connect only if Agency Ops shows \(plan.code). BaoBuddy will verify revocations on refresh.")
            }
            .sheet(
                isPresented: Binding(
                    get: { model.pendingRequest != nil },
                    set: { presented in
                        if !presented { model.dismissApproval() }
                    }
                )
            ) {
                // The sheet shows the profile the request was parsed against, which may differ
                // from the active one when a link named another server.
                if let profile = model.pendingProfile, let request = model.pendingRequest {
                    ApprovalSheetView(model: model, profile: profile, request: request)
                        .presentationSizing(.form)
                }
            }
            .sheet(item: $model.pendingImportedProfile) { incoming in
                ConfirmProfileImportSheet(
                    profile: incoming,
                    plan: model.pendingImport,
                    onConfirm: { model.confirmPendingImportedProfile() },
                    onCancel: { model.cancelPendingImport() }
                )
                .presentationSizing(.form)
            }

            // App-switcher privacy shield so tokens and server details never leak into snapshots.
            if scenePhase != .active {
                ZStack {
                    Rectangle()
                        .fill(.regularMaterial)
                        .ignoresSafeArea()
                    VStack(spacing: 12) {
                        BaoBuddyEmblem(tint: BaoTheme.brand, size: 64)
                        Text(verbatim: "BaoBuddy")
                            .font(.title.weight(.semibold))
                            .foregroundStyle(.secondary)
                    }
                }
                .transition(.opacity)
            }
        }
    }
}
