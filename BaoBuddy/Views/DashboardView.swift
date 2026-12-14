import BaoBuddyCore
import SwiftUI
#if canImport(UIKit)
import UIKit
#endif

struct DashboardView: View {
    @Bindable var model: AppModel
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.accessibilityDifferentiateWithoutColor) private var differentiateWithoutColor
    /// Row icons' column, 20 pt at the default text size, growing with the text beside it.
    @ScaledMetric(relativeTo: .subheadline) private var iconColumnWidth: CGFloat = 20

    /// What the person has chosen for the next grant; it also builds the request (BaoBuddyCore).
    @State private var composer = GrantComposerState()
    @State private var catalogFilter: String = ""
    /// Folded groups of a long catalog that are open. Groups holding a chosen entry start open.
    @State private var expandedGroups: Set<String> = []
    @State private var reviewError: String?
    @State private var revealedArtifacts: Set<String> = []
    /// Keep the reviewed host and records fixed even if status refreshes while the alert is open.
    private struct Revocation {
        let profile: BaoProfile
        let recovery: AppModel.RemoteRecovery?
    }
    @State private var revocation: Revocation?
    @State private var disconnect: AppModel.AgencyConnection?
    @State private var revealDirectToken: Bool = false
    @State private var copiedDirectToken: Bool = false
    @State private var showSetupWizard: Bool = false
    @State private var showQRScanner: Bool = false
    @State private var showActivitySheet: Bool = false
    @State private var showHelpSheet: Bool = false
    @State private var isTestingHealth: Bool = false
    @State private var healthResult: (ok: Bool, message: String)?

    private func isElevated(profile: BaoProfile) -> Bool {
        composer.isElevated(profile: profile)
    }

    var body: some View {
        NavigationStack {
            Group {
                if let profile = model.profile {
                    configuredList(profile: profile)
                        .baoReadableWidth()
                } else {
                    onboardingView
                        .baoReadableWidth()
                }
            }
            .navigationTitle(model.profile == nil ? Text(verbatim: "BaoBuddy") : Text("Grants"))
            .navigationBarTitleDisplayMode(horizontalSizeClass == .regular ? .inline : .large)
            .toolbar {
                if model.profile != nil {
                    ToolbarItem(placement: .topBarLeading) {
                        Button {
                            showActivitySheet = true
                        } label: {
                            Label("Activity", systemImage: "clock.arrow.circlepath")
                        }
                        .accessibilityIdentifier("activityButton")
                    }
                }
                if !model.profiles.isEmpty {
                    ToolbarItem(placement: .topBarTrailing) {
                        Menu {
                            ForEach(model.profiles) { item in
                                Button {
                                    BaoHaptics.impact()
                                    model.selectProfile(id: item.id)
                                } label: {
                                    if item.id == model.profile?.id {
                                        Label(item.displayName, systemImage: "checkmark")
                                    } else {
                                        Text(item.displayName)
                                    }
                                }
                            }
                            Divider()
                            Button {
                                Task { await runHealthCheck() }
                            } label: {
                                Label("Test OpenBao Connection", systemImage: "network")
                            }
                            .disabled(isTestingHealth)
                        } label: {
                            Label("Server", systemImage: "server.rack")
                        }
                        .accessibilityIdentifier("serverMenu")
                    }
                }
            }
            .sheet(isPresented: $showSetupWizard) {
                SetupWizardView(model: model)
                    .presentationSizing(.form)
            }
            .sheet(isPresented: $showQRScanner) {
                QRScannerSheetView(enforceTLSPinning: model.enforceTLSPinning) { scanned in
                    model.stageImport(scanned)
                }
                .presentationSizing(.form)
            }
            .sheet(isPresented: $showActivitySheet) {
                ActivitySheetView(model: model)
                    .presentationSizing(.form)
            }
            .sheet(isPresented: $showHelpSheet) {
                HelpSheetView(model: model)
                    .presentationSizing(.form)
            }
            .onChange(of: scenePhase == .active && model.selectedTab == 0) { _, visible in
                guard visible, model.agencyConnection != nil,
                      !model.isApproving, !model.isRevoking, !model.isLoadingStatus, model.pendingConnection == nil else { return }
                Task { await model.refreshVMStatus() }
            }
            .task(id: model.profile) {
                healthResult = nil
                syncComposerDefaults(for: model.profile)
                if let profile = model.profile, profile.hasRemoteTarget {
                    await model.refreshVMStatus()
                }
            }
        }
    }

    private func configuredList(profile: BaoProfile) -> some View {
        let durationOptions = [1, 2, 4, 8, 12].filter { $0 <= profile.openbao.maxHours }
        let elevated = isElevated(profile: profile)
        let canReview = composer.canReview(profile: profile)

        return List {
            BaoRegularColumnTitle(title: "Grants")

            if model.isDemoMode {
                Section {
                    BaoDemoBanner {
                        model.exitDemoMode()
                    }
                    Button { model.selectedTab = 2 } label: {
                        Label("Try an Agency request", systemImage: "building.2")
                    }
                    .accessibilityIdentifier("tryAgencyRequest")
                }
            }

            if let banner = model.bannerMessage {
                Section {
                    HStack(spacing: 10) {
                        Image(systemName: "checkmark.circle.fill")
                            .foregroundStyle(BaoTheme.active)
                            .accessibilityHidden(true)
                        Text(banner)
                            .font(.subheadline)
                        Spacer()
                        Button {
                            model.bannerMessage = nil
                        } label: {
                            Image(systemName: "xmark")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.secondary)
                                .frame(minWidth: 44, minHeight: 44)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("Dismiss")
                        .accessibilityIdentifier("dismissBanner")
                    }
                }
            }

            if let error = model.errorMessage {
                Section {
                    HStack(spacing: 10) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                            .accessibilityHidden(true)
                        Text(error)
                            .font(.subheadline)
                            .foregroundStyle(.red)
                        Spacer()
                        Button {
                            model.errorMessage = nil
                        } label: {
                            Image(systemName: "xmark")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.secondary)
                                .frame(minWidth: 44, minHeight: 44)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("Dismiss")
                    }
                }
            }

            if let token = model.directToken {
                directTokenSection(token: token)
            }

            Section {
                serverSummaryRows(profile: profile)
                if profile.hasRemoteTarget {
                    remoteStatusRows(profile: profile)
                }
            }

            ComposerBundleSection(profile: profile, composer: $composer) { error in
                if let error {
                    BaoHaptics.notify(.error)
                    reviewError = error.localizedDescription
                } else {
                    openGroupsWithChoices(profile: profile)
                }
            }

            Section {
                if profile.isDemoProfile {
                    Picker("Demo Delivery", selection: $composer.target) {
                        Text("Remote Host").tag(GrantTarget.t3)
                        Text("Direct Token").tag(GrantTarget.mac)
                    }
                    .baoSegmentedPicker()
                    .accessibilityIdentifier("demoDeliveryPicker")
                    .listRowInsets(EdgeInsets(top: 10, leading: 16, bottom: 4, trailing: 16))
                }

                Picker("Duration", selection: $composer.hours) {
                    ForEach(durationOptions.isEmpty ? [1] : durationOptions, id: \.self) { option in
                        Text("\(option)h", comment: "Grant duration option: a number of hours, abbreviated (h = hours).").tag(option)
                    }
                }
                .baoSegmentedPicker()
                .listRowInsets(EdgeInsets(top: 10, leading: 16, bottom: 10, trailing: 16))

                if profile.openbao.usesCustomPolicies {
                    if GrantCatalogLayout.isLarge(profile.openbao.grantPolicies) {
                        ComposerCatalogFilter(text: $catalogFilter)
                    }
                    if let ungrouped = catalogSections(profile: profile).first(where: \.isUngrouped) {
                        ComposerPolicyRows(entries: ungrouped.entries, composer: $composer)
                    }
                    ComposerExtraPolicyRows(composer: $composer)
                    if !catalogFilter.isEmpty, catalogSections(profile: profile).isEmpty {
                        Text("No secrets match “\(catalogFilter)”.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                } else {
                    Toggle(isOn: $composer.write) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Allow Secret Writes")
                            Text(profile.openbao.policies.write)
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                        }
                    }
                    .tint(BaoTheme.elevated)

                    if profile.hasRemoteTarget && profile.supportsPushTokens {
                        Toggle(isOn: $composer.push) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("GitHub Push Token")
                                Text("1-hour scoped Contents write")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .tint(BaoTheme.elevated)
                    }
                }
            } header: {
                Text(profile.hasRemoteTarget ? "New Grant for \(profile.targetDisplayName)" : "New Scoped Token")
            } footer: {
                if !profile.isDemoProfile && !profile.openbao.isTLSPinned {
                    Label("TLS not pinned: this server is trusted through the system certificate store.", systemImage: "lock.trianglebadge.exclamationmark")
                }
            }

            if profile.openbao.usesCustomPolicies {
                ForEach(catalogSections(profile: profile).filter { !$0.isUngrouped }) { section in
                    let collapsible = GrantCatalogLayout.isLarge(profile.openbao.grantPolicies)
                    // A filter opens every group that still has a match.
                    let expanded = !collapsible || !catalogFilter.isEmpty || expandedGroups.contains(section.id)
                    Section {
                        if expanded {
                            ComposerPolicyRows(entries: section.entries, composer: $composer)
                        }
                    } header: {
                        ComposerGroupHeader(
                            section: section,
                            selectedCount: composer.selectedCount(in: section.entries),
                            isCollapsible: collapsible && catalogFilter.isEmpty,
                            isExpanded: expanded
                        ) {
                            if expandedGroups.contains(section.id) {
                                expandedGroups.remove(section.id)
                            } else {
                                expandedGroups.insert(section.id)
                            }
                        }
                    }
                }
            }

            if !profile.openbao.usesCustomPolicies && !profile.openbao.keys.isEmpty {
                Section("Restricted Keys") {
                    ForEach(profile.openbao.keys) { item in
                        let selected = composer.keys.contains(item.name)
                        Button {
                            BaoHaptics.impact()
                            if selected {
                                composer.keys.remove(item.name)
                            } else {
                                composer.keys.insert(item.name)
                            }
                        } label: {
                            HStack {
                                Label(item.name, systemImage: "key")
                                    .foregroundStyle(.primary)
                                Spacer()
                                if selected {
                                    Image(systemName: "checkmark")
                                        .font(.body.weight(.semibold))
                                        .foregroundStyle(BaoTheme.elevated)
                                        .accessibilityHidden(true)
                                }
                            }
                            .frame(minHeight: 36)
                        }
                        .accessibilityAddTraits(selected ? [.isSelected] : [])
                    }
                }
            }

            if composer.effectiveTarget(profile: profile) == .t3 && !profile.openbao.ssh.hosts.isEmpty {
                ComposerSSHSection(profile: profile, composer: $composer)
            }

            if !profile.openbao.enabledExtensions.isEmpty {
                Section {
                    ForEach(profile.openbao.enabledExtensions) { ext in
                        Toggle(isOn: Binding(
                            get: { composer.extensions.contains(ext.id) },
                            set: { isOn in
                                BaoHaptics.impact()
                                if isOn {
                                    composer.extensions.insert(ext.id)
                                } else {
                                    composer.extensions.remove(ext.id)
                                }
                            }
                        )) {
                            HStack(alignment: .center, spacing: 10) {
                                Image(systemName: ext.icon)
                                    .font(.subheadline)
                                    .foregroundStyle(ext.elevated ? BaoTheme.elevated : BaoTheme.brand)
                                    .frame(width: iconColumnWidth, alignment: .center)
                                    .accessibilityHidden(true)
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 6) {
                                        Text(ext.displayLabel)
                                            .font(.subheadline)
                                        // Elevated is marked by shape as well as colour, as policies are.
                                        if ext.elevated {
                                            Image(systemName: "exclamationmark.triangle.fill")
                                                .baoCaption2Font()
                                                .foregroundStyle(BaoTheme.elevated)
                                                .accessibilityLabel("Elevated")
                                        }
                                    }
                                    Text(ext.endpoint)
                                        .font(.caption.monospaced())
                                        .foregroundStyle(.secondary)
                                }
                            }
                        }
                        .tint(ext.elevated ? BaoTheme.elevated : BaoTheme.brand)
                        .accessibilityIdentifier("extension-\(ext.id)")
                    }
                } header: {
                    Text("Credentials")
                } footer: {
                    Text(profile.hasRemoteTarget
                         ? "Minted with the grant and delivered to \(profile.targetDisplayName). They end when the grant is revoked or expires."
                         : "Minted with the grant and shown here. They end when the grant is revoked or expires.")
                }
            }

            ComposerScopeNote(profile: profile, composer: composer)

            Section("Audit Reason") {
                BaoTextField("Why is this grant needed?", text: $composer.why)
            }

        }
        .listStyle(.insetGrouped)
        .listSectionSpacing(.compact)
        .alert("Can't Review This Grant", isPresented: Binding(
            get: { reviewError != nil },
            set: { if !$0 { reviewError = nil } }
        )) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(reviewError ?? "")
        }
        .alert("Disconnect revocation sync?", isPresented: Binding(
            get: { disconnect != nil },
            set: { if !$0 { disconnect = nil } }
        ), presenting: disconnect) { plan in
            Button("Cancel", role: .cancel) {}
            Button("Disconnect", role: .destructive) { model.disconnectAgency(plan) }
        } message: { _ in
            Text("Saved grants and access stay unchanged. You can reconnect from Agency Ops.")
        }
        // A confirmationDialog can hide Cancel behind a tap outside its popover.
        .alert("Revoke Grant", isPresented: Binding(
            get: { revocation != nil },
            set: { if !$0 { revocation = nil } }
        ), presenting: revocation) { plan in
            Button("Cancel", role: .cancel) {}
            Button("Revoke", role: .destructive) {
                Task {
                    guard model.profile == plan.profile else { return }
                    await model.revokeVMGrant(recovering: plan.recovery)
                }
            }
        } message: { plan in
            if plan.recovery != nil {
                Text("Revoke all grants saved on this device for \(plan.profile.targetDisplayName) through OpenBao?")
            } else {
                Text("Revoke active grant on \(plan.profile.targetDisplayName)?")
            }
        }
        .refreshable {
            await model.refreshVMStatus()
        }
        // Pinned below the list, so approving never needs a scroll past the options.
        .safeAreaInset(edge: .bottom, spacing: 0) {
            reviewButton(profile: profile, elevated: elevated, canReview: canReview)
                // On iPad the button keeps the list's readable column rather than the window's width.
                .frame(maxWidth: 700)
                .frame(maxWidth: .infinity)
                .padding(.horizontal, 20)
                .padding(.top, 12)
                .padding(.bottom, 8)
                // Rows fade out under the button instead of showing between it and the tab bar.
                .background {
                    LinearGradient(
                        stops: [
                            .init(color: Color(.systemGroupedBackground).opacity(0), location: 0),
                            .init(color: Color(.systemGroupedBackground), location: 0.3)
                        ],
                        startPoint: .top,
                        endPoint: .bottom
                    )
                    .ignoresSafeArea(edges: .bottom)
                }
        }
    }

    private func reviewButton(profile: BaoProfile, elevated: Bool, canReview: Bool) -> some View {
        Button {
            BaoHaptics.impact(.medium)
            // The same request a link or the CLI would build, held to the same rules; a request
            // that breaks one is explained here instead of opening the sheet.
            do {
                model.presentApproval(for: try composer.review(profile: profile))
            } catch {
                BaoHaptics.notify(.error)
                reviewError = error.localizedDescription
            }
        } label: {
            HStack(spacing: 8) {
                // With Differentiate Without Color, an elevated grant is marked by shape, not only orange.
                Image(systemName: elevated && differentiateWithoutColor
                      ? "exclamationmark.triangle.fill"
                      : model.biometry.systemImage)
                    .accessibilityHidden(true)
                Text("Review & Approve")
                    .font(.headline)
            }
            .frame(maxWidth: .infinity, minHeight: 46, alignment: .center)
            .multilineTextAlignment(.center)
        }
        .primaryBaoButton(tint: elevated ? BaoTheme.elevated : BaoTheme.brand)
        .accessibilityValue(elevated ? Text("Elevated") : Text(verbatim: ""))
        .disabled(!canReview)
        .accessibilityIdentifier("reviewAndApprove")
    }

    /// The server this screen grants against, on one line. Its address and limits are in Settings.
    @ViewBuilder
    private func serverSummaryRows(profile: BaoProfile) -> some View {
        BaoAdaptiveStack(spacing: 10) {
            BaoIconBadge(symbol: profile.isDemoProfile ? "flask.fill" : "server.rack", tint: BaoTheme.brand, size: 30)
            Text(profile.displayName)
                .font(.headline)
                .lineLimit(dynamicTypeSize.isAccessibilitySize ? nil : 1)
            Spacer(minLength: 4)
            if isTestingHealth {
                ProgressView().controlSize(.small)
            }
            if profile.isDemoProfile {
                BaoStatusPill(title: "Demo", tint: BaoTheme.brand, symbol: "flask.fill")
            } else if profile.openbao.isTLSPinned {
                BaoStatusPill(title: "Pinned TLS", tint: BaoTheme.active, symbol: "lock.fill")
            } else {
                BaoStatusPill(title: "System CAs", tint: BaoTheme.elevated, symbol: "lock.trianglebadge.exclamationmark")
            }
        }

        if let healthResult {
            Label(
                healthResult.message,
                systemImage: healthResult.ok ? "checkmark.circle.fill" : "exclamationmark.triangle.fill"
            )
            .font(.caption)
            .foregroundStyle(healthResult.ok ? BaoTheme.active : .red)
        }
    }

    private func runHealthCheck() async {
        isTestingHealth = true
        defer { isTestingHealth = false }
        switch await model.checkServerHealth() {
        case let .success(health):
            if health.sealed {
                healthResult = (false, String(localized: "Reachable over TLS, but OpenBao is sealed.", comment: "Connection test result. Sealed means the OpenBao server is locked and can't serve secrets until an operator unseals it."))
                BaoHaptics.notify(.warning)
            } else {
                healthResult = (true, health.version.isEmpty
                    ? String(localized: "Connected — OpenBao (unsealed).", comment: "Connection test result. OpenBao is a product name. Unsealed means the server is unlocked and serving secrets.")
                    : String(localized: "Connected — OpenBao v\(health.version) (unsealed).", comment: "Connection test result. %@ is the server's version number. Unsealed means the server is unlocked and serving secrets."))
                BaoHaptics.notify(.success)
            }
        case let .failure(error):
            healthResult = (false, error.localizedDescription)
            BaoHaptics.notify(.error)
        }
    }

    /// The grant on the remote host: what is live, and the way to end it. Parts with nothing
    /// granted are left out; pulling the list down refreshes.
    @ViewBuilder
    private func remoteStatusRows(profile: BaoProfile) -> some View {
        let headerState = model.targetStatus?.headerState ?? .inactive
        let active = model.targetStatus?.hasActiveGrant ?? false
        let showWarningHeader = headerState == .unknown || model.targetStatus?.unavailableReason != nil
            || model.targetStatus?.entries.isEmpty == true
        let showActiveHeader = headerState == .active
        Group {
            HStack {
                Label {
                    VStack(alignment: .leading, spacing: 1) {
                        Text(showWarningHeader ? "Status Unknown" : (showActiveHeader ? "Active Grant" : "No Active Grant"))
                            .font(.subheadline.weight(.semibold))
                        Text(profile.targetDisplayName)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                } icon: {
                    if showWarningHeader {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .font(.subheadline)
                            .foregroundStyle(BaoTheme.elevated)
                            .accessibilityHidden(true)
                    } else {
                        Image(showActiveHeader ? "BaoBuddyGlyphUnlocked" : "BaoBuddyGlyph")
                            .resizable()
                            .scaledToFit()
                            .frame(width: 22, height: 18)
                            .foregroundStyle(showActiveHeader ? BaoTheme.active : .secondary)
                            .accessibilityHidden(true)
                    }
                }
                Spacer()
                if model.isLoadingStatus {
                    ProgressView()
                }
            }

            if let status = model.targetStatus {
                if let unavailable = status.unavailableReason {
                    Label(unavailable, systemImage: "wifi.exclamationmark")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(status.entries.filter { $0.state != .inactive }) { entry in
                        let statusColor: Color = switch entry.state {
                        case .active: BaoTheme.active
                        case .unknown: BaoTheme.elevated
                        case .inactive: .secondary
                        }
                        HStack(alignment: .firstTextBaseline, spacing: 10) {
                            Image(systemName: entry.systemImage)
                                .font(.subheadline)
                                .foregroundStyle(entry.state == .unknown ? BaoTheme.elevated : (entry.isActive ? BaoTheme.brand : .secondary))
                                .frame(width: iconColumnWidth, alignment: .center)
                                .accessibilityHidden(true)

                            VStack(alignment: .leading, spacing: 3) {
                                BaoAdaptiveStack(spacing: 8) {
                                    Text(entry.label)
                                        .font(.subheadline)
                                        .foregroundStyle(entry.state == .inactive ? .secondary : .primary)
                                    Spacer(minLength: 8)
                                    Text(entry.statusText)
                                        .font(.subheadline.weight(entry.state == .inactive ? .regular : .medium))
                                        .foregroundStyle(statusColor)
                                        .multilineTextAlignment(dynamicTypeSize.isAccessibilitySize ? .leading : .trailing)
                                }
                                if !entry.detail.isEmpty {
                                    Text(entry.detail)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                        .textSelection(.enabled)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                            }
                        }
                        .padding(.vertical, 1)
                    }
                }
            }

            if active {
                Button(role: .destructive) {
                    BaoHaptics.impact(.medium)
                    revocation = Revocation(profile: profile, recovery: nil)
                } label: {
                    Label("Revoke Grant", systemImage: "xmark.shield")
                }
                .disabled(model.isRevoking || model.isApproving)
            } else if let recovery = model.remoteRecovery {
                if model.agencyConnection?.profile == profile, !model.isLoadingStatus {
                    Text("Verification pending")
                        .font(.footnote.weight(.semibold))
                }
                Label("This device hasn’t confirmed revocation with OpenBao.", systemImage: "exclamationmark.shield")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                Button(role: .destructive) {
                    revocation = Revocation(profile: recovery.profile, recovery: recovery)
                } label: {
                    Label("Revoke with server", systemImage: "xmark.shield")
                }
                .disabled(model.isLoadingStatus || model.isRevoking || model.isApproving)
            } else if !showWarningHeader, model.revokedByAgency == profile {
                Label("Revoked by Agency", systemImage: "checkmark.shield")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            if let connection = model.agencyConnection, connection.profile == profile {
                Button {
                    disconnect = connection
                } label: {
                    Label("Disconnect Agency sync", systemImage: "link")
                        .symbolRenderingMode(.hierarchical)
                        .font(.footnote)
                }
                .disabled(model.isLoadingStatus || model.isRevoking || model.isApproving)
            }
        }
    }

    private func directTokenSection(token: String) -> some View {
        Section {
            if !model.directTokenSummary.isEmpty {
                Text(model.directTokenSummary)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }

            HStack {
                // No text selection: copying must go through the button below, which applies the
                // 2-minute, this-device-only clipboard and the MDM clipboard setting.
                Text(revealDirectToken ? token : String(repeating: "•", count: min(token.count, 28)))
                    .font(.footnote.monospaced())
                    .privacySensitive()
                Spacer()
                Button(revealDirectToken ? "Hide" : "Reveal") {
                    revealDirectToken.toggle()
                }
                .font(.subheadline)
                .accessibilityIdentifier("revealDirectToken")
            }

            if !model.isClipboardDisabled {
                Button {
                    #if canImport(UIKit)
                    // `.localOnly` keeps the token off Universal Clipboard (other Apple devices).
                    UIPasteboard.general.setItems(
                        [[UIPasteboard.typeAutomatic: token]],
                        options: [
                            .expirationDate: Date().addingTimeInterval(120),
                            .localOnly: true
                        ]
                    )
                    #endif
                    copiedDirectToken = true
                    BaoHaptics.notify(.success)
                } label: {
                    Label(
                        copiedDirectToken ? "Copied (Expires in 2m)" : "Copy Token",
                        systemImage: copiedDirectToken ? "checkmark" : "doc.on.doc"
                    )
                }
            }

            ForEach(model.directArtifacts, id: \.name) { artifact in
                artifactRow(artifact)
            }

            Button(role: .destructive) {
                Task { await model.revokeDirectToken() }
            } label: {
                Label(model.directArtifacts.isEmpty ? "Revoke Token" : "Revoke Token and Credentials", systemImage: "trash")
            }
        } header: {
            Text("Minted Token")
        } footer: {
            if model.isClipboardDisabled {
                Text("Clipboard copy is disabled by your organization's MDM policy.")
            }
        }
    }

    private func artifactRow(_ artifact: MintedExtensionArtifact) -> some View {
        let revealed = revealedArtifacts.contains(artifact.name)
        return VStack(alignment: .leading, spacing: 6) {
            HStack {
                Label(artifact.name, systemImage: "doc.badge.ellipsis")
                    .font(.subheadline)
                Spacer()
                Button(revealed ? "Hide" : "Reveal") {
                    if revealed {
                        revealedArtifacts.remove(artifact.name)
                    } else {
                        revealedArtifacts.insert(artifact.name)
                    }
                }
                .font(.subheadline)
                .accessibilityIdentifier("revealArtifact-\(artifact.name)")
            }
            if revealed {
                Text(artifact.content)
                    .baoCaption2Font(monospaced: true)
                    .lineLimit(12)
                    .privacySensitive()
            }
            if let expiresAt = artifact.expiresAt {
                Text("Expires \(Date(timeIntervalSince1970: TimeInterval(expiresAt)).formatted(date: .omitted, time: .shortened))")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            if !model.isClipboardDisabled {
                Button {
                    #if canImport(UIKit)
                    UIPasteboard.general.setItems(
                        [[UIPasteboard.typeAutomatic: artifact.content]],
                        options: [
                            .expirationDate: Date().addingTimeInterval(120),
                            .localOnly: true
                        ]
                    )
                    #endif
                    BaoHaptics.notify(.success)
                } label: {
                    Label("Copy \(artifact.name) (expires from clipboard in 2m)", systemImage: "doc.on.doc")
                        .font(.footnote)
                }
            }
        }
    }

    private var onboardingView: some View {
        ScrollView {
            VStack(spacing: 22) {
                Spacer(minLength: 28)

                VStack(spacing: 14) {
                    BaoBuddyEmblem(tint: BaoTheme.brand, size: 76)
                    Text("Connect OpenBao or Vault")
                        .font(.title2.weight(.bold))
                        .multilineTextAlignment(.center)
                    Text("Sign short-lived ES256 JWTs in Apple's Secure Enclave with \(model.biometry.nameInSentence) — no passwords stored or typed.", comment: "Welcome screen. %@ is Face ID, Touch ID or the word biometrics. ES256, JWT and Secure Enclave are technical/product names.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }

                VStack(spacing: 10) {
                    if !model.areProfilesLocked {
                        Button {
                            BaoHaptics.impact(.medium)
                            showQRScanner = true
                        } label: {
                            HStack(spacing: 8) {
                                Image(systemName: "qrcode.viewfinder")
                                Text("Scan QR Code from Mac")
                                    .font(.headline)
                            }
                            .frame(maxWidth: .infinity, minHeight: 46, alignment: .center)
                            .multilineTextAlignment(.center)
                        }
                        .primaryBaoButton(tint: BaoTheme.brand)

                        Button {
                            BaoHaptics.impact()
                            showSetupWizard = true
                        } label: {
                            HStack(spacing: 8) {
                                Image(systemName: "wand.and.stars")
                                Text("Guided Server Setup")
                                    .font(.subheadline.weight(.semibold))
                            }
                            .frame(maxWidth: .infinity, minHeight: 42, alignment: .center)
                            .multilineTextAlignment(.center)
                        }
                        .buttonStyle(.bordered)
                        .buttonBorderShape(.capsule)
                    }

                    Button {
                        BaoHaptics.impact()
                        model.enterDemoMode()
                    } label: {
                        HStack(spacing: 8) {
                            Image(systemName: "flask")
                            Text("Try Demo")
                                .font(.subheadline.weight(.semibold))
                        }
                        .frame(maxWidth: .infinity, minHeight: 42, alignment: .center)
                        .multilineTextAlignment(.center)
                    }
                    .buttonStyle(.bordered)
                    .buttonBorderShape(.capsule)
                    .tint(BaoTheme.brand)

                    Button {
                        showHelpSheet = true
                    } label: {
                        Text("How BaoBuddy Works")
                            .frame(minHeight: 44)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.borderless)
                    .font(.subheadline)
                }
                .frame(maxWidth: 340)

                VStack(alignment: .leading, spacing: 8) {
                    HStack(alignment: .top, spacing: 10) {
                        BaoIconBadge(symbol: "desktopcomputer", tint: BaoTheme.brand, size: 30)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Fastest setup with BaoBuddy on Mac")
                                .font(.footnote.weight(.semibold))
                            Text("Open BaoBuddy Settings → Share & Export → Pair iPhone (QR Code), or run `bao-buddy export-profile --qr` in Terminal.", comment: "Welcome screen. 'Settings → Share & Export → Pair iPhone (QR Code)' names screens in BaoBuddy for Mac, which is in English only. Do not translate the command in backticks.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                .padding(14)
                .frame(maxWidth: 420, alignment: .leading)
                .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            }
            .padding(.horizontal, 24)
            .padding(.bottom, 32)
            .frame(maxWidth: .infinity)
        }
        .background(Color(.systemGroupedBackground))
    }

    private func syncComposerDefaults(for profile: BaoProfile?) {
        catalogFilter = ""
        guard let profile else {
            composer.reset(for: nil)
            expandedGroups = []
            return
        }
        // Demo Mode lets the person pick the delivery; a real server delivers to its remote host.
        if !profile.isDemoProfile { composer.target = .t3 }
        composer.reset(for: profile)
        if profile.isDemoProfile, let sample = model.demoComposerReason {
            composer.why = sample
        }
        expandedGroups = []
        openGroupsWithChoices(profile: profile)
    }

    private func catalogSections(profile: BaoProfile) -> [GrantCatalogSection] {
        GrantCatalogLayout.sections(of: profile.openbao.grantPolicies, filter: catalogFilter)
    }

    /// Opens the folded groups that hold a chosen entry, so nothing chosen is hidden.
    private func openGroupsWithChoices(profile: BaoProfile) {
        for section in GrantCatalogLayout.sections(of: profile.openbao.grantPolicies)
        where !section.isUngrouped && composer.selectedCount(in: section.entries) > 0 {
            expandedGroups.insert(section.id)
        }
    }
}
