import BaoBuddyCore
import SwiftUI

struct ApprovalSheetView: View {
    @Bindable var model: AppModel
    let profile: BaoProfile
    let request: GrantRequest
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @ScaledMetric(relativeTo: .subheadline) private var iconColumnWidth: CGFloat = 18

    /// Capsules keep to one line, except at accessibility sizes, where they wrap rather than overflow.
    private var capsulesFit: Bool {
        !dynamicTypeSize.isAccessibilitySize
    }

    private var elevated: Bool {
        request.isElevated(profile: profile)
    }

    private var accent: Color {
        elevated ? BaoTheme.elevated : BaoTheme.brand
    }

    /// One policy that will go on the token: its label, where it lives, whether it reads or writes,
    /// and always its raw name, so a label can't hide what is requested.
    private func policyRow(_ detail: GrantPolicyDetail) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            BaoAdaptiveStack(spacing: 8) {
                VStack(alignment: .leading, spacing: 1) {
                    Text(policyTitle(detail))
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    if let place = policyPlace(detail) {
                        Text(place)
                            .baoCaption2Font()
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                Spacer(minLength: 6)
                Text(detail.name)
                    .font(.caption.monospaced())
                    .padding(.horizontal, 8)
                    .padding(.vertical, 2)
                    .background(Color.secondary.opacity(0.14), in: Capsule())
                    .foregroundStyle(.primary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            switch detail.access {
            case .write:
                Label("Write access", systemImage: "square.and.pencil")
                    .font(.footnote.weight(.medium))
                    .fixedSize(horizontal: false, vertical: true)
                    .foregroundStyle(BaoTheme.elevated)
            case .read:
                Label("Read access", systemImage: "eye")
                    .font(.footnote)
                    .fixedSize(horizontal: false, vertical: true)
                    .foregroundStyle(.secondary)
            case .noSecrets:
                Label("No secrets: this policy can't read anything", systemImage: "lock.slash")
                    .font(.footnote)
                    .fixedSize(horizontal: false, vertical: true)
                    .foregroundStyle(.secondary)
            case .unknown:
                if detail.isUncatalogued {
                    Label(
                        "Not in this server's catalog. The server decides what \(detail.name) allows.",
                        systemImage: "exclamationmark.triangle.fill"
                    )
                    .font(.footnote.weight(.medium))
                    .foregroundStyle(BaoTheme.elevated)
                    .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("approvalPolicy-\(detail.name)")
    }

    private func policyTitle(_ detail: GrantPolicyDetail) -> String {
        if detail.isNoSecrets {
            return String(localized: "No secrets", comment: "Title of a policy that grants no access to secrets, in the approval sheet.")
        }
        if !detail.label.isEmpty { return detail.label }
        if detail.isUncatalogued {
            return String(localized: "Policy not in catalog", comment: "Title of an OpenBao policy the server profile doesn't list, in the approval sheet. The policy's own name is shown next to it.")
        }
        return String(localized: "Policy", comment: "Label for an OpenBao policy that has no display name. Shown next to the policy's name.")
    }

    private func policyPlace(_ detail: GrantPolicyDetail) -> String? {
        let parts = [detail.group, detail.path].filter { !$0.isEmpty }
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }

    /// Each SSH host with its login, then either a shell or the exact command in a monospaced
    /// block that wraps and is never truncated.
    @ViewBuilder
    private var sshBlock: some View {
        if let access = request.sshAccess {
            VStack(alignment: .leading, spacing: 6) {
                BaoAdaptiveStack(spacing: 6) {
                    Text("SSH Certificate")
                        .font(.subheadline)
                    if !profile.openbao.ssh.role.isEmpty {
                        Spacer(minLength: 6)
                        Text("role: \(profile.openbao.ssh.role)", comment: "The OpenBao SSH signing role. %@ is the role's name (not translated).")
                            .baoCaption2Font(monospaced: true)
                            .foregroundStyle(.secondary)
                    }
                }
                ForEach(request.sshDetails(profile: profile)) { host in
                    BaoAdaptiveStack(spacing: 8) {
                        Text(verbatim: "\(host.user)@\(host.host)")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                        Spacer(minLength: 6)
                        Text(host.principal)
                            .font(.caption.monospaced())
                            .padding(.horizontal, 8)
                            .padding(.vertical, 2)
                            .background(Color.secondary.opacity(0.14), in: Capsule())
                            .foregroundStyle(.primary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                switch access {
                case .shell:
                    Label("Shell: a full login, not limited to one command", systemImage: "terminal")
                        .font(.footnote.weight(.medium))
                        .fixedSize(horizontal: false, vertical: true)
                        .foregroundStyle(BaoTheme.elevated)
                        .accessibilityIdentifier("approvalSSHShell")
                case let .command(command):
                    VStack(alignment: .leading, spacing: 4) {
                        Label("Runs only this command", systemImage: "terminal")
                            .font(.footnote.weight(.medium))
                            .fixedSize(horizontal: false, vertical: true)
                        Text(verbatim: command)
                            .font(.callout.monospaced())
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(10)
                            .background(Color.secondary.opacity(0.14), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                            .accessibilityIdentifier("approvalCommand")
                    }
                }
            }
            .padding(.vertical, 2)
        }
    }

    var body: some View {
        NavigationStack {
            List {
                // Clean native header section
                Section {
                    BaoAdaptiveStack(spacing: 14) {
                        BaoBuddyEmblem(tint: accent, size: 48)
                        VStack(alignment: .leading, spacing: 3) {
                            Text(request.agency != nil ? "Agency request" : (elevated ? "Elevated Grant" : "Standard Grant"))
                                .font(.headline)
                            Text(profile.displayName)
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Text(request.durationText)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(accent)
                    }
                    .padding(.vertical, 4)

                    if elevated {
                        Label(
                            "Includes permissions beyond read-only access. Verify the scope below before authenticating.",
                            systemImage: "exclamationmark.triangle.fill"
                        )
                        .font(.footnote)
                        .foregroundStyle(BaoTheme.elevated)
                    }
                }

                if let agency = request.agency {
                    AgencyWorkspaceDetails(workspace: agency.workspace, write: agency.write,
                                           reason: agency.reason, requestID: agency.requestID,
                                           receiver: profile.t3Granter.sshDestination,
                                           issuer: profile.openbao.normalizedBaseEndpoint,
                                           policies: request.openBaoPolicies(profile: profile), practice: false)
                }

                // Scope breakdown
                Section("Scope") {
                    LabeledContent(
                        "Target",
                        value: profile.hasRemoteTarget && request.target == .t3
                            ? profile.targetDisplayName
                            : String(localized: "Direct Token", comment: "Where a grant goes when it has no remote host: a token shown in this app.")
                    )

                    if !profile.openbao.namespace.isEmpty {
                        LabeledContent("Namespace") {
                            Text(profile.openbao.namespace)
                                .font(.footnote.monospaced())
                                .foregroundStyle(.secondary)
                        }
                    }

                    if profile.isDemoProfile {
                        Label("Simulated in-memory server — nothing leaves this device.", systemImage: "flask.fill")
                            .font(.footnote)
                            .foregroundStyle(BaoTheme.brand)
                    } else if !profile.openbao.isTLSPinned {
                        Label("TLS isn't pinned for \(profile.displayName)", systemImage: "lock.trianglebadge.exclamationmark")
                            .font(.footnote)
                            .foregroundStyle(BaoTheme.elevated)
                    }

                    if let bundleLabel = request.bundleLabel(profile: profile) {
                        LabeledContent("Bundle") {
                            Text(bundleLabel)
                                .multilineTextAlignment(.trailing)
                        }
                        .accessibilityIdentifier("approvalBundle")
                    }

                    // A fixed command is the most specific thing a grant can say, so the SSH block
                    // comes before the policies and the command is never truncated.
                    if request.command.isEmpty == false {
                        sshBlock
                    }

                    if !request.customPolicies.isEmpty || profile.openbao.usesCustomPolicies {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("Policies")
                                .font(.subheadline)
                            ForEach(request.policyDetails(profile: profile)) { detail in
                                policyRow(detail)
                            }
                        }
                        .padding(.vertical, 2)
                    } else {
                        LabeledContent("Secrets") {
                            Text(request.write ? "Read & Write" : "Read Only", comment: "What the grant may do with secrets.")
                        }
                        if !request.keys.isEmpty {
                            LabeledContent("Keys", value: request.keys.joined(separator: ", "))
                        }
                    }

                    if request.command.isEmpty, !request.sshHosts.isEmpty {
                        sshBlock
                    }

                    if request.push {
                        LabeledContent("Git Push") {
                            Text("1 hour", comment: "How long a git push token lasts.")
                        }
                    }

                    ForEach(request.selectedExtensions(profile: profile)) { ext in
                        VStack(alignment: .leading, spacing: 4) {
                            BaoAdaptiveStack(spacing: 8) {
                                Image(systemName: ext.icon)
                                    .font(.subheadline)
                                    .foregroundStyle(ext.elevated ? BaoTheme.elevated : BaoTheme.brand)
                                    .frame(width: iconColumnWidth, alignment: .center)
                                    .accessibilityHidden(true)
                                Text(ext.displayLabel)
                                    .font(.subheadline.weight(.medium))
                                if ext.elevated {
                                    Image(systemName: "exclamationmark.triangle.fill")
                                        .baoCaption2Font()
                                        .foregroundStyle(BaoTheme.elevated)
                                        .accessibilityLabel("Elevated")
                                }
                                Spacer(minLength: 6)
                                Text(ext.deliverAs)
                                    .baoCaption2Font(monospaced: true)
                                    .padding(.horizontal, 7)
                                    .padding(.vertical, 2)
                                    .background(BaoTheme.brand.opacity(0.12), in: Capsule())
                                    .foregroundStyle(BaoTheme.brand)
                                    .fixedSize(horizontal: capsulesFit, vertical: true)
                            }
                            Text(ext.endpoint)
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                            if !ext.policy.isEmpty {
                                Text("Adds policy \(ext.policy)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Text(profile.hasRemoteTarget && request.target == .t3
                                 ? "Delivered to \(profile.targetDisplayName)"
                                 : "Shown in BaoBuddy")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .padding(.vertical, 2)
                    }

                    if request.agency == nil, !request.why.isEmpty {
                        LabeledContent("Reason", value: request.why)
                    }
                }

                // Active workloads on remote target
                if request.agency == nil, profile.hasRemoteTarget && request.target == .t3 {
                    Section("Active Workloads on \(profile.targetDisplayName)") {
                        if model.isCheckingTasks {
                            HStack(spacing: 10) {
                                ProgressView()
                                Text("Checking running tasks…")
                                    .foregroundStyle(.secondary)
                            }
                        } else if let running = model.runningTasks {
                            if running.brokerUnavailable {
                                Label(
                                    "Couldn't check running tasks; this grant will reach any workloads active on \(profile.targetDisplayName).",
                                    systemImage: "exclamationmark.circle"
                                )
                                .font(.footnote)
                                .foregroundStyle(BaoTheme.elevated)
                            } else if running.tasks.isEmpty {
                                Label("No background tasks running.", systemImage: "checkmark.circle")
                                    .foregroundStyle(.secondary)
                            } else {
                                Label(
                                    "This grant will reach \(running.tasks.count) running tasks:",
                                    systemImage: "exclamationmark.triangle.fill"
                                )
                                .font(.footnote.weight(.medium))
                                .foregroundStyle(BaoTheme.elevated)
                                ForEach(running.tasks, id: \.self) { task in
                                    Text(task)
                                        .font(.footnote.monospaced())
                                }
                            }
                        }
                    }
                }

                Section("Audit Payload") {
                    LabeledContent("Policies") {
                        Text(request.openBaoPolicies(profile: profile).joined(separator: ", "))
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                    }
                    Text(request.auditScope(profile: profile))
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                        .accessibilityIdentifier("auditPayload")
                }

                if let error = model.errorMessage {
                    Section {
                        Label(error, systemImage: "xmark.octagon.fill")
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                }
            }
            .accessibilityIdentifier("approvalDetails")
            .listStyle(.insetGrouped)
            .navigationTitle("Approve Grant")
            .navigationBarTitleDisplayMode(.inline)
            .toolbarBackground(.visible, for: .navigationBar)
            .toolbarBackground(Color(.systemGroupedBackground), for: .navigationBar)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(request.agency == nil ? "Cancel" : "Close") {
                        model.dismissApproval()
                    }
                    .disabled(model.isApproving)
                }
            }
            .safeAreaInset(edge: .bottom) {
                VStack(spacing: 0) {
                    Divider()
                    Button {
                        BaoHaptics.impact(.medium)
                        Task { await model.approvePendingGrant() }
                    } label: {
                        HStack(spacing: 8) {
                            if model.isApproving {
                                ProgressView()
                            } else {
                                Image(systemName: model.biometry.systemImage)
                                    .accessibilityHidden(true)
                            }
                            Text(model.isApproving
                                 ? String(localized: "Authenticating…", comment: "Approve button title while Face ID or Touch ID is in progress.")
                                 : model.biometry.approveButtonTitle)
                                .font(.headline)
                        }
                        .frame(maxWidth: .infinity, minHeight: 46, alignment: .center)
                        .multilineTextAlignment(.center)
                    }
                    .primaryBaoButton(tint: accent)
                    .disabled(model.isApproving)
                    .accessibilityIdentifier("approveGrant")
                    .padding(.horizontal, 20)
                    .padding(.vertical, 12)
                }
                .background(.bar)
            }
        }
    }
}
