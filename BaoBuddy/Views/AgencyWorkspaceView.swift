import BaoBuddyCore
import SwiftUI

// System secondary labels can inherit a second tint in grouped lists and buttons.
extension BaoTheme {
    static let requestDetail = Color.primary.opacity(0.78)
}

/// This is a local check of the saved profile. Only the issuer and receiver
/// can confirm that the operator enrolled these keys.
struct AgencySetupSection: View {
    @Bindable var model: AppModel

    var body: some View {
        let readiness = AgencyProfileReadiness.inspect(model.profiles, active: model.profile)
        Section {
            if case let .configured(profile, write) = readiness {
                Label("Profile checked locally", systemImage: "checkmark.shield")
                    .foregroundStyle(BaoTheme.brand)
                    .accessibilityIdentifier("agencyProfileChecked")
                LabeledContent("Server", value: profile.displayName)
                AgencyField(title: "Issuer", value: profile.openbao.normalizedBaseEndpoint)
                AgencyField(title: "Receiver", value: profile.t3Granter.sshDestination)
                AgencyField(title: "Read only", value: profile.openbao.policies.read)
                if write {
                    AgencyField(title: "Read and write", value: [profile.openbao.policies.read, profile.openbao.policies.write].joined(separator: ", "))
                }
                if profile.id == model.activeProfileID, model.devicePublicKeyPEM.isEmpty || model.sshPublicKey.isEmpty {
                    Label("Create both keys in Settings.", systemImage: "key")
                        .foregroundStyle(BaoTheme.elevated)
                }
            } else {
                Label("Review workspace access", systemImage: "person.2")
                    .font(.headline)
            }
            Text(readiness.guidance)
                .font(.subheadline)
                .fixedSize(horizontal: false, vertical: true)
            Button { model.selectedTab = 1 } label: {
                Label("Open Settings", systemImage: "gearshape")
                    .frame(minHeight: 44)
            }
            .accessibilityIdentifier("agencyOpenSettings")
        } header: {
            Text("Agency workspace").foregroundStyle(BaoTheme.requestDetail)
        } footer: {
            Text("Agency sends requests from Ops. You do not need to pair a Mac.").foregroundStyle(BaoTheme.requestDetail)
        }
    }
}

/// Render the same safety-critical fields for an actual request and the
/// practice sheet. Only display values cross this boundary.
struct AgencyWorkspaceDetails: View {
    let workspace: String
    let write: Bool
    let reason: String
    let requestID: String
    let receiver: String
    let issuer: String
    let policies: [String]
    let practice: Bool
    @Environment(\.colorScheme) private var colorScheme

    private var accessTint: Color {
        guard write else { return BaoTheme.brand }
        return colorScheme == .dark ? BaoTheme.elevated : Color(red: 0.60, green: 0.24, blue: 0.02)
    }

    var body: some View {
        Section {
            VStack(alignment: .leading, spacing: 6) {
                Label(write ? "Read and write" : "Read only", systemImage: write ? "pencil" : "eye")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(accessTint)
                    .accessibilityIdentifier("agencyAccess")
                Text(verbatim: workspace)
                    .font(.title3.monospaced().weight(.semibold))
                    .accessibilityIdentifier("agencyWorkspace")
                Text("All workloads in this workspace can use this access.")
                    .font(.subheadline)
            }
            .fixedSize(horizontal: false, vertical: true)
            .padding(.vertical, 3)
            VStack(alignment: .leading, spacing: 6) {
                Text("Reason").font(.caption).foregroundStyle(BaoTheme.requestDetail)
                Text(verbatim: reason)
                    .accessibilityIdentifier("agencyReason")
                Text("Request ID").font(.caption).foregroundStyle(BaoTheme.requestDetail)
                Text(verbatim: requestID)
                    .font(.footnote.monospaced())
                    .textSelection(.enabled)
                    .accessibilityIdentifier("agencyRequestID")
            }
            .fixedSize(horizontal: false, vertical: true)
            .padding(.vertical, 3)
            AgencyField(title: "Policies", value: policies.joined(separator: ", "))
                .accessibilityIdentifier("agencyPolicies")
            AgencyField(title: "Receiver", value: receiver)
            AgencyField(title: "Issuer", value: issuer)
        } header: {
            Text("Agency workspace").foregroundStyle(BaoTheme.requestDetail)
        } footer: {
            if practice {
                Text("This example runs entirely on your phone. No credentials are issued.").foregroundStyle(BaoTheme.requestDetail)
            } else {
                Text("Verify the request ID and reason in Agency Ops. Closing this review leaves the request pending.").foregroundStyle(BaoTheme.requestDetail)
            }
        }
    }
}

private struct AgencyField: View {
    let title: LocalizedStringKey
    let value: String

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.caption).foregroundStyle(BaoTheme.requestDetail)
            Text(verbatim: value)
                .font(.footnote.monospaced())
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
        }
        .accessibilityElement(children: .combine)
    }
}

/// No model, links, keychain, clocks or network clients are available here.
/// The view's lifetime is the lifetime of the exercise.
struct AgencyPracticeList<AdditionalContent: View>: View {
    @ViewBuilder let additionalContent: AdditionalContent
    @Environment(\.colorScheme) private var colorScheme
    @State private var sample = AgencyPractice()
    @State private var review: AgencyPractice?

    var body: some View {
        List {
            practiceSection
            additionalContent
        }
        .sheet(item: $review) { item in
            NavigationStack {
                List {
                    Section {
                        Label("Practice mode", systemImage: "flask")
                            .foregroundStyle(BaoTheme.brand)
                        LabeledContent("Duration") { Text("1 hour").foregroundStyle(BaoTheme.requestDetail) }
                    }
                    AgencyWorkspaceDetails(workspace: item.workspace, write: item.write,
                                           reason: item.reason, requestID: item.requestID,
                                           receiver: item.receiver, issuer: item.issuer,
                                           policies: item.policies, practice: true)
                    Section {
                        Text("In a live request, confirm in BaoBuddy and deny or revoke in Agency Ops.")
                    }
                }
                .baoReadableWidth()
                .navigationTitle("Agency request")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Close") { review = nil }
                            .tint(Color.primary)
                            .accessibilityIdentifier("agencySampleClose")
                    }
                }
                .safeAreaInset(edge: .bottom) {
                    BaoAdaptiveStack(spacing: 12) {
                        Button("Simulate approval") { decide(item, approve: true) }
                            .buttonStyle(.borderedProminent)
                            .tint(item.write ? BaoTheme.elevated : BaoTheme.brand)
                            .foregroundStyle(item.write || colorScheme == .dark ? BaoTheme.ink : Color.white)
                            .accessibilityIdentifier("agencySampleApprove")
                        Button("Deny", role: .destructive) { decide(item, approve: false) }
                            .buttonStyle(.borderedProminent)
                            .tint(Color(uiColor: .systemGray5))
                            .foregroundStyle(Color.primary)
                            .accessibilityIdentifier("agencySampleDeny")
                    }
                    .controlSize(.large)
                    .padding()
                    .frame(maxWidth: .infinity)
                    .background(.regularMaterial)
                }
            }
            .presentationSizing(.form)
        }
    }

    private var practiceSection: some View {
        Section {
            switch sample.stage {
            case .waiting:
                Label("Practice a workspace review", systemImage: "building.2")
                    .font(.headline)
                Button("Review read access") { open(write: false) }
                    .accessibilityIdentifier("agencySampleRead")
                Button("Review write access") { open(write: true) }
                    .accessibilityIdentifier("agencySampleWrite")
            case .active:
                Label("Sample access active", systemImage: "checkmark.shield")
                    .foregroundStyle(BaoTheme.active)
                    .accessibilityIdentifier("agencySampleActive")
                Text(verbatim: sample.workspace).font(.headline.monospaced())
                Text(verbatim: sample.policies.joined(separator: ", ")).font(.subheadline.monospaced())
                    .fixedSize(horizontal: false, vertical: true)
                Button("End sample access", role: .destructive) { sample.end() }
                    .accessibilityIdentifier("agencySampleEnd")
            case .denied, .ended:
                Label(sample.stage == .denied ? "Request denied" : "Access ended", systemImage: "checkmark.shield")
                    .accessibilityIdentifier("agencySampleOutcome")
                Button("Try again") { sample = AgencyPractice() }
                    .accessibilityIdentifier("agencySampleReset")
            }
        } header: {
            Text("Agency workspace").foregroundStyle(BaoTheme.requestDetail)
        } footer: {
            Text("This example runs entirely on your phone. No credentials are issued.").foregroundStyle(BaoTheme.requestDetail)
        }
    }

    private func open(write: Bool) {
        let example = AgencyPractice(write: write)
        sample = example
        review = example
    }

    private func decide(_ item: AgencyPractice, approve: Bool) {
        sample.decide(review: item.id, approve: approve)
        review = nil
    }
}
