#if os(macOS)
import BaoBuddyCore
import Foundation
import SwiftUI

/// A distinct service for each request, separate from the normal Mac grant and its journal.
/// IDs select a slot, not a security boundary between processes running as the same user.
enum AgentGrantSlot {
    static func store(_ id: UUID, profile: BaoProfile) -> MacKeychainGrantStore {
        let profileID = BaoOpenBaoConfig.encodeBindingComponent(profile.id)
        return MacKeychainGrantStore(service: "baobuddy-agent.\(profileID)|\(profile.openbao.issuerBindingKey)|\(id.uuidString)")
    }
}

enum AgentReview {
    static func description(_ request: AgentAccessRequest) -> String {
        let grant = request.grant
        let profile = request.profile
        let policies = grant.policyDetails(profile: profile).map { policy in
            let path = policy.path.isEmpty ? "" : "  ·  \(policy.path)"
            let level = policy.isUncatalogued ? " (uncatalogued)" : policy.isElevated ? " (elevated)" : ""
            return "• \(policy.name)\(level)\(path)"
        }
        return [
            "This Mac  ·  \(profile.promptServerDescription)",
            "Maximum duration  ·  \(grant.durationText)",
            "",
            "Policies",
            policies.joined(separator: "\n"),
            "",
            "Reason supplied by the agent",
            grant.why,
            "",
            "Commands run with this grant receive a token. Other processes under this account may also use it.",
            "Request \(request.id.uuidString)"
        ].joined(separator: "\n")
    }

}
extension AgentTask.State {
    var title: String {
        switch self {
        case .waiting: "Needs approval"
        case .issuing: "Verifying access"
        case .active: "Active"
        case .ending: "Ending access"
        case .denied: "Denied"
        case .timedOut: "Timed out"
        case .cancelled: "Cancelled"
        case .failed: "Approval failed"
        case .revoked: "Revoked"
        case .inactive: "Expired or inactive"
        case .unconfirmed: "Revocation unconfirmed"
        case .cleanupPending: "Keychain cleanup needed"
        }
    }
}

struct MacTaskCards: View {
    let inbox: MacTaskInbox
    let busy: Bool
    let settings: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 9) {
            HStack {
                Label(inbox.pending.isEmpty ? "Task access" : "Requests · \(inbox.pending.count)",
                      systemImage: inbox.pending.isEmpty ? "person.badge.key" : "bell.badge")
                    .font(.headline)
                Spacer()
                Button("Integrations", action: settings)
                    .buttonStyle(.plain).font(.caption.weight(.medium)).foregroundStyle(MacBaoTheme.brand)
            }
            if let problem = inbox.problem {
                Text(problem).font(.caption).foregroundStyle(.orange)
            }
            if inbox.open.isEmpty && inbox.problem == nil {
                Text("No pending or active tasks").font(.caption).foregroundStyle(.secondary)
            }
            ForEach(inbox.pending + inbox.outstanding) { task in
                card(task)
            }
        }
        .padding(11)
        .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 12))
    }

    private func card(_ task: AgentTask) -> some View {
        let profile = try? inbox.profile(task)
        let request = profile.flatMap { try? task.validated(profile: $0) }
        let warning = task.elevated || task.state.needsAttention
        return VStack(alignment: .leading, spacing: 7) {
            Divider()
            HStack {
                Label(task.elevated && task.state == .waiting ? "Elevated access" : task.state.title, systemImage: warning ? "exclamationmark.triangle.fill" : "desktopcomputer")
                    .font(.subheadline.weight(.semibold)).foregroundStyle(warning ? .orange : MacBaoTheme.brand)
                Spacer()
                Label("\(task.minutes) min", systemImage: "clock")
                    .font(.caption.weight(.medium))
                    .padding(.horizontal, 7).padding(.vertical, 3)
                    .background(.quaternary, in: Capsule())
            }
            Text(profile?.promptServerDescription ?? "Profile changed or unavailable").font(.subheadline.weight(.medium))
            Text("This Mac  ·  \(task.id.uuidString.prefix(8))").font(.caption.monospaced()).foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: 3) {
                Text(task.reportedClient.map { "Client (self-reported) · \($0)" } ?? "Reason supplied by the agent")
                    .font(.caption).foregroundStyle(.secondary)
                Text(task.reason).font(.body.weight(.medium)).fixedSize(horizontal: false, vertical: true)
            }.padding(.vertical, 3)
            if let request {
                ForEach(request.grant.policyDetails(profile: request.profile), id: \.name) { policy in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(verbatim: (policy.isUncatalogued ? "Uncatalogued · " : policy.isElevated ? "Elevated · " : "") + policy.name)
                            .font(.caption.monospaced().weight(.medium)).textSelection(.enabled)
                            .padding(.horizontal, 7).padding(.vertical, 4)
                            .background((warning ? Color.orange : MacBaoTheme.brand).opacity(0.11), in: RoundedRectangle(cornerRadius: 5))
                        if !policy.path.isEmpty { Text(policy.path).font(.caption2).foregroundStyle(.secondary) }
                    }
                }
            } else {
                Text(task.policies.joined(separator: ", ")).font(.caption.monospaced())
                Text("Review the server profile before continuing.").font(.caption).foregroundStyle(.orange)
            }
            if task.state == .waiting {
                Text("Commands receive a reusable token. Other processes on this account may use it.")
                    .font(.caption).foregroundStyle(.secondary)
                HStack {
                    VStack(alignment: .leading, spacing: 1) {
                        Text("Review ends in").font(.caption2).foregroundStyle(.secondary)
                        Text(timerInterval: task.created...task.reviewDeadline, countsDown: true)
                            .font(.caption.monospacedDigit()).frame(width: 55, alignment: .leading)
                    }.accessibilityElement(children: .combine)
                    Spacer()
                    Button("Deny", role: .destructive) { inbox.deny(task.id) }
                    Button {
                        Task { await inbox.approve(task.id) }
                    } label: {
                        Label("Approve", systemImage: "touchid")
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(warning ? .orange : MacBaoTheme.brand)
                    .accessibilityHint(Text(request.map(AgentReview.description) ?? "Check the original server profile."))
                    .disabled(busy || request == nil || inbox.open.contains { $0.state == .issuing })
                }
            } else {
                HStack {
                    if let expiry = task.expires, expiry > task.created, task.state == .active {
                        Text(timerInterval: task.created...expiry, countsDown: true).font(.caption.monospacedDigit())
                    } else if task.state == .issuing || task.state == .ending {
                        ProgressView().controlSize(.small)
                    }
                    Spacer()
                    if task.state != .ending {
                        Button(task.state == .issuing ? "Cancel" : task.state.needsAttention ? "Retry cleanup" : "Revoke",
                               role: .destructive) { inbox.end(task.id) }
                    }
                }
            }
        }
    }
}
#endif
