import BaoBuddyCore
import BaoBuddySSH
import Foundation
import Observation
import UserNotifications

@MainActor @Observable
final class PhoneTaskInbox {
    private let store: AgentDeviceStore
    private(set) var pairs: [AgentDeviceStore.SavedPair] = []
    private(set) var receipts: [AgentDeviceStore.Receipt] = []
    private(set) var rows: [AgentTask] = []
    private(set) var selected: AgentPairing?
    private(set) var lastChecked: Date?
    private(set) var busy: UUID?
    private(set) var fetching = false
    private var revision = UUID()
    var message: String?
    var problem: String?
    var offline = false
    var sample = AgentTask.sample()
    var demo = false
    private var currentDevice: String?
    private var announced: Set<UUID> = []

    init(store: AgentDeviceStore = AgentDeviceStore()) { self.store = store }

    func checkRemoval(of profile: BaoProfile, isolated: Bool) throws {
        guard !isolated, !profile.isDemoProfile else { return }
        guard busy == nil, try store.receipts(for: profile).isEmpty else {
            throw ProfileError.invalidField("server", "Finish the approval and revoke outstanding tasks or wait for expiry before removing this server.")
        }
        guard try store.pairs(for: profile).isEmpty else {
            throw ProfileError.invalidField("server", "Forget paired Macs in Requests before removing this server.")
        }
    }

    func configure(_ model: AppModel) {
        let profile = model.profile
        let key = profile.map { $0.id + "|" + $0.openbao.issuerBindingKey }
        if currentDevice != key {
            currentDevice = key
            selected = nil
            rows = []
            lastChecked = nil
            pairs = []
            receipts = []
            message = nil
            problem = nil
            offline = false
            demo = profile?.isDemoProfile == true
            sample = .sample()
            revision = UUID()
        }
        guard let profile, !profile.isDemoProfile, !model.persistenceDisabled else { return }
        do {
            pairs = try store.pairs(for: profile)
            receipts = try store.receipts(for: profile)
            if !pairs.contains(where: { $0.pairing == selected }) { choose(pairs.first?.pairing) }
        } catch {
            problem = "Could not read paired devices and pending revocations. Existing records were preserved."
        }
    }

    func choose(_ pairing: AgentPairing?) {
        revision = UUID()
        selected = pairing
        rows = []
        lastChecked = nil
        message = nil
        problem = nil
        offline = false
    }

    func inspect(_ code: String, model: AppModel) throws -> AgentPairing {
        guard !demo, !model.isDemoMode, let profile = model.profile, !model.areProfilesLocked, !model.persistenceDisabled else {
            throw AgentTaskError.invalidPairing
        }
        let pair = try AgentPairing.decode(code.trimmingCharacters(in: .whitespacesAndNewlines),
                                            profile: profile, phonePublicKey: model.sshPublicKey)
        _ = try model.organizationPolicy.enforce(on: profile.focusing(remoteTarget: pair.target))
        return pair
    }

    func confirm(_ pair: AgentPairing, model: AppModel) async throws {
        guard let profile = model.profile, try inspect(pair.code(), model: model) == pair else {
            throw AgentTaskError.invalidPairing
        }
        let client = try connection(pair, profile: profile)
        _ = try await client.agent(.init(.list, pairing: pair.id))
        guard model.profile == profile, try inspect(pair.code(), model: model) == pair else { throw AgentTaskError.mismatch }
        try store.remember(pair, for: profile)
        configure(model)
        choose(pair)
        await refresh(model)
    }

    func forget(_ pair: AgentPairing, model: AppModel) {
        guard !demo, !model.isDemoMode, !model.persistenceDisabled else { return }
        do {
            try store.forget(pair)
            choose(nil)
            configure(model)
            message = "Mac removed from this phone. Unpair the phone in Mac Settings to remove access."
        } catch { problem = "Could not update paired devices." }
    }

    private func connection(_ pair: AgentPairing, profile: BaoProfile) throws -> NIOSSHGranterClient {
        guard !profile.isDemoProfile, pair.issuer == profile.openbao.issuerBindingKey,
              let key = try? SSHKeyStore().loadIdentity(),
              pair.phoneKey == AgentPairing.fingerprint(key.openSSHPublicKey(comment: "iphone")) else {
            throw AgentTaskError.invalidPairing
        }
        try pair.target.validateForSSH()
        return NIOSSHGranterClient(config: pair.target, identity: key, timeoutSeconds: 15)
    }

    func refresh(_ model: AppModel) async {
        guard !demo, !model.isDemoMode, !fetching, busy == nil, !model.persistenceDisabled,
              let profile = model.profile, !profile.isDemoProfile, let pair = selected else { return }
        fetching = true
        let snapshot = revision
        defer { fetching = false }
        do {
            _ = try model.organizationPolicy.enforce(on: profile.focusing(remoteTarget: pair.target))
            let reply = try await connection(pair, profile: profile).agent(.init(.list, pairing: pair.id))
            guard snapshot == revision, profile == model.profile, !Task.isCancelled else { return }
            for task in reply.tasks {
                _ = try task.validated(profile: profile, pairedProfileID: pair.profileID)
            }
            let known = Set(rows.map(\.id) + receipts.filter { $0.pairing == pair }.map(\.id))
            let finished = known.subtracting(reply.tasks.map(\.id))
            for id in finished {
                await model.endLiveActivities(deliveryID: id.uuidString)
                Self.cancelNotification(id)
            }
            guard snapshot == revision, profile == model.profile else { return }
            rows = reply.tasks
            lastChecked = Date()
            if offline { problem = nil }
            offline = false
            for task in rows where task.state == .waiting && announced.insert(task.id).inserted {
                Self.notify(task, title: task.elevated ? "Elevated access requested" : "New access request")
            }
            configure(model)
        } catch {
            guard snapshot == revision else { return }
            offline = true
            problem = (error as? AgentTaskError)?.errorDescription ?? "Could not verify the Mac’s task list. Check your profile and pairing."
        }
    }

    func approve(_ task: AgentTask, model: AppModel) async {
        guard !demo, !model.isDemoMode, let pair = selected, let profile = model.profile, rows.contains(task),
              task.state == .waiting, task.reviewDeadline > Date(), !offline, busy == nil,
              !model.isApproving, !model.persistenceDisabled else { return }
        busy = task.id
        revision = UUID()
        model.isApproving = true
        problem = nil
        message = nil
        defer { busy = nil; model.isApproving = false }
        do {
            let focused = try model.organizationPolicy.enforce(on: profile.focusing(remoteTarget: pair.target))
            var grant = try task.validated(profile: profile, pairedProfileID: pair.profileID).grant
            grant.target = .t3
            try grant.validate(against: focused)
            let client = try connection(pair, profile: profile)
            let current = try await client.agent(.init(.list, pairing: pair.id))
            guard current.tasks.contains(task), profile == model.profile, selected == pair,
                  task.reviewDeadline > Date() else { throw AgentTaskError.tooLate }
            let store = self.store
            let orchestrator = GrantOrchestrator(
                profile: focused, signer: model.signer(for: profile), openbao: try OpenBaoClient(profile: profile),
                t3Granter: AgentDelivery(client: client, pairing: pair.id, task: task), via: "iphone-agent",
                organizationPolicy: model.organizationPolicy,
                onRemoteGrantMinted: { accessor, expiry in
                    try store.record(task, profile: profile, pair: pair, accessor: accessor, expires: expiry)
                },
                onRemoteGrantRolledBack: { accessor in try? store.remove(id: task.id, accessor: accessor) }
            )
            let outcome = try await orchestrator.execute(grant)
            model.recordActivity(.init(action: .granted, serverName: profile.displayName, namespace: profile.openbao.namespace,
                targetName: "\(pair.target.displayName) · \(task.id.uuidString.prefix(8))", policies: task.policies,
                minutes: task.minutes, why: task.reason, elevated: task.elevated, via: "iphone-agent"), for: profile)
            await model.startLiveActivity(profile: focused, request: grant, expiresAt: outcome.expiresAt)
            if let expiry = outcome.expiresAt {
                Self.notify(task, title: "Task grant expires soon", after: expiry.timeIntervalSinceNow - 120)
            }
            if selected == pair, let index = rows.firstIndex(where: { $0.id == task.id }) {
                rows[index].state = .active
                rows[index].expires = outcome.expiresAt
                message = "Delivered to \(pair.target.displayName). The waiting agent can resume."
            }
            BaoHaptics.notify(.success)
        } catch SecureEnclaveError.biometricCancelled {
            message = "Approval cancelled."
        } catch {
            problem = "Could not confirm delivery. Check pending revocations before trying again."
            BaoHaptics.notify(.error)
        }
        configure(model)
    }

    func end(_ task: AgentTask, receipt: AgentDeviceStore.Receipt? = nil, model: AppModel) async {
        guard !demo, !model.isDemoMode, busy == nil, !model.persistenceDisabled, let profile = model.profile, !profile.isDemoProfile,
              let pair = receipt?.pairing ?? selected, pair.issuer == profile.openbao.issuerBindingKey,
              task.profileID == pair.profileID, task.issuer == pair.issuer else { return }
        let own = receipts.first { $0.id == task.id && $0.pairing == pair && $0.localProfileID == profile.id }
        guard own != nil || (rows.contains(task) && selected == pair) else { return }
        busy = task.id
        revision = UUID()
        defer { busy = nil }
        problem = nil
        message = nil
        do {
            // Let a reachable Mac revoke its own token first. Once the phone revokes by accessor,
            // some issuers answer lookup-self with an ambiguous 403, leaving a stale Keychain item.
            let deny = task.state == .waiting && own == nil
            let response: AgentPhoneReply?
            if receipt == nil, !offline, pairs.contains(where: { $0.pairing == pair }) {
                response = try? await connection(pair, profile: profile).agent(
                    .init(deny ? .deny : .end, pairing: pair.id, id: task.id))
            } else { response = nil }
            let state = response?.updated?.state
            let confirmed = deny ? state == .denied : state == .inactive || state == .revoked
            var revoked = false
            // A receiver's report never destroys the independent recovery record. Only the
            // issuer's own confirmation (or the grant deadline) can retire that accessor.
            if !confirmed, let own {
                let issuer = GrantOrchestrator(profile: profile, signer: model.signer(for: profile),
                    openbao: try OpenBaoClient(profile: profile), via: "iphone-agent", organizationPolicy: model.organizationPolicy)
                try await issuer.revokeRemoteGrant(accessor: own.accessor)
                revoked = true
                try store.remove(id: task.id, accessor: own.accessor)
            }
            guard revoked || confirmed else { throw AgentTaskError.unavailable }
            if selected == pair { rows.removeAll { $0.id == task.id } }
            Self.cancelNotification(task.id)
            await model.endLiveActivities(deliveryID: task.id.uuidString)
            if !deny {
                model.recordActivity(.init(action: .revoked, serverName: profile.displayName,
                    namespace: profile.openbao.namespace, targetName: "\(pair.target.displayName) · \(task.id.uuidString.prefix(8))",
                    via: "iphone-agent"), for: profile)
            }
            if revoked {
                message = "Server revocation confirmed. Check the Mac for local cleanup."
            } else {
                message = deny ? "Request denied." : "The Mac reported that access ended."
            }
        } catch {
            problem = "Could not confirm the change. Check this task on the Mac and retry."
        }
        configure(model)
    }

    private static func notify(_ task: AgentTask, title: String, after: TimeInterval? = nil) {
        guard UserDefaults.standard.bool(forKey: "phoneTaskNotices"), (after ?? 1) > 0 else { return }
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = "Open BaoBuddy to review task access."
        content.sound = .default
        let trigger = after.map { UNTimeIntervalNotificationTrigger(timeInterval: $0, repeats: false) }
        UNUserNotificationCenter.current().add(.init(identifier: "task." + task.id.uuidString, content: content, trigger: trigger))
    }

    static func clearNotifications() {
        Task {
            let center = UNUserNotificationCenter.current()
            let queued = await center.pendingNotificationRequests().map(\.identifier)
            let shown = await center.deliveredNotifications().map { $0.request.identifier }
            center.removePendingNotificationRequests(withIdentifiers: queued.filter { $0.hasPrefix("task.") })
            center.removeDeliveredNotifications(withIdentifiers: shown.filter { $0.hasPrefix("task.") })
        }
    }

    private static func cancelNotification(_ id: UUID) {
        let center = UNUserNotificationCenter.current()
        center.removePendingNotificationRequests(withIdentifiers: ["task." + id.uuidString])
        center.removeDeliveredNotifications(withIdentifiers: ["task." + id.uuidString])
    }
}
