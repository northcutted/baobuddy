#if os(macOS)
import BaoBuddyCore
import Foundation

/// `bao-buddy scopes plan|apply`: one policy per stored item, so a grant can be as narrow as one
/// secret. The admin token comes from BAO_TOKEN / VAULT_TOKEN or `--token-stdin`, like
/// `server-setup`. Only item names are listed (metadata LIST); no secret value is ever read.
enum ScopesCommand {
    static let usage = """
    usage: bao-buddy scopes <plan|apply> --kv-mount NAME [--path DIR] [--prefix item-]
                            [--token-role ROLE] [--profile NAME] [--prune] [--init-catalog] [--no-profile]
      plan    Show the policies, token role glob and profile entries that would change. Changes nothing.
      apply   Write them. Safe to run again. Policies without the BaoBuddy marker are never touched.
    Uses BAO_ADDR and BAO_TOKEN/VAULT_TOKEN (or --token-stdin); the address defaults to the profile's.
    """

    static func run(args: [String]) async throws {
        guard let action = args.first, ["plan", "apply"].contains(action) else {
            fputs(usage + "\n", stderr)
            exit(2)
        }
        let rest = Array(args.dropFirst())
        var opts = BaoBuddyHelperCLI.parseFlags(rest)
        let applying = action == "apply"

        guard let kvMount = opts["kv-mount"], kvMount != "1" else {
            throw ScopesError.invalidOption("--kv-mount", "name the KV v2 mount, for example --kv-mount kv")
        }
        let wantsProfile = opts["no-profile"] == nil
        let profile = wantsProfile
            ? try? BaoBuddyHelperCLI.loadActiveProfile(selector: opts["profile"], exactID: opts["profile-id"])
            : nil
        let env = ProcessInfo.processInfo.environment
        if opts["addr"] == nil, env["BAO_ADDR"] == nil, env["VAULT_ADDR"] == nil, let profile {
            opts["addr"] = profile.openbao.address
            if opts["namespace"] == nil, !profile.openbao.namespace.isEmpty { opts["namespace"] = profile.openbao.namespace }
        }
        if wantsProfile, profile == nil, opts["token-role"] == nil {
            throw ScopesError.invalidOption("--token-role", "no saved profile found to take the token role from; pass --token-role, or --profile NAME")
        }

        let roles: [String]
        if let given = opts["token-role"], given != "1" {
            roles = given.split(separator: ",").map { String($0).trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        } else if let profile {
            roles = [profile.openbao.tokenRoles.mac, profile.openbao.tokenRoles.t3].reduce(into: []) { list, role in
                if !role.isEmpty, !list.contains(role) { list.append(role) }
            }
        } else {
            roles = []
        }
        let options = ScopesOptions(
            kvMount: kvMount,
            startPath: opts["path"].flatMap { $0 == "1" ? nil : $0 } ?? "",
            policyPrefix: opts["prefix"].flatMap { $0 == "1" ? nil : $0 } ?? ScopesOptions.defaultPrefix,
            tokenRoles: roles,
            prune: opts["prune"] != nil
        )

        let ctx = try ServerCommands.makeAdminClient(opts: opts)
        let admin = BaoServerAdmin(client: ctx.client, adminToken: ctx.token)
        let plan = try await admin.planScopes(options)
        for line in plan.render() { print(line) }

        var merged: (profile: BaoProfile, notes: [String])?
        if let profile {
            do {
                let result = try profile.mergingScopes(plan, initCatalog: opts["init-catalog"] != nil)
                try result.profile.validate(requireHostKey: false, requireTLSPinning: false)
                merged = result
            } catch let error as ScopesError where !applying {
                print("  profile '\(profile.displayName)': \(error.localizedDescription)")
            }
        }
        if let (updated, notes) = merged, let profile {
            let added = updated.openbao.grantPolicies.count - profile.openbao.grantPolicies.count
            let changed = updated != profile
            print(changed
                ? "  profile '\(profile.displayName)': \(added) new catalog entr\(added == 1 ? "y" : "ies"), patterns and no-secrets policy set"
                : "  profile '\(profile.displayName)': already up to date")
            for note in notes { print("  note: \(note)") }
        }

        guard applying else {
            print("\nThis was a plan: nothing changed. Run `bao-buddy scopes apply` with the same options to apply it.")
            return
        }
        // Policies and roles first; the profile only changes once the server does.
        for step in try await admin.applyScopes(plan) { print(step) }
        if let (updated, _) = merged, let profile, updated != profile {
            try save(updated)
            print("Saved profile '\(updated.displayName)'. To use it on your iPhone: bao-buddy profile show '\(updated.displayName)' --copy, then paste it in BaoBuddy.")
        }
        print("Done. A grant can now name one item, for example: bao-buddy grant --policies \(plan.items.first?.readPolicy ?? "\(options.policyPrefix)<item>") --why TEXT")
    }

    /// Replaces the saved profile with `profile`. A profile an organization manages is left alone.
    private static func save(_ profile: BaoProfile) throws {
        let managed = ManagedAppConfig.load()
        if managed.lockProfiles || managed.profiles.contains(where: { $0.id == profile.id }) {
            fputs("This profile is managed by your organization, so it wasn't changed. Ask its administrator to add the generated entries.\n", stderr)
            return
        }
        let store = MultiProfileStore()
        var collection = store.load()
        if let index = collection.profiles.firstIndex(where: { $0.id == profile.id }) {
            collection.profiles[index] = profile
        } else {
            collection.profiles.append(profile)
            collection.activeProfileID = profile.id
        }
        try store.save(collection)
        try? FileProfileStore().save(profile)
    }
}
#endif
