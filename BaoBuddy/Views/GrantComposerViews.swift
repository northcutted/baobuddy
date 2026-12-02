import BaoBuddyCore
import SwiftUI

// The pieces of the Grants screen that build a grant by hand when a server has a policy catalog,
// bundles or fixed SSH commands. The choices live in `GrantComposerState` (BaoBuddyCore), which
// also builds the request, so these views only draw them.

extension GrantAccessLevel {
    var title: LocalizedStringKey {
        switch self {
        case .off: "Off"
        case .read: "Read"
        case .readWrite: "Read & write"
        case .writeOnly: "Write only"
        }
    }

    /// What VoiceOver says for the level ("&" is read out badly in some voices).
    var spokenValue: LocalizedStringKey {
        switch self {
        case .off: "Off"
        case .read: "Read"
        case .readWrite: "Read and write"
        case .writeOnly: "Write only"
        }
    }
}

// MARK: - Bundles

/// One-tap presets at the top of the composer. A bundle fills in the choices below it; nothing is
/// granted until the person reviews and approves.
struct ComposerBundleSection: View {
    let profile: BaoProfile
    @Binding var composer: GrantComposerState
    /// Called after a bundle filled the composer, or with the reason it couldn't.
    var onApplied: (Error?) -> Void

    var body: some View {
        let bundles = composer.availableBundles(profile: profile)
        if !bundles.isEmpty {
            let active = composer.activeBundleID(profile: profile)
            Section {
                ForEach(bundles) { bundle in
                    let selected = active?.lowercased() == bundle.id.lowercased()
                    Button {
                        BaoHaptics.impact()
                        do {
                            try composer.apply(bundle, profile: profile)
                            onApplied(nil)
                        } catch {
                            onApplied(error)
                        }
                    } label: {
                        HStack(spacing: 10) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(bundle.displayLabel)
                                    .foregroundStyle(.primary)
                                if !bundle.description.isEmpty {
                                    Text(bundle.description)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                        .multilineTextAlignment(.leading)
                                }
                            }
                            Spacer(minLength: 8)
                            if selected {
                                Image(systemName: "checkmark")
                                    .font(.body.weight(.semibold))
                                    .foregroundStyle(BaoTheme.brand)
                                    .accessibilityHidden(true)
                            }
                        }
                        .frame(minHeight: 36)
                        .contentShape(Rectangle())
                    }
                    .accessibilityLabel(Text(bundle.displayLabel))
                    .accessibilityHint(Text(bundle.description))
                    .accessibilityAddTraits(selected ? [.isSelected] : [])
                    .accessibilityIdentifier("bundle-\(bundle.id)")
                }
            } header: {
                Text("Bundles")
            } footer: {
                Text("A bundle fills in the choices below. You can still change them before you review.")
            }
        }
    }
}

// MARK: - Catalog

/// The filter field of a long catalog.
struct ComposerCatalogFilter: View {
    @Binding var text: String

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: "magnifyingglass")
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            TextField("Filter secrets", text: $text)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .submitLabel(.done)
                .accessibilityIdentifier("catalogFilter")
            if !text.isEmpty {
                Button {
                    text = ""
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .foregroundStyle(.secondary)
                        .frame(minWidth: 44, minHeight: 44)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Clear filter")
                .accessibilityIdentifier("clearCatalogFilter")
            }
        }
    }
}

/// The rows of a list of catalog entries.
struct ComposerPolicyRows: View {
    let entries: [BaoBuddyPolicy]
    @Binding var composer: GrantComposerState

    var body: some View {
        ForEach(entries) { entry in
            ComposerPolicyRow(entry: entry, composer: $composer)
        }
    }
}

/// A group heading. A long catalog's groups fold; a short one's don't.
struct ComposerGroupHeader: View {
    let section: GrantCatalogSection
    let selectedCount: Int
    let isCollapsible: Bool
    let isExpanded: Bool
    var toggle: () -> Void

    var body: some View {
        if isCollapsible {
            Button {
                BaoHaptics.impact()
                toggle()
            } label: {
                HStack(spacing: 8) {
                    Text(section.group)
                        .font(.footnote.weight(.semibold))
                    if selectedCount > 0 {
                        Text("\(selectedCount) selected")
                            .font(.caption)
                            .foregroundStyle(BaoTheme.brand)
                    }
                    Spacer(minLength: 8)
                    Image(systemName: "chevron.right")
                        .font(.caption.weight(.semibold))
                        .rotationEffect(.degrees(isExpanded ? 90 : 0))
                        .accessibilityHidden(true)
                }
                .foregroundStyle(.secondary)
                .frame(minHeight: 44)
                .contentShape(Rectangle())
            }
            .textCase(nil)
            .accessibilityLabel(Text(section.group))
            .accessibilityValue(Text(isExpanded ? "Expanded" : "Collapsed"))
            .accessibilityHint(Text("Shows or hides the secrets in this group"))
            .accessibilityAddTraits(.isHeader)
            .accessibilityIdentifier("group-\(section.group)")
        } else {
            Text(section.group)
        }
    }
}

/// One catalog entry. An entry with a write policy offers Off, Read and Read & write; one without
/// keeps a simple switch.
struct ComposerPolicyRow: View {
    let entry: BaoBuddyPolicy
    @Binding var composer: GrantComposerState

    var body: some View {
        if entry.write.isEmpty {
            switchRow
        } else {
            levelRow
        }
    }

    private var level: GrantAccessLevel { composer.level(of: entry) }
    private var isElevated: Bool { entry.elevated || level.includesWrite }

    private var secondaryText: String {
        if !entry.path.isEmpty { return entry.path }
        return entry.description.isEmpty ? entry.name : "\(entry.name) — \(entry.description)"
    }

    private var titleBlock: some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 6) {
                Text(entry.displayLabel)
                    .fixedSize(horizontal: false, vertical: true)
                if isElevated {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .baoCaption2Font()
                        .foregroundStyle(BaoTheme.elevated)
                        .accessibilityLabel("Elevated")
                }
            }
            Text(secondaryText)
                .font(entry.path.isEmpty ? .caption : .caption.monospaced())
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            if !entry.path.isEmpty, !entry.description.isEmpty {
                Text(entry.description)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private var switchRow: some View {
        Toggle(isOn: Binding(
            get: { composer.level(of: entry) != .off },
            set: { isOn in
                BaoHaptics.impact()
                composer.setLevel(isOn ? .read : .off, for: entry)
            }
        )) {
            titleBlock
        }
        .tint(isElevated ? BaoTheme.elevated : BaoTheme.brand)
        .accessibilityIdentifier("policy-\(entry.name)")
    }

    private var levelRow: some View {
        VStack(alignment: .leading, spacing: 8) {
            titleBlock
            Picker(selection: Binding(
                get: { composer.level(of: entry) },
                set: { newLevel in
                    BaoHaptics.impact()
                    composer.setLevel(newLevel, for: entry)
                }
            )) {
                ForEach(composer.availableLevels(for: entry), id: \.self) { option in
                    Text(option.title).tag(option)
                }
            } label: {
                Text(entry.displayLabel)
            }
            .baoSegmentedPicker()
            .labelsHidden()
            .tint(isElevated ? BaoTheme.elevated : BaoTheme.brand)
            .accessibilityLabel(Text(entry.displayLabel))
            .accessibilityValue(Text(level.spokenValue))
            .accessibilityIdentifier("policy-\(entry.name)")
        }
        .padding(.vertical, 4)
    }
}

/// Policies a bundle named that the catalog doesn't list. They are shown with a warning, and the
/// person can take each one off.
struct ComposerExtraPolicyRows: View {
    @Binding var composer: GrantComposerState

    var body: some View {
        ForEach(composer.extraPolicies, id: \.self) { name in
            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .baoCaption2Font()
                            .foregroundStyle(BaoTheme.elevated)
                            .accessibilityHidden(true)
                        Text("Not in the catalog")
                    }
                    Text(verbatim: name)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }
                Spacer(minLength: 8)
                Button("Remove") {
                    BaoHaptics.impact()
                    composer.removeExtraPolicy(name)
                }
                .buttonStyle(.borderless)
                .frame(minHeight: 44)
                .accessibilityLabel(Text("Remove \(name)"))
                .accessibilityIdentifier("removeExtra-\(name)")
            }
            .accessibilityElement(children: .contain)
        }
    }
}

// MARK: - SSH

/// The SSH hosts, and when one is chosen, the choice between a shell and one fixed command.
struct ComposerSSHSection: View {
    let profile: BaoProfile
    @Binding var composer: GrantComposerState
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    var body: some View {
        Section {
            ForEach(profile.openbao.ssh.hosts) { host in
                let selected = composer.sshHosts.contains(host.name)
                Button {
                    BaoHaptics.impact()
                    if selected {
                        composer.sshHosts.remove(host.name)
                    } else {
                        composer.sshHosts.insert(host.name)
                    }
                } label: {
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(host.name)
                                .foregroundStyle(.primary)
                            Text(verbatim: "\(host.user)@\(host.name)")
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                        }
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
            commandRows
        } header: {
            Text("SSH Certificates")
        } footer: {
            switch composer.commandField(profile: profile) {
            case .hidden:
                EmptyView()
            case .optional:
                Text("Leave the command empty for a shell. A command limits what is started, not what that program can do: read it before you approve.")
            case .required:
                Text("This server never grants a shell. A command limits what is started, not what that program can do: read it before you approve.")
            }
        }
    }

    @ViewBuilder
    private var commandRows: some View {
        let field = composer.commandField(profile: profile)
        if field != .hidden {
            let hasCommand = !composer.command.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            let message = composer.commandMessage(profile: profile)

            VStack(alignment: .leading, spacing: 6) {
                Text(field == .required ? "Run only this command (required)" : "Run only this command")
                    .font(.subheadline.weight(.medium))
                    .accessibilityHidden(true)
                TextField(
                    text: $composer.command,
                    prompt: Text(verbatim: "uptime"),
                    axis: dynamicTypeSize.isAccessibilitySize ? .vertical : .horizontal
                ) {
                    Text("Run only this command")
                }
                .font(.callout.monospaced())
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .keyboardType(.asciiCapable)
                .submitLabel(.done)
                .accessibilityLabel(Text(field == .required ? "Run only this command, required" : "Run only this command"))
                .accessibilityIdentifier("sshCommand")
                if let message {
                    Label(message, systemImage: "exclamationmark.circle.fill")
                        .font(.caption)
                        .foregroundStyle(.red)
                        .accessibilityIdentifier("sshCommandError")
                }
            }
            .padding(.vertical, 4)

            // Shell or one command, said plainly before the person reviews.
            if hasCommand {
                Label("Only this command, on every selected host", systemImage: "terminal.fill")
                    .font(.footnote.weight(.medium))
                    .foregroundStyle(BaoTheme.brand)
                    .accessibilityIdentifier("sshAccessCommand")
            } else if field == .required {
                Label("A command is required: this server never grants a shell", systemImage: "exclamationmark.triangle.fill")
                    .font(.footnote.weight(.medium))
                    .foregroundStyle(BaoTheme.elevated)
                    .accessibilityIdentifier("sshAccessRequired")
            } else {
                Label("Shell: a full login on every selected host", systemImage: "terminal")
                    .font(.footnote.weight(.medium))
                    .foregroundStyle(BaoTheme.elevated)
                    .accessibilityIdentifier("sshAccessShell")
            }
        }
    }
}

// MARK: - What the grant will carry

/// Says plainly what an empty or unusual selection means: no secrets, or what is still missing.
struct ComposerScopeNote: View {
    let profile: BaoProfile
    let composer: GrantComposerState

    var body: some View {
        if let note {
            Section {
                note
            }
        }
    }

    private var note: AnyView? {
        guard profile.openbao.usesCustomPolicies else { return nil }
        if composer.carriesNoSecrets(profile: profile) {
            if composer.hasAccessBesidesSecrets(profile: profile) {
                return AnyView(
                    Label {
                        Text("No secrets: this grant carries no secrets, only the access chosen here.")
                    } icon: {
                        Image(systemName: "lock.slash")
                    }
                    .font(.subheadline)
                    .accessibilityIdentifier("scopeNoSecrets")
                )
            }
            return AnyView(
                Label {
                    Text("Nothing chosen yet. Choose a secret, an SSH host or a credential to continue.")
                } icon: {
                    Image(systemName: "info.circle")
                }
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .accessibilityIdentifier("scopeNothingChosen")
            )
        }
        switch composer.problem(profile: profile) {
        case .nothingSelected:
            return AnyView(
                Label {
                    Text("Choose at least one secret to continue.")
                } icon: {
                    Image(systemName: "info.circle")
                }
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .accessibilityIdentifier("scopeNothingChosen")
            )
        case let .invalid(error):
            // The command's own problems are shown beside its field.
            switch error {
            case .invalidCommand, .commandRequired:
                return nil
            default:
                guard let text = error.errorDescription else { return nil }
                return AnyView(
                    Label(text, systemImage: "exclamationmark.circle.fill")
                        .font(.subheadline)
                        .foregroundStyle(.red)
                        .accessibilityIdentifier("scopeProblem")
                )
            }
        case nil:
            return nil
        }
    }
}
