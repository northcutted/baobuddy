import ActivityKit
import BaoBuddyCore
import SwiftUI
import WidgetKit

@main
struct BaoBuddyLiveActivityBundle: WidgetBundle {
    var body: some Widget {
        GrantLiveActivityWidget()
    }
}

struct GrantLiveActivityWidget: Widget {
    var body: some WidgetConfiguration {
        ActivityConfiguration(for: GrantActivityAttributes.self) { context in
            let tint: Color = context.state.isElevated ? .orange : Color.baoTealBright
            HStack(spacing: 12) {
                Image("BaoBuddyGlyphUnlocked")
                    .resizable()
                    .scaledToFit()
                    .frame(width: 34, height: 28)
                    .foregroundStyle(tint)
                    .accessibilityHidden(true)

                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: "\(context.attributes.serverName) • \(context.attributes.targetName)")
                        .font(.subheadline.weight(.semibold))
                        .lineLimit(1)
                    Text(context.state.scopeSummary)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    if !context.attributes.reason.isEmpty {
                        Text(context.attributes.reason)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
                // Server, scope, and reason are redacted on a locked device; only the countdown shows.
                .privacySensitive()

                Spacer(minLength: 8)

                VStack(alignment: .trailing, spacing: 2) {
                    HStack(spacing: 4) {
                        // Elevated grants are marked by shape as well as orange; VoiceOver
                        // reads the symbol's system name ("Warning").
                        if context.state.isElevated {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .font(.subheadline)
                        }
                        CountdownText(expiresAt: context.state.expiresAt)
                            .font(.headline)
                    }
                    .foregroundStyle(tint)
                    Text("remaining", comment: "Live Activity: shown under the countdown of time left on a grant, as in 1:59:00 remaining.")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
        } dynamicIsland: { context in
            let tint: Color = context.state.isElevated ? .orange : Color.baoTealBright
            return DynamicIsland {
                DynamicIslandExpandedRegion(.leading) {
                    Label {
                        Text(context.attributes.targetName)
                    } icon: {
                        Image("BaoBuddyGlyphUnlocked")
                            .resizable()
                            .scaledToFit()
                            .frame(width: 18, height: 15)
                            .accessibilityHidden(true)
                    }
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(tint)
                }
                DynamicIslandExpandedRegion(.trailing) {
                    HStack(spacing: 3) {
                        if context.state.isElevated {
                            Image(systemName: "exclamationmark.triangle.fill")
                        }
                        CountdownText(expiresAt: context.state.expiresAt)
                    }
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(tint)
                }
                DynamicIslandExpandedRegion(.bottom) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(verbatim: "\(context.attributes.serverName) — \(context.state.scopeSummary)")
                            .font(.caption)
                            .lineLimit(1)
                        if !context.attributes.reason.isEmpty {
                            Text(context.attributes.reason)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .privacySensitive()
                }
            } compactLeading: {
                HStack(spacing: 2) {
                    BrandGlyph()
                    if context.state.isElevated {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .font(.caption2)
                    }
                }
                .foregroundStyle(tint)
            } compactTrailing: {
                CountdownText(expiresAt: context.state.expiresAt)
                    .font(.caption2)
                    .foregroundStyle(tint)
            } minimal: {
                BrandGlyph()
                    .foregroundStyle(tint)
            }
        }
    }
}

/// Unlocked bao glyph sized for the Dynamic Island compact and minimal slots.
private struct BrandGlyph: View {
    var body: some View {
        Image("BaoBuddyGlyphUnlocked")
            .resizable()
            .scaledToFit()
            .frame(width: 22, height: 18)
            .accessibilityLabel(Text("BaoBuddy grant active", comment: "VoiceOver label for the BaoBuddy icon in the Dynamic Island while a grant is active. BaoBuddy is the app's name."))
    }
}

/// The time left on a grant, as wide as its longest reading and no wider.
///
/// A timer `Text` asks for all the width it is offered, and where that is
/// capped it truncates ("1:59:…") rather than shrinking. So a hidden sample of
/// the same shape sets the width, and the running timer is laid over it.
private struct CountdownText: View {
    let expiresAt: Date

    var body: some View {
        Text(verbatim: widestReading)
            .monospacedDigit()
            .lineLimit(1)
            .fixedSize()
            .hidden()
            .overlay(alignment: .trailing) {
                Text(timerInterval: countdown, countsDown: true)
                    .monospacedDigit()
                    .multilineTextAlignment(.trailing)
                    .lineLimit(1)
                    .minimumScaleFactor(0.7)
            }
    }

    /// Now until expiry.  Once the grant has expired the range is empty rather
    /// than inverted: an inverted range traps, crashing the widget extension.
    private var countdown: ClosedRange<Date> {
        let now = Date.now
        return min(now, expiresAt)...expiresAt
    }

    /// The timer drops its hours once less than one is left; the view is drawn
    /// again only when the activity updates, so size for the time left now.
    private var widestReading: String {
        switch expiresAt.timeIntervalSinceNow {
        case 36_000...: "00:00:00"
        case 3_600...: "0:00:00"
        default: "00:00"
        }
    }
}

private extension Color {
    /// Bao Teal Bright (#14B8A6), matching the dark-mode AccentColor.
    static let baoTealBright = Color(red: 0.078, green: 0.722, blue: 0.651)
}
