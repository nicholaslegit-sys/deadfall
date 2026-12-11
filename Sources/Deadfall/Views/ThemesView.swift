import SwiftUI

/// Every theme as a proof: its type, its inks and a small page printed in both its light and dark print.
/// Click one to print the whole app in it.
struct ThemesView: View {
    var body: some View {
        let current = ThemeState.shared.theme
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                Text("Themes").font(.display(30)).offRegister()
                Text("Each theme prints the same pages with its own inks and type. The light and dark proofs show both prints; Settings › General › Appearance picks which one you see.")
                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                ForEach(Array(Theme.allCases.enumerated()), id: \.element) { i, t in
                    ThemeCard(theme: t, chosen: t == current, seed: UInt64(i + 3)) { ThemeState.shared.theme = t }
                }
            }
            .padding(28)
        }
        .frame(width: 820, height: 760)
    }
}

private struct ThemeCard: View {
    let theme: Theme
    let chosen: Bool
    let seed: UInt64
    let choose: () -> Void
    @State private var hovering = false

    static let roles: [(String, KeyPath<Theme.Inks, UInt32>)] =
        [("Paper", \.paper), ("Ink", \.ink), ("Block", \.slate), ("Quiet type", \.slateInk), ("Alarm", \.rust)]

    var body: some View {
        Button(action: choose) {
            HStack(alignment: .top, spacing: 18) {
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 10) {
                        Text(theme.name).font(theme.display(24)).fontDesign(theme.headingDesign)
                        if chosen { Stamp("In use", tone: .calm) }
                    }
                    Text(theme.blurb).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    VStack(alignment: .leading, spacing: 3) {
                        Text("Headings in \(theme.fonts.headings)")
                        Text("Text in \(theme.fonts.text)")
                    }
                    .font(.callout)
                    .padding(.top, 2)
                    HStack(spacing: 10) {
                        ForEach(Self.roles, id: \.0) { name, key in
                            VStack(spacing: 4) {
                                HStack(spacing: 0) {
                                    theme.swatch(key, dark: false)
                                    theme.swatch(key, dark: true)
                                }
                                .frame(width: 34, height: 22)
                                .clipShape(RoundedRectangle(cornerRadius: 3))
                                .overlay { RoundedRectangle(cornerRadius: 3).strokeBorder(Palette.rule, lineWidth: 1) }
                                Text(name).font(.caption2).foregroundStyle(.secondary).fixedSize()
                            }
                            .accessibilityElement(children: .combine)
                        }
                    }
                    .padding(.top, 4)
                }
                Spacer(minLength: 0)
                Proof(theme: theme, dark: false)
                Proof(theme: theme, dark: true)
            }
            .padding(18)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .panel(seed: seed, pressed: !chosen && hovering)
        .opacity(chosen || hovering ? 1 : 0.92)
        .onHover { hovering = $0 }
        .accessibilityLabel("\(theme.name) theme\(chosen ? ", in use" : "")")
        .accessibilityHint(theme.blurb)
    }
}

/// A small page printed in one theme: a headline on its off-register block, a line of text, the two buttons, a stamp.
private struct Proof: View {
    let theme: Theme
    let dark: Bool

    var body: some View {
        let c = { (k: KeyPath<Theme.Inks, UInt32>) in theme.swatch(k, dark: dark) }
        VStack(alignment: .leading, spacing: 7) {
            ZStack(alignment: .topLeading) {
                Text("All quiet").font(theme.display(18)).foregroundStyle(c(\.slate)).offset(x: 2, y: 2)
                Text("All quiet").font(theme.display(18)).foregroundStyle(c(\.ink))
            }
            .fontDesign(theme.headingDesign)
            Text("Watching 214 files. Last scan two minutes ago.")
                .font(.system(size: 10.5, design: theme.design)).fontDesign(theme.design).foregroundStyle(c(\.slateInk))
                .fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 5) {
                Text("Scan").font(.system(size: 10.5, weight: .semibold, design: theme.design)).foregroundStyle(c(\.paper))
                    .padding(.horizontal, 7).padding(.vertical, 3)
                    .background(c(\.ink), in: RoundedRectangle(cornerRadius: 3))
                    .fontDesign(theme.design)
                    .background { RoundedRectangle(cornerRadius: 3).fill(c(\.slate)).offset(x: 2, y: 2) }
                Text("Details").font(.system(size: 10.5, weight: .semibold, design: theme.design)).foregroundStyle(c(\.ink))
                    .padding(.horizontal, 7).padding(.vertical, 3)
                    .overlay { RoundedRectangle(cornerRadius: 3).strokeBorder(c(\.ink), lineWidth: 1.5) }
                    .fontDesign(theme.design)
            }
            HStack(spacing: 6) {
                Text("Tripped").font(.system(size: 10, weight: .heavy, design: theme.design)).foregroundStyle(c(\.rust))
                    .padding(.horizontal, 5).padding(.vertical, 1)
                    .overlay { RoundedRectangle(cornerRadius: 2).strokeBorder(c(\.rust), lineWidth: 1.5) }
                    .rotationEffect(.degrees(-3))
                Rectangle().fill(c(\.rule)).frame(height: 1)
            }
            .padding(.top, 2)
            .fontDesign(theme.design)
        }
        .padding(11)
        .frame(width: 150, alignment: .leading)
        .background(c(\.paper), in: RoundedRectangle(cornerRadius: 3))
        .overlay { RoundedRectangle(cornerRadius: 3).strokeBorder(c(\.ink), lineWidth: 1.5) }
        .accessibilityLabel("\(dark ? "Dark" : "Light") print of \(theme.name)")
    }
}
