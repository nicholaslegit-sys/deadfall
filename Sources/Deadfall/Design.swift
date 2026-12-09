import SwiftUI

// MARK: - Color

enum Palette {
    static let brass = Color(red: 1.00, green: 0.74, blue: 0.22)    // amber: attention
    static let lichen = Color(red: 0.22, green: 0.90, blue: 0.62)   // mint: protected, passing
    static let flare = Color(red: 1.00, green: 0.30, blue: 0.38)    // coral: tripped, critical
    static let dusk = Color(red: 0.50, green: 0.57, blue: 0.72)     // slate: inactive
    static let bone = Color.white
    static let violet = Color(red: 0.58, green: 0.38, blue: 1.00)
    static let cyan = Color(red: 0.18, green: 0.80, blue: 1.00)
    static let blue = Color(red: 0.24, green: 0.48, blue: 1.00)
    static let pink = Color(red: 1.00, green: 0.38, blue: 0.74)
    static let orange = Color(red: 1.00, green: 0.52, blue: 0.20)
    static let ink = Color(red: 0.04, green: 0.05, blue: 0.11)

    /// Colors handed out in turn to lists of equal things (decoys, sources), so each gets its own.
    static let rainbow: [Color] = [cyan, violet, pink, orange, lichen, blue, brass]
}

/// A two-color gradient: every section, tile and orb is drawn from one.
struct Hue: Equatable {
    let a: Color, b: Color
    init(_ a: Color, _ b: Color) { self.a = a; self.b = b }
    /// A lighter-to-deeper gradient from a single color.
    init(_ c: Color) { a = c.mix(with: .white, by: 0.18); b = c.mix(with: .black, by: 0.22) }

    var gradient: LinearGradient { LinearGradient(colors: [a, b], startPoint: .topLeading, endPoint: .bottomTrailing) }

    static let shield = Hue(Palette.cyan, Palette.blue)
    static let scan = Hue(Color(red: 0.72, green: 0.45, blue: 1.0), Color(red: 0.35, green: 0.25, blue: 0.95))
    static let bolt = Hue(Palette.orange, Palette.pink)
    static let power = Hue(Color(red: 1.0, green: 0.84, blue: 0.25), Palette.orange)
    static let network = Hue(Palette.lichen, Color(red: 0.05, green: 0.65, blue: 0.75))
    static let lock = Hue(Palette.blue, Palette.violet)
    static let box = Hue(Palette.pink, Color(red: 0.85, green: 0.20, blue: 0.40))
    static let books = Hue(Color(red: 0.62, green: 0.40, blue: 1.0), Color(red: 0.95, green: 0.35, blue: 0.80))
    static let puzzle = Hue(Palette.violet, Palette.cyan)
    static let drill = Hue(Palette.orange, Palette.flare)
    static let cage = Hue(Palette.pink, Palette.violet)
    static let privacy = Hue(Palette.cyan, Color(red: 0.25, green: 0.45, blue: 1.0))
    static let good = Hue(Palette.lichen, Palette.cyan)
    static let warn = Hue(Color(red: 1.0, green: 0.84, blue: 0.25), Palette.orange)
    static let bad = Hue(Palette.flare, Palette.pink)
    static let idle = Hue(Palette.dusk)
}

extension Font {
    /// SF Rounded, heavy: headlines and big numbers.
    static func display(_ size: CGFloat, _ weight: Font.Weight = .bold) -> Font { .system(size: size, weight: weight, design: .rounded) }
}

extension Severity {
    var color: Color {
        switch self {
        case .critical: Palette.flare
        case .high: Palette.orange
        case .medium: Palette.brass
        case .low: Palette.dusk
        }
    }
    var hue: Hue {
        switch self {
        case .critical: .bad
        case .high: Hue(Palette.orange, Palette.flare)
        case .medium: .warn
        case .low: .idle
        }
    }
    /// Shape differs by level so severity never depends on color alone.
    var symbol: String {
        switch self {
        case .critical: "xmark.octagon.fill"
        case .high: "exclamationmark.triangle.fill"
        case .medium: "exclamationmark"
        case .low: "info"
        }
    }
}

// MARK: - Building blocks

/// The colorful rounded-square icon used everywhere: sidebar, rows, tiles.
struct IconTile: View {
    let symbol: String
    var hue: Hue
    var size: CGFloat = 28

    var body: some View {
        // A circle inside a rounded square reads as clutter, so ".circle.fill" variants lose the circle.
        let name = symbol.hasSuffix(".circle.fill") ? String(symbol.dropLast(12)) : symbol
        RoundedRectangle(cornerRadius: size * 0.28, style: .continuous)
            .fill(hue.gradient)
            .overlay(
                RoundedRectangle(cornerRadius: size * 0.28, style: .continuous)
                    .fill(LinearGradient(colors: [.white.opacity(0.35), .clear], startPoint: .top, endPoint: .center))
            )
            .overlay(
                RoundedRectangle(cornerRadius: size * 0.28, style: .continuous).strokeBorder(.white.opacity(0.22), lineWidth: 0.6)
            )
            .overlay(
                Image(systemName: name)
                    .font(.system(size: size * 0.48, weight: .semibold))
                    .foregroundStyle(.white)
                    .shadow(color: .black.opacity(0.25), radius: 1, y: 0.5)
            )
            .frame(width: size, height: size)
            .shadow(color: hue.b.opacity(0.45), radius: size * 0.2, y: size * 0.08)
            .accessibilityHidden(true)
    }
}

struct SeverityMark: View {
    let severity: Severity
    var body: some View {
        IconTile(symbol: severity.symbol, hue: severity.hue, size: 30)
            .accessibilityElement()
            .accessibilityLabel("\(severity.label) severity")
    }
}

/// A slowly drifting mesh of color behind every page, tinted toward the page's own hue.
struct Backdrop: View {
    var hue: Hue
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        TimelineView(.animation(minimumInterval: 1 / 24, paused: reduceMotion)) { t in
            let s = Float(t.date.timeIntervalSinceReferenceDate.truncatingRemainder(dividingBy: 10_000))
            MeshGradient(
                width: 3, height: 3,
                points: [
                    [0, 0], [0.5 + 0.12 * sin(s * 0.21), 0], [1, 0],
                    [0, 0.5 + 0.14 * sin(s * 0.17)], [0.5 + 0.18 * cos(s * 0.23), 0.5 + 0.16 * sin(s * 0.19)], [1, 0.5 + 0.12 * cos(s * 0.15)],
                    [0, 1], [0.5 + 0.12 * cos(s * 0.13), 1], [1, 1],
                ],
                colors: [
                    Palette.ink.mix(with: hue.a, by: 0.55), Palette.ink.mix(with: Palette.violet, by: 0.30), Palette.ink.mix(with: hue.b, by: 0.45),
                    Palette.ink.mix(with: Palette.blue, by: 0.25), Palette.ink.mix(with: hue.a, by: 0.22), Palette.ink.mix(with: Palette.pink, by: 0.28),
                    Palette.ink, Palette.ink.mix(with: hue.b, by: 0.30), Palette.ink.mix(with: Palette.cyan, by: 0.18),
                ]
            )
        }
        .animation(.easeInOut(duration: 0.9), value: hue)
        .ignoresSafeArea()
    }
}

/// A Liquid Glass panel, faintly tinted.
struct Card<Content: View>: View {
    var tint: Color? = nil
    var padding: CGFloat = 18
    @ViewBuilder var content: Content

    var body: some View {
        content
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .glassEffect(.regular.tint((tint ?? .white).opacity(tint == nil ? 0.02 : 0.12)), in: .rect(cornerRadius: 24))
    }
}

/// A page: the section's icon, a rounded headline, then glass cards.
struct Page<Content: View>: View {
    let title: String
    var subtitle: String? = nil
    @ViewBuilder var content: Content
    @Environment(AppModel.self) private var model

    var body: some View {
        let item = model.selection ?? .overview
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack(alignment: .center, spacing: 16) {
                    IconTile(symbol: item.symbol, hue: item.hue, size: 56)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(title).font(.display(28)).fixedSize(horizontal: false, vertical: true)
                        if let subtitle {
                            Text(subtitle).font(.body).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
                .padding(.bottom, 4)
                content
            }
            .frame(maxWidth: 860, alignment: .leading)
            .padding(.horizontal, 32)
            .padding(.top, 46)          // clear of the window controls; there is no title bar
            .padding(.bottom, 28)
            .frame(maxWidth: .infinity)
        }
    }
}

/// A row: colorful icon, what it is, its state, and an optional action.
struct LedgerRow<Trailing: View>: View {
    let symbol: String
    let tint: Color
    let title: String
    let value: String
    @ViewBuilder var trailing: Trailing

    var body: some View {
        HStack(alignment: .center, spacing: 14) {
            IconTile(symbol: symbol, hue: Hue(tint), size: 32)
            VStack(alignment: .leading, spacing: 3) {
                Text(title).font(.headline)
                Text(value).foregroundStyle(.secondary).monospacedDigit().fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 12)
            trailing
        }
        .padding(.vertical, 11)
    }
}

extension LedgerRow where Trailing == EmptyView {
    init(symbol: String, tint: Color, title: String, value: String) {
        self.init(symbol: symbol, tint: tint, title: title, value: value) { EmptyView() }
    }
}

/// Rows grouped on one glass panel, with hairlines between them.
struct Ledger<Content: View>: View {
    @ViewBuilder var content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Group(subviews: content) { rows in
                ForEach(rows.indices, id: \.self) { i in
                    if i != rows.startIndex { Divider().padding(.leading, 46) }
                    rows[i]
                }
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 4)
        .frame(maxWidth: .infinity, alignment: .leading)
        .glassEffect(.regular.tint(.white.opacity(0.02)), in: .rect(cornerRadius: 24))
    }
}

struct SectionTitle: View {
    let text: String
    var detail: String? = nil
    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(text).font(.display(20, .semibold))
            if let detail { Text(detail).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true) }
        }
        .padding(.top, 10)
    }
}

/// A big number on glass: the overview's and scan page's summary tiles.
struct StatTile<Accessory: View>: View {
    let symbol: String
    let hue: Hue
    let value: String
    let title: String
    var detail: String = ""
    @ViewBuilder var accessory: Accessory

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .top) {
                IconTile(symbol: symbol, hue: hue, size: 36)
                Spacer()
                accessory
            }
            Text(value)
                .font(.display(26))
                .foregroundStyle(LinearGradient(colors: [.white, hue.a.mix(with: .white, by: 0.4)], startPoint: .top, endPoint: .bottom))
                .monospacedDigit()
                .contentTransition(.numericText())
                .lineLimit(1).minimumScaleFactor(0.6)
            Text(title).font(.headline)
            if !detail.isEmpty {
                Text(detail).font(.callout).foregroundStyle(.secondary).lineLimit(3).fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, minHeight: 150, alignment: .topLeading)
        .glassEffect(.regular.tint(hue.a.opacity(0.10)), in: .rect(cornerRadius: 24))
    }
}

extension StatTile where Accessory == EmptyView {
    init(symbol: String, hue: Hue, value: String, title: String, detail: String = "") {
        self.init(symbol: symbol, hue: hue, value: value, title: title, detail: detail) { EmptyView() }
    }
}

/// A glowing orb with a turning gradient ring: the overview's status and the scan button.
struct Orb<Label: View>: View {
    let hue: Hue
    var size: CGFloat = 132
    var spinning = true
    var fast = false
    @ViewBuilder var label: Label
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        TimelineView(.animation(minimumInterval: 1 / 30, paused: reduceMotion || !spinning)) { t in
            let turn = t.date.timeIntervalSinceReferenceDate.truncatingRemainder(dividingBy: 360) * (fast ? 140 : 30)
            ZStack {
                Circle().fill(hue.gradient).blur(radius: size * 0.22).opacity(0.75)
                Circle()
                    .fill(RadialGradient(colors: [hue.a.opacity(0.55), hue.b.opacity(0.9)], center: .topLeading, startRadius: 4, endRadius: size))
                    .padding(size * 0.07)
                Circle()
                    .strokeBorder(AngularGradient(colors: [hue.a, Palette.pink, hue.b, .white.opacity(0.9), hue.a], center: .center),
                                  lineWidth: size * 0.045)
                    .rotationEffect(.degrees(turn))
                Circle()
                    .fill(LinearGradient(colors: [.white.opacity(0.35), .clear], startPoint: .top, endPoint: .center))
                    .padding(size * 0.1)
                label.foregroundStyle(.white).shadow(color: .black.opacity(0.3), radius: 2, y: 1)
            }
        }
        .frame(width: size, height: size)
    }
}

/// A gradient progress ring with a score in the middle.
struct ScoreRing: View {
    let value: Int
    let total: Int
    var hue: Hue
    var size: CGFloat = 92

    var body: some View {
        let f = total == 0 ? 0 : Double(value) / Double(total)
        ZStack {
            Circle().stroke(.white.opacity(0.1), lineWidth: size * 0.11)
            Circle()
                .trim(from: 0, to: f)
                .stroke(AngularGradient(colors: [hue.a, hue.b, hue.a], center: .center), style: StrokeStyle(lineWidth: size * 0.11, lineCap: .round))
                .rotationEffect(.degrees(-90))
                .shadow(color: hue.a.opacity(0.6), radius: 6)
            VStack(spacing: 0) {
                Text("\(value)").font(.display(size * 0.3)).contentTransition(.numericText())
                Text("of \(total)").font(.caption).foregroundStyle(.secondary)
            }
        }
        .frame(width: size, height: size)
        .animation(.spring(duration: 0.8), value: value)
    }
}

// MARK: - The tripwire

/// The overview's signature: a glowing wire strung between two stakes with the real decoys
/// hanging from it as colored bait. When something takes the bait, the wire is drawn snapped.
struct TripwireView: View {
    enum Mode: Hashable { case packed, blind, armed, tripped(Int) }

    let baits: [(label: String, symbol: String)]
    let mode: Mode

    @State private var glint: CGFloat = -0.1
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    struct Wire: Shape {
        func path(in r: CGRect) -> Path {
            Path { p in
                p.move(to: CGPoint(x: 16, y: 30))
                p.addQuadCurve(to: CGPoint(x: r.width - 16, y: 30), control: CGPoint(x: r.width / 2, y: 74))
            }
        }
    }

    private func point(_ t: CGFloat, _ a: CGPoint, _ c: CGPoint, _ b: CGPoint) -> CGPoint {
        let u = 1 - t
        return CGPoint(x: u * u * a.x + 2 * u * t * c.x + t * t * b.x, y: u * u * a.y + 2 * u * t * c.y + t * t * b.y)
    }

    var body: some View {
        GeometryReader { geo in
            let w = geo.size.width
            let a = CGPoint(x: 16, y: 30), b = CGPoint(x: w - 16, y: 30), c = CGPoint(x: w / 2, y: 74)
            let n = max(baits.count, 1)
            let ts = (0..<baits.count).map { CGFloat($0 + 1) / CGFloat(n + 1) }
            let broken: Int? = if case .tripped(let i) = mode { i } else { nil }
            let live = mode == .armed
            let wireStyle = LinearGradient(colors: mode == .packed ? [Palette.dusk.opacity(0.5)] : [Palette.brass, Palette.pink, Palette.violet, Palette.cyan],
                                           startPoint: .leading, endPoint: .trailing)

            ZStack {
                ForEach([a, b], id: \.x) { s in
                    Capsule()
                        .fill(LinearGradient(colors: [.white.opacity(0.85), Palette.dusk], startPoint: .top, endPoint: .bottom))
                        .frame(width: 5, height: 40)
                        .position(x: s.x, y: s.y + 4)
                }

                if let k = broken, k < ts.count {
                    let at = point(ts[k], a, c, b)
                    let fall = CGPoint(x: at.x, y: at.y + 58)
                    Path { p in
                        p.move(to: a); p.addQuadCurve(to: CGPoint(x: fall.x - 10, y: fall.y), control: CGPoint(x: at.x - 40, y: at.y + 70))
                        p.move(to: b); p.addQuadCurve(to: CGPoint(x: fall.x + 10, y: fall.y), control: CGPoint(x: at.x + 40, y: at.y + 70))
                    }
                    .stroke(Palette.flare, style: StrokeStyle(lineWidth: 2.2, lineCap: .round))
                    .shadow(color: Palette.flare, radius: 6)
                } else {
                    Wire()
                        .stroke(wireStyle, style: StrokeStyle(lineWidth: live ? 2.4 : 1.8, lineCap: .round, dash: mode == .packed ? [4, 6] : []))
                        .shadow(color: live ? Palette.pink.opacity(0.8) : .clear, radius: 6)
                        .opacity(mode == .blind ? 0.5 : 1)
                    if live {
                        Wire()
                            .trim(from: max(0, glint - 0.08), to: min(1, max(0, glint)))
                            .stroke(.white, style: StrokeStyle(lineWidth: 4, lineCap: .round))
                            .blur(radius: 1.5)
                            .shadow(color: .white, radius: 6)
                    }
                }

                ForEach(Array(baits.enumerated()), id: \.offset) { i, bait in
                    let snapped = broken == i
                    let at = point(ts[i], a, c, b)
                    let hang = snapped ? CGPoint(x: at.x, y: at.y + 58) : at
                    let color = Palette.rainbow[i % Palette.rainbow.count]
                    if !snapped && broken == nil {
                        Path { p in p.move(to: at); p.addLine(to: CGPoint(x: at.x, y: at.y + 18)) }
                            .stroke(.white.opacity(mode == .packed ? 0.25 : 0.6), lineWidth: 1)
                    }
                    IconTile(symbol: bait.symbol, hue: snapped ? .bad : Hue(color), size: 34)
                        .opacity(mode == .packed ? 0.55 : mode == .blind ? 0.75 : 1)
                        .saturation(mode == .packed ? 0.6 : 1)
                        .rotationEffect(.degrees(snapped ? 18 : 0))
                        .position(x: hang.x, y: hang.y + (snapped ? 16 : 36))
                        .help(bait.label)
                        .accessibilityElement()
                        .accessibilityLabel(bait.label + (snapped ? ", touched" : ""))
                }
            }
        }
        .frame(height: 130)
        .onAppear {
            guard mode == .armed, !reduceMotion else { return }
            withAnimation(.easeInOut(duration: 2.6).delay(0.4).repeatForever(autoreverses: false)) { glint = 1.1 }
        }
    }
}

/// Number words for status sentences: "Eight snares set."
func spelled(_ n: Int) -> String {
    let f = NumberFormatter()
    f.numberStyle = .spellOut
    let s = f.string(from: NSNumber(value: n)) ?? "\(n)"
    return s.prefix(1).uppercased() + s.dropFirst()
}

/// "1 source", "3 sources".
func counted(_ n: Int, _ noun: String, _ plural: String? = nil) -> String {
    "\(n.grouped) \(n == 1 ? noun : plural ?? noun + "s")"
}
