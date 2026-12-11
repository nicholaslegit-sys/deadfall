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

/// What doesn't fit in a list's first rows: a "+N more" link that opens them as plain one-line rows, built only as they
/// scroll into view. No tiles, glass or shadows, however many there are.
struct MoreRows<Item: Identifiable, Row: View>: View {
    let items: [Item]
    @ViewBuilder var row: (Item) -> Row
    @State private var open = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Button(open ? "Show fewer" : "+\(items.count) more") { open.toggle() }.buttonStyle(.link)
            if open {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 6) {
                        ForEach(items) { row($0).font(.callout).lineLimit(1).frame(maxWidth: .infinity, alignment: .leading) }
                    }
                }
                .frame(height: min(CGFloat(items.count) * 26, 320))
            }
        }
        .padding(.vertical, 10)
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
    enum Mode: Hashable { case packed, blind, armed, tripped }

    struct Bait: Hashable {
        var label: String
        var symbol: String
        var hits = 0
        var date: Date?
    }

    let baits: [Bait]
    /// What tripped, first trip first. Only drawn when `mode` is `.tripped`.
    var trips: [Bait] = []
    let mode: Mode

    @State private var glint: CGFloat = -0.1
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    /// Open incidents as baits, in the order they tripped. The same bait tripped twice is one bait with two hits.
    /// Anything that isn't a decoy is counted under the program that did it, so an app reading 160 guarded files is one bait, not 160.
    static func trips(_ open: [Incident], decoys: [Decoy]) -> [Bait] {
        var out: [Bait] = []
        for i in open.sorted(by: { $0.date < $1.date }) {
            let d = decoys.first { $0.path == i.target }
            let program = URL(filePath: TrustedApp.owner(of: i.exe)).deletingPathExtension().lastPathComponent
            let label = d?.label ?? (program.isEmpty ? i.title : program)
            if let k = out.firstIndex(where: { $0.label == label }) { out[k].hits += 1; continue }
            out.append(Bait(label: label, symbol: d?.symbol ?? "exclamationmark.triangle.fill", hits: 1, date: i.date))
        }
        return out
    }

    /// Each bait keeps its colour from the armed wire; anything that isn't a decoy is red.
    static func hue(_ b: Bait, in all: [Bait]) -> Hue {
        all.firstIndex { $0.label == b.label }.map { Hue(Palette.rainbow[$0 % Palette.rainbow.count]) } ?? .bad
    }

    struct Wire: Shape {
        func path(in r: CGRect) -> Path {
            Path { p in
                p.move(to: CGPoint(x: 16, y: 30))
                p.addQuadCurve(to: CGPoint(x: r.width - 16, y: 30), control: CGPoint(x: r.width / 2, y: 74))
            }
        }
    }

    static func point(_ t: CGFloat, _ a: CGPoint, _ c: CGPoint, _ b: CGPoint) -> CGPoint {
        let u = 1 - t
        return CGPoint(x: u * u * a.x + 2 * u * t * c.x + t * t * b.x, y: u * u * a.y + 2 * u * t * c.y + t * t * b.y)
    }

    /// The most tripped baits drawn on the wire; the rest wait behind a "+N" chip with a plain list.
    static let cap = 6
    static func split(_ trips: [Bait]) -> (shown: [Bait], more: [Bait]) { (Array(trips.prefix(cap)), Array(trips.dropFirst(cap))) }

    var body: some View {
        if mode == .tripped {
            let (shown, more) = Self.split(trips)
            SnappedWire(trips: shown, more: more, rest: baits.filter { b in !trips.contains { $0.label == b.label } }, all: baits)
        } else {
            standing
        }
    }

    private var standing: some View {
        GeometryReader { geo in
            let w = geo.size.width
            let a = CGPoint(x: 16, y: 30), b = CGPoint(x: w - 16, y: 30), c = CGPoint(x: w / 2, y: 74)
            let n = max(baits.count, 1)
            let ts = (0..<baits.count).map { CGFloat($0 + 1) / CGFloat(n + 1) }
            let live = mode == .armed
            let wireStyle = LinearGradient(colors: mode == .packed ? [Palette.dusk.opacity(0.5)] : [Palette.brass, Palette.pink, Palette.violet, Palette.cyan],
                                           startPoint: .leading, endPoint: .trailing)

            ZStack {
                Posts(a: a, b: b)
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

                ForEach(Array(baits.enumerated()), id: \.offset) { i, bait in
                    let at = Self.point(ts[i], a, c, b)
                    Path { p in p.move(to: at); p.addLine(to: CGPoint(x: at.x, y: at.y + 18)) }
                        .stroke(.white.opacity(mode == .packed ? 0.25 : 0.6), lineWidth: 1)
                    IconTile(symbol: bait.symbol, hue: Hue(Palette.rainbow[i % Palette.rainbow.count]), size: 34)
                        .opacity(mode == .packed ? 0.55 : mode == .blind ? 0.75 : 1)
                        .saturation(mode == .packed ? 0.6 : 1)
                        .position(x: at.x, y: at.y + 36)
                        .help(bait.label)
                        .accessibilityElement()
                        .accessibilityLabel(bait.label)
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

private struct Posts: View {
    let a: CGPoint, b: CGPoint
    var body: some View {
        ForEach([a, b], id: \.x) { s in
            Capsule()
                .fill(LinearGradient(colors: [.white.opacity(0.85), Palette.dusk], startPoint: .top, endPoint: .bottom))
                .frame(width: 5, height: 40)
                .position(x: s.x, y: s.y + 4)
        }
    }
}

/// The wire pulls taut under the first bait that tripped, snaps with a spark, and everything drops.
/// What tripped lands in the order it tripped; everything untouched slides up behind it into a counted pile.
/// Click the first bait to see it again.
private struct SnappedWire: View {
    let trips: [TripwireView.Bait]
    let more: [TripwireView.Bait]       // tripped too, but past the cap: one "+N" chip
    let rest: [TripwireView.Bait]
    let all: [TripwireView.Bait]

    @State private var start = Date()
    @State private var settled = false
    @State private var showPile = false
    @State private var showMore = false

    /// What lands on the ground in front of the pile: the tripped baits, then the chip for the rest.
    private var row: [TripwireView.Bait] { more.isEmpty ? trips : trips + [.init(label: "+\(more.count)", symbol: "plus")] }
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private let snapAt = 0.55, fall = 0.6, ground: CGFloat = 110, size: CGFloat = 34

    var body: some View {
        TimelineView(.animation(paused: settled || reduceMotion)) { ctx in
            let t = reduceMotion ? 10 : ctx.date.timeIntervalSince(start)
            GeometryReader { geo in scene(t, width: geo.size.width) }
        }
        .frame(height: 140)
        .task(id: start) {
            settled = false
            try? await Task.sleep(for: .seconds(3.4))
            settled = true      // the last frame is the resting one; no redraws while you read the page
        }
    }

    private struct Placed { var x: CGFloat, y: CGFloat, angle: Double, red: Double, hanging: Bool }

    private func scene(_ t: Double, width w: CGFloat) -> some View {
        let order = row + rest.prefix(5)          // a pile of five looks the same as sixteen, and draws faster
        let a = CGPoint(x: 16, y: 30), b = CGPoint(x: w - 16, y: 30), c = CGPoint(x: w / 2, y: 74)
        let n = CGFloat(max(order.count, 1))
        let slot = { (i: Int) in TripwireView.point(CGFloat(i + 1) / (n + 1), a, c, b) }
        let spacing = (w - 32) / (n + 1)
        let pileX = slot(max(row.count, 1) - 1).x + max(size + 12, min(spacing, 84))

        // The wire, pulled down under the first bait until it snaps
        let t0 = 1 / (n + 1)
        let sink = 16 * ease(t / snapAt) * ease(t / snapAt)
        let p = CGPoint(x: slot(0).x, y: slot(0).y + sink)
        let u = t - snapAt
        let s = u < 0 ? 0 : 1 - exp(-4.5 * u) * cos(11 * u)       // recoil: whips past, then settles
        let leftEnd = mix(p, CGPoint(x: a.x + 30, y: ground + 14), s), leftCtl = mix(mix(a, c, t0), CGPoint(x: a.x + 2, y: ground + 8), s)
        let rightEnd = mix(p, CGPoint(x: p.x + 42, y: ground + 14), s), rightCtl = mix(mix(c, b, t0), CGPoint(x: b.x - 26, y: ground + 16), s)

        func place(_ i: Int) -> Placed {
            let home = slot(i)
            let pile = i - row.count                              // < 0 for baits that tripped
            let release = snapAt + 0.07 * Double(i)              // the wire goes slack outward from the break
            let v = t - release
            if v < 0 {
                let shake = i == 0 ? sin(t * 75) * 2.6 * min(1, t / snapAt) : 0
                return Placed(x: home.x + shake, y: home.y + 36 + (i == 0 ? sink : sink * 0.3), angle: 0, red: 0, hanging: true)
            }
            let drop = bounce(v / fall)
            let y = home.y + 36 + (ground - home.y - 36) * drop
            if pile < 0 {
                let tilt = i == 0 ? -13.0 : (i % 2 == 0 ? -5 : 6)
                return Placed(x: home.x + (i == 0 ? 6 * ease(v / fall) : 0), y: y, angle: tilt * ease(v / fall), red: ease(v / 0.3), hanging: false)
            }
            let k = min(pile, 4)
            let slide = ease((v - fall - 0.05 * Double(pile)) / 0.5)
            let tilt = [-9.0, 6, -4, 8, 0][k]
            return Placed(x: home.x + (pileX + CGFloat(k) * 8 - home.x) * slide, y: y, angle: tilt * slide, red: 0, hanging: false)
        }

        return ZStack {
            Posts(a: a, b: b)

            if u < 0 {
                Path { q in q.move(to: a); q.addQuadCurve(to: p, control: mix(a, c, t0)); q.addQuadCurve(to: b, control: mix(c, b, t0)) }
                    .stroke(LinearGradient(colors: [Palette.brass, Palette.pink, Palette.violet, Palette.cyan], startPoint: .leading, endPoint: .trailing),
                            style: StrokeStyle(lineWidth: 2.4, lineCap: .round))
                    .shadow(color: Palette.pink.opacity(0.4 + 0.6 * ease(t / snapAt)), radius: 6)
            } else {
                Path { q in
                    q.move(to: a); q.addQuadCurve(to: leftEnd, control: leftCtl)
                    q.move(to: b); q.addQuadCurve(to: rightEnd, control: rightCtl)
                }
                .stroke(Palette.flare, style: StrokeStyle(lineWidth: 2.2, lineCap: .round))
                .shadow(color: Palette.flare, radius: 6)
                if u < 0.45 { Spark(at: p, progress: u / 0.45) }
            }

            // Strings for whatever still hangs
            Path { q in
                for i in order.indices where place(i).hanging {
                    let at = place(i)
                    q.move(to: CGPoint(x: at.x, y: at.y - 36)); q.addLine(to: CGPoint(x: at.x, y: at.y - size / 2))
                }
            }
            .stroke(.white.opacity(0.6), lineWidth: 1)

            // The pile first, so what tripped lands in front of it
            ForEach(Array(rest.prefix(5).enumerated()).reversed(), id: \.offset) { j, bait in
                let at = place(row.count + j)
                IconTile(symbol: bait.symbol, hue: TripwireView.hue(bait, in: all), size: size)
                    .saturation(0.75)
                    .rotationEffect(.degrees(at.angle))
                    .position(x: at.x, y: at.y)
            }
            if !rest.isEmpty {
                let front = place(row.count)
                Count(n: rest.count, tint: Palette.dusk)
                    .opacity(ease((t - snapAt - 0.9 - 0.07 * Double(row.count)) / 0.3))
                    .position(x: front.x + size / 2 + 2, y: front.y - size / 2 - 2)
                Color.clear
                    .frame(width: size + 46, height: size + 16)
                    .contentShape(Rectangle())
                    .onHover { showPile = $0 }
                    .popover(isPresented: $showPile, arrowEdge: .bottom) { pileList }
                    .position(x: pileX + 16, y: ground)
                    .accessibilityElement()
                    .accessibilityLabel("\(rest.count) untouched: " + rest.map(\.label).joined(separator: ", "))
            }

            if !more.isEmpty {
                let at = place(trips.count)
                Text("+\(more.count)")
                    .font(.system(size: 13, weight: .bold, design: .rounded)).monospacedDigit()
                    .frame(minWidth: size, minHeight: size)
                    .padding(.horizontal, 4)
                    .background(RoundedRectangle(cornerRadius: 10).fill(Palette.flare.opacity(0.85)))
                    .position(x: at.x, y: at.y)
                    .onHover { showMore = $0 }
                    .popover(isPresented: $showMore, arrowEdge: .bottom) { moreList }
                    .accessibilityElement()
                    .accessibilityLabel("\(more.count) more tripped: " + more.map(\.label).joined(separator: ", "))
            }

            ForEach(Array(trips.enumerated()).reversed(), id: \.offset) { i, bait in
                let at = place(i)
                ZStack {
                    IconTile(symbol: bait.symbol, hue: TripwireView.hue(bait, in: all), size: size)
                    IconTile(symbol: bait.symbol, hue: .bad, size: size).opacity(at.red)
                }
                .shadow(color: Palette.flare.opacity(at.red * 0.7), radius: 8)
                .rotationEffect(.degrees(at.angle))
                .overlay(alignment: .topTrailing) { if bait.hits > 1 { Count(n: bait.hits, tint: Palette.flare).offset(x: 8, y: -8) } }
                .position(x: at.x, y: at.y)
                .onTapGesture { if i == 0 { start = .now } }
                .help(bait.label + (bait.date.map { ", tripped \($0.relative)" } ?? "") + (bait.hits > 1 ? ", \(bait.hits) times" : ""))
                .accessibilityElement()
                .accessibilityLabel("\(bait.label), tripped" + (bait.hits > 1 ? " \(bait.hits) times" : ""))
            }
        }
    }

    /// Plain rows, built only as they scroll into view: no tiles, shadows or glass, however many there are.
    private var moreList: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 6) {
                ForEach(more, id: \.label) { bait in
                    HStack(spacing: 8) {
                        Image(systemName: bait.symbol).foregroundStyle(Palette.flare).frame(width: 16)
                        Text(bait.label).lineLimit(1).truncationMode(.middle)
                        Spacer(minLength: 8)
                        if bait.hits > 1 { Text("\(bait.hits)×").monospacedDigit().foregroundStyle(.secondary) }
                        if let d = bait.date { Text(d.relative).font(.caption).foregroundStyle(.tertiary) }
                    }
                    .font(.callout)
                }
            }
            .padding(12)
        }
        .frame(width: 300, height: min(CGFloat(more.count) * 26 + 24, 320))
    }

    private var pileList: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Untouched").font(.headline)
            ForEach(rest, id: \.label) { bait in
                HStack(spacing: 8) {
                    IconTile(symbol: bait.symbol, hue: TripwireView.hue(bait, in: all), size: 20)
                    Text(bait.label)
                }
            }
        }
        .padding(14)
    }

    private func mix(_ p: CGPoint, _ q: CGPoint, _ k: Double) -> CGPoint { CGPoint(x: p.x + (q.x - p.x) * k, y: p.y + (q.y - p.y) * k) }
    private func ease(_ x: Double) -> Double { let x = min(max(x, 0), 1); return x * x * (3 - 2 * x) }
    private func bounce(_ x: Double) -> Double {       // falls, bounces twice, rests
        let x = min(max(x, 0), 1)
        if x < 1 / 2.75 { return 7.5625 * x * x }
        if x < 2 / 2.75 { let y = x - 1.5 / 2.75; return 7.5625 * y * y + 0.75 }
        if x < 2.5 / 2.75 { let y = x - 2.25 / 2.75; return 7.5625 * y * y + 0.9375 }
        let y = x - 2.625 / 2.75; return 7.5625 * y * y + 0.984375
    }
}

/// The flash where the wire breaks: a ring and ten sparks flying out.
private struct Spark: View {
    let at: CGPoint
    let progress: Double
    var body: some View {
        let e = 1 - (1 - progress) * (1 - progress)
        ZStack {
            Circle().stroke(.white.opacity((1 - e) * 0.7), lineWidth: 2).frame(width: 8 + 70 * e, height: 8 + 70 * e)
            Path { q in
                for k in 0..<10 {
                    let angle = Double(k) * .pi / 5 + 0.3
                    let r0 = 4 + 30 * e, r1 = r0 + 12 * (1 - e)
                    q.move(to: CGPoint(x: cos(angle) * r0, y: sin(angle) * r0))
                    q.addLine(to: CGPoint(x: cos(angle) * r1, y: sin(angle) * r1))
                }
            }
            .stroke(Palette.flare, style: StrokeStyle(lineWidth: 2, lineCap: .round))
            .offset(x: 40, y: 40)
            .frame(width: 80, height: 80)
            .opacity(1 - progress)
        }
        .shadow(color: .white, radius: 4)
        .position(at)
        .allowsHitTesting(false)
    }
}

/// A tiny count in a tile's corner.
private struct Count: View {
    let n: Int
    let tint: Color
    var body: some View {
        Text("\(n)")
            .font(.system(size: 10, weight: .bold).monospacedDigit())
            .foregroundStyle(.white)
            .padding(.horizontal, 5)
            .frame(minWidth: 17, minHeight: 17)
            .background(Capsule().fill(tint))
            .overlay(Capsule().strokeBorder(.white.opacity(0.7), lineWidth: 1))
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
