import SwiftUI
import AppKit

// MARK: - The print

/// Deadfall is printed the way its icon is: two blocks, ink and slate, on paper. Rust is the snap of the trap, kept for
/// alarms and tripwires and nothing else. The values are the threat map's (site/style.css).
///
/// In dark mode the same blocks are printed on black paper: ink and paper swap, slate goes a shade deeper so paper-coloured
/// type stays readable on it, and rust is lifted to keep its contrast. With Increase Contrast on, the quiet colours darken.
enum Palette {
    static let paper = tone(light: 0xEDEAE2, dark: 0x1B1B1F)
    /// Hover, pressed and filled-in areas: paper pressed a little harder.
    static let paperDeep = tone(light: 0xE1DCCF, dark: 0x28282E)
    static let ink = tone(light: 0x1B1B1F, dark: 0xEDEAE2)
    /// The colour block: marks, fills and the off-register shadow, never small text.
    static let slate = tone(light: 0x7A95A3, dark: 0x4A5D68)
    /// Slate cut deep enough for text: 5.7:1 on paper, 5.4:1 on black paper.
    static let slateInk = tone(light: 0x4A5D68, dark: 0x7A95A3, lightContrast: 0x2E3B43, darkContrast: 0xA9BCC6)
    /// Hairlines between rows.
    static let rule = tone(light: 0xD3CDC0, dark: 0x3A3A41, lightContrast: 0x8F8879, darkContrast: 0x6A6A72)
    /// Alarms and tripwires: 4.9:1 on paper; 4.7:1 on black paper.
    static let rust = tone(light: 0xB23A2E, dark: 0xD9604F)
    /// What system controls (switches, checkboxes, progress) are drawn in.
    static let control = tone(light: 0x1B1B1F, dark: 0x7A95A3)
    /// How far the second block sits off register.
    static let off: CGFloat = 3

    /// The icon's own inks, for pictures that stay printed on paper in either mode (the welcome scene, the alarm).
    enum Fixed {
        static let paper = rgb(0xEDEAE2), ink = rgb(0x1B1B1F), slate = rgb(0x7A95A3), rust = rgb(0xB23A2E)
    }

    static func rgb(_ v: UInt32) -> Color {
        Color(red: Double(v >> 16 & 255) / 255, green: Double(v >> 8 & 255) / 255, blue: Double(v & 255) / 255)
    }

    private static func tone(light: UInt32, dark: UInt32, lightContrast: UInt32? = nil, darkContrast: UInt32? = nil) -> Color {
        func ns(_ v: UInt32) -> NSColor {
            NSColor(srgbRed: CGFloat(v >> 16 & 255) / 255, green: CGFloat(v >> 8 & 255) / 255, blue: CGFloat(v & 255) / 255, alpha: 1)
        }
        return Color(nsColor: NSColor(name: nil) { a in
            switch a.bestMatch(from: [.aqua, .darkAqua, .accessibilityHighContrastAqua, .accessibilityHighContrastDarkAqua]) {
            case .darkAqua: ns(dark)
            case .accessibilityHighContrastDarkAqua: ns(darkContrast ?? dark)
            case .accessibilityHighContrastAqua: ns(lightContrast ?? light)
            default: ns(light)
            }
        })
    }
}

/// Light print, dark print, or whichever the Mac is using. Set on the whole app, so every window, sheet and the menu bar
/// panel follow it; the full-screen alarm is always the light print.
enum Look: String, CaseIterable, Identifiable {
    case system, light, dark
    var id: Self { self }
    var title: String {
        switch self { case .system: "System"; case .light: "Light"; case .dark: "Dark" }
    }
    static let key = "look"
    @MainActor static func apply(_ look: Look) {
        NSApp.appearance = switch look {
        case .system: nil
        case .light: NSAppearance(named: .aqua)
        case .dark: NSAppearance(named: .darkAqua)
        }
    }
    @MainActor static func applySaved() { apply(Look(rawValue: UserDefaults.standard.string(forKey: key) ?? "") ?? .system) }
}

/// What a mark says: ink for the ordinary and for what wants a look, slate for what's quiet or fine, rust for an alarm.
/// Shape and words carry the meaning too, so nothing depends on colour alone.
enum Tone: Equatable {
    case ink, calm, alarm

    /// The block a mark is cut from.
    var face: Color {
        switch self { case .ink: Palette.ink; case .calm: Palette.slate; case .alarm: Palette.rust }
    }
    /// A glyph cut out of that block.
    var glyph: Color {
        switch self { case .calm: Palette.ink; default: Palette.paper }
    }
    /// Type and line marks in this tone, on paper.
    var text: Color {
        switch self { case .ink: Palette.ink; case .calm: Palette.slateInk; case .alarm: Palette.rust }
    }
}

extension Font {
    /// The heavy sans of the masthead: headlines and big numbers.
    static func display(_ size: CGFloat, _ weight: Font.Weight = .heavy) -> Font { .system(size: size, weight: weight) }
}

extension View {
    /// The second block, pressed a little off register behind type or a mark. It slides out from under as it appears.
    func offRegister(_ distance: CGFloat = Palette.off, _ color: Color = Palette.slate) -> some View {
        modifier(OffRegister(distance: distance, color: color))
    }

    /// Paper inside a 2-point ink rule, with the slate block cut a little off register behind it. Rust for an alarm.
    /// `pressed` pushes the paper down into register, as when something is dragged over it.
    func panel(_ tone: Tone = .ink, seed: UInt64 = 5, pressed: Bool = false) -> some View {
        modifier(Panel(tone: tone, seed: seed, pressed: pressed))
    }

    /// Comes up onto the page a moment after what's `order` places before it. Just there, with Reduce Motion.
    func printIn(_ order: Int = 0) -> some View { modifier(PrintIn(order: order)) }

    /// A window or sheet printed on paper: grain behind, ink type, slate for what's secondary, controls in ink.
    func printed() -> some View {
        foregroundStyle(Palette.ink, Palette.slateInk, Palette.slateInk)
            .tint(Palette.control)
            .background { PaperBackground() }
    }
}

// MARK: - Motion

/// How things move: quick, settling, never in the way. Every one of these is still under Reduce Motion.
enum Motion {
    static let settle = Animation.spring(duration: 0.45, bounce: 0.35)
    static func printIn(_ order: Int) -> Animation { .easeOut(duration: 0.4).delay(min(Double(order) * 0.06, 0.42)) }
}

private struct OffRegister: ViewModifier {
    let distance: CGFloat
    let color: Color
    @State private var out = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func body(content: Content) -> some View {
        let d = out || reduceMotion ? distance : 0
        content
            .shadow(color: color, radius: 0, x: d, y: d)
            .onAppear { if !reduceMotion { withAnimation(Motion.settle.delay(0.18)) { out = true } } }
    }
}

private struct Panel: ViewModifier {
    let tone: Tone
    let seed: UInt64
    let pressed: Bool
    @State private var out = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func body(content: Content) -> some View {
        let edge = tone == .alarm ? Palette.rust : Palette.ink
        let d: CGFloat = pressed ? 0 : out || reduceMotion ? 4 : 0
        content
            .offset(x: pressed ? 2 : 0, y: pressed ? 2 : 0)
            .background(Palette.paper, in: RoundedRectangle(cornerRadius: 4).offset(x: pressed ? 2 : 0, y: pressed ? 2 : 0))
            .overlay { RoundedRectangle(cornerRadius: 4).strokeBorder(edge, lineWidth: 2).offset(x: pressed ? 2 : 0, y: pressed ? 2 : 0) }
            .background { Cut(seed: seed, corner: 4).fill(tone == .alarm ? Palette.rust : Palette.slate).offset(x: d, y: d) }
            .animation(reduceMotion ? nil : .snappy(duration: 0.2), value: pressed)
            .onAppear { if !reduceMotion { withAnimation(Motion.settle.delay(0.1)) { out = true } } }
    }
}

private struct PrintIn: ViewModifier {
    let order: Int
    @State private var shown = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func body(content: Content) -> some View {
        let on = shown || reduceMotion
        content
            .opacity(on ? 1 : 0)
            .offset(y: on ? 0 : 10)
            .onAppear { if !reduceMotion { withAnimation(Motion.printIn(order)) { shown = true } } }
    }
}

extension Severity {
    var color: Color {
        switch self {
        case .critical, .high: Palette.rust
        case .medium: Palette.ink
        case .low: Palette.slateInk
        }
    }
    var tone: Tone {
        switch self {
        case .critical, .high: .alarm
        case .medium: .ink
        case .low: .calm
        }
    }
    /// Shape differs by level so severity never depends on colour alone.
    var symbol: String {
        switch self {
        case .critical: "xmark.octagon.fill"
        case .high: "exclamationmark.triangle.fill"
        case .medium: "exclamationmark"
        case .low: "info"
        }
    }
}

// MARK: - Paper, and how blocks are cut

/// Seeded noise, so every cut and every sheet of paper comes out the same on every launch.
struct Seeded {
    private var s: UInt64
    init(_ seed: UInt64) { s = seed &+ 0x9E37_79B9_7F4A_7C15 }
    /// In 0..<1.
    mutating func unit() -> Double {
        s = s &+ 0x9E37_79B9_7F4A_7C15
        var z = s
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return Double((z ^ (z >> 31)) >> 11) / Double(1 << 53)
    }
    /// In -1..<1.
    mutating func signed() -> CGFloat { CGFloat(unit() * 2 - 1) }
}

/// A stable seed for a name. `hashValue` changes every launch, which would recut every block.
func seed(_ s: String) -> UInt64 { s.unicodeScalars.reduce(5381) { $0 &* 33 &+ UInt64($1.value) } }

/// Paper grain, made once: sparse specks of ink, the way the threat map makes it.
enum Grain {
    static let light = make(red: 27, green: 27, blue: 31, strength: 1)
    static let dark = make(red: 237, green: 234, blue: 226, strength: 0.5)

    private static func make(red: Double, green: Double, blue: Double, strength: Double) -> CGImage? {
        let n = 180
        var px = [UInt8](repeating: 0, count: n * n * 4)
        var g = Seeded(7)
        for i in stride(from: 0, to: px.count, by: 4) {
            let r = g.unit()
            let a = (r < 0.5 ? r * 22 : r > 0.995 ? 60 : 0) * strength, k = a / 255
            px[i] = UInt8(red * k); px[i + 1] = UInt8(green * k); px[i + 2] = UInt8(blue * k); px[i + 3] = UInt8(a)
        }
        return px.withUnsafeMutableBytes { buf in
            CGContext(data: buf.baseAddress, width: n, height: n, bitsPerComponent: 8, bytesPerRow: n * 4,
                      space: CGColorSpace(name: CGColorSpace.sRGB)!, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)?.makeImage()
        }
    }
}

/// The sheet everything is printed on.
struct PaperBackground: View {
    @Environment(\.colorScheme) private var scheme
    var body: some View {
        Palette.paper
            .overlay {
                if let grain = scheme == .dark ? Grain.dark : Grain.light {
                    Image(decorative: grain, scale: 1).resizable(resizingMode: .tile)
                }
            }
            .ignoresSafeArea()
            .accessibilityHidden(true)
    }
}

/// A block cut by hand: its edges wander up to `depth` points off true, the same way every time for a given seed.
struct Cut: Shape {
    var seed: UInt64 = 1
    var depth: CGFloat = 0.8
    var corner: CGFloat = 3

    func path(in r: CGRect) -> Path {
        var g = Seeded(seed)
        var p = Path()
        let c = min(corner, r.width / 2, r.height / 2)
        let edges: [(CGPoint, CGPoint, CGVector)] = [
            (CGPoint(x: r.minX + c, y: r.minY), CGPoint(x: r.maxX - c, y: r.minY), CGVector(dx: 0, dy: 1)),
            (CGPoint(x: r.maxX, y: r.minY + c), CGPoint(x: r.maxX, y: r.maxY - c), CGVector(dx: -1, dy: 0)),
            (CGPoint(x: r.maxX - c, y: r.maxY), CGPoint(x: r.minX + c, y: r.maxY), CGVector(dx: 0, dy: -1)),
            (CGPoint(x: r.minX, y: r.maxY - c), CGPoint(x: r.minX, y: r.minY + c), CGVector(dx: 1, dy: 0)),
        ]
        for (n, (a, b, normal)) in edges.enumerated() {
            let count = max(1, Int(hypot(b.x - a.x, b.y - a.y) / 8))
            for k in 0...count {
                let t = CGFloat(k) / CGFloat(count), w = k == 0 || k == count ? 0 : g.signed() * depth
                let pt = CGPoint(x: a.x + (b.x - a.x) * t + normal.dx * w, y: a.y + (b.y - a.y) * t + normal.dy * w)
                if n == 0 && k == 0 { p.move(to: pt) } else { p.addLine(to: pt) }
            }
        }
        p.closeSubpath()
        return p
    }
}

/// A round block cut by hand.
struct CutCircle: Shape {
    var seed: UInt64 = 1
    var depth: CGFloat = 1.2

    func path(in r: CGRect) -> Path {
        var g = Seeded(seed)
        let n = 56, rad = min(r.width, r.height) / 2 - depth
        return Path { p in
            for k in 0..<n {
                let a = Double(k) / Double(n) * 2 * .pi, d = rad + g.signed() * depth
                let pt = CGPoint(x: r.midX + cos(a) * d, y: r.midY + sin(a) * d)
                if k == 0 { p.move(to: pt) } else { p.addLine(to: pt) }
            }
            p.closeSubpath()
        }
    }
}

// MARK: - Buttons

/// The threat map's buttons. `inked`: a solid ink block on its slate shadow, which presses down into it. `outlined`: ink rule on
/// paper. `alarm`: the inked button in rust, for ending something.
struct PrintButtonStyle: ButtonStyle {
    enum Kind { case inked, outlined, alarm }
    let kind: Kind
    func makeBody(configuration: Configuration) -> some View { PrintButton(configuration: configuration, kind: kind) }
}

extension ButtonStyle where Self == PrintButtonStyle {
    static var inked: Self { .init(kind: .inked) }
    static var outlined: Self { .init(kind: .outlined) }
    static var alarm: Self { .init(kind: .alarm) }
}

private struct PrintButton: View {
    let configuration: ButtonStyleConfiguration
    let kind: PrintButtonStyle.Kind
    @Environment(\.isEnabled) private var enabled
    @Environment(\.controlSize) private var controlSize
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var hover = false

    var body: some View {
        let solid = kind != .outlined, pressed = configuration.isPressed
        let shift: CGFloat = !solid || !enabled ? 0 : pressed ? Palette.off : hover ? 1 : 0
        let (h, v, font): (CGFloat, CGFloat, Font) = switch controlSize {
        case .mini, .small: (9, 3, .callout.weight(.semibold))
        case .large: (16, 7, .body.weight(.semibold))
        case .extraLarge: (22, 11, .title3.weight(.semibold))
        default: (12, 4, .body.weight(.semibold))
        }
        configuration.label
            .font(font)
            .foregroundStyle(solid ? Palette.paper : Palette.ink)
            .padding(.horizontal, h).padding(.vertical, v)
            .background {
                RoundedRectangle(cornerRadius: 3)
                    .fill(solid ? (kind == .alarm ? Palette.rust : Palette.ink) : pressed || hover ? Palette.paperDeep : Palette.paper)
            }
            .overlay { if !solid { RoundedRectangle(cornerRadius: 3).strokeBorder(Palette.ink, lineWidth: 2) } }
            .background {
                if solid && enabled {
                    Cut(seed: 3, depth: 0.5, corner: 3).fill(Palette.slate).offset(x: Palette.off - shift, y: Palette.off - shift)
                }
            }
            .offset(x: shift, y: shift)
            .opacity(enabled ? 1 : 0.45)
            .contentShape(Rectangle())
            .onHover { hover = $0 }
            .animation(reduceMotion ? nil : .easeOut(duration: 0.08), value: shift)
    }
}

// MARK: - Building blocks

/// A mark cut from one block, with the slate block off register behind it: sidebar, rows, tiles.
struct IconTile: View {
    let symbol: String
    var tone: Tone = .ink
    var size: CGFloat = 28

    var body: some View {
        // A circle inside a square block reads as clutter, so ".circle.fill" variants lose the circle.
        let name = symbol.hasSuffix(".circle.fill") ? String(symbol.dropLast(12)) : symbol
        let s = seed(name), corner = size * 0.12
        ZStack {
            if tone != .calm {
                Cut(seed: s, depth: 0.6, corner: corner).fill(Palette.slate).offset(x: size * 0.08, y: size * 0.08)
            }
            Cut(seed: s &+ 1, depth: 0.6, corner: corner).fill(tone.face)
            Image(systemName: name)
                .font(.system(size: size * 0.46, weight: .semibold))
                .foregroundStyle(tone.glyph)
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}

struct SeverityMark: View {
    let severity: Severity
    var body: some View {
        IconTile(symbol: severity.symbol, tone: severity.tone, size: 30)
            .accessibilityElement()
            .accessibilityLabel("\(severity.label) severity")
    }
}

/// A word pressed onto the page at a slight angle, the way a proof gets marked: "Armed", "Tripped", "Caught here".
struct Stamp: View {
    let text: String
    var tone: Tone = .ink

    init(_ text: String, tone: Tone = .ink) { self.text = text; self.tone = tone }

    var body: some View { Face(text: text, tone: tone).id(text) }     // a new word is stamped afresh

    private struct Face: View {
        let text: String
        let tone: Tone
        @State private var down = false
        @Environment(\.accessibilityReduceMotion) private var reduceMotion

        var body: some View {
            let on = down || reduceMotion
            Text(text)
                .font(.caption.weight(.heavy))
                .foregroundStyle(tone.text)
                .padding(.horizontal, 7).padding(.vertical, 2)
                .background(Palette.paper, in: RoundedRectangle(cornerRadius: 3))
                .overlay { RoundedRectangle(cornerRadius: 3).strokeBorder(tone.text, lineWidth: 2) }
                .scaleEffect(on ? 1 : 1.5)
                .opacity(on ? 1 : 0)
                .rotationEffect(.degrees(on ? -3 : -10))
                .fixedSize()
                .onAppear { if !reduceMotion { withAnimation(.spring(duration: 0.35, bounce: 0.4).delay(0.2)) { down = true } } }
        }
    }
}

/// A panel: paper inside an ink rule, the slate block behind.
struct Card<Content: View>: View {
    var tone: Tone = .ink
    var padding: CGFloat = 18
    @ViewBuilder var content: Content

    var body: some View {
        content
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .panel(tone)
    }
}

/// A page: its headline with the slate block behind, then what's on it.
struct Page<Content: View>: View {
    let title: String
    var subtitle: String? = nil
    @ViewBuilder var content: Content

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                VStack(alignment: .leading, spacing: 6) {
                    Text(title).font(.display(30)).tracking(-0.6).offRegister(2)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityAddTraits(.isHeader)
                    if let subtitle {
                        Text(subtitle).font(.title3).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                }
                .padding(.bottom, 8)
                .printIn(0)
                content.printIn(1)
            }
            .frame(maxWidth: 860, alignment: .leading)
            .padding(.horizontal, 36)
            .padding(.top, 46)          // clear of the window controls; there is no title bar
            .padding(.bottom, 28)
            .frame(maxWidth: .infinity)
        }
    }
}

/// A row: its mark, what it is, its state, and an optional action.
struct LedgerRow<Trailing: View>: View {
    let symbol: String
    let tone: Tone
    let title: String
    let value: String
    @ViewBuilder var trailing: Trailing

    var body: some View {
        HStack(alignment: .center, spacing: 14) {
            IconTile(symbol: symbol, tone: tone, size: 28)
            VStack(alignment: .leading, spacing: 3) {
                Text(title).font(.headline)
                if !value.isEmpty {
                    Text(value).foregroundStyle(.secondary).monospacedDigit().fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer(minLength: 12)
            trailing
        }
        .padding(.vertical, 11)
    }
}

extension LedgerRow where Trailing == EmptyView {
    init(symbol: String, tone: Tone, title: String, value: String) {
        self.init(symbol: symbol, tone: tone, title: title, value: value) { EmptyView() }
    }
}

/// Rows set like the threat map's tables: a 2-point ink rule on top, hairlines between.
struct Ledger<Content: View>: View {
    @ViewBuilder var content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Group(subviews: content) { rows in
                ForEach(rows.indices, id: \.self) { i in
                    if i != rows.startIndex { Rectangle().fill(Palette.rule).frame(height: 1) }
                    rows[i].printIn(2 + i)
                }
            }
        }
        .padding(.top, 2)
        .frame(maxWidth: .infinity, alignment: .leading)
        .overlay(alignment: .top) { Rectangle().fill(Palette.ink).frame(height: 2) }
    }
}

/// What doesn't fit in a list's first rows: a "+N more" link that opens them as plain one-line rows, built only as they
/// scroll into view. No marks or panels, however many there are.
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
            Text(text).font(.display(19, .bold)).tracking(-0.2).accessibilityAddTraits(.isHeader)
            if let detail { Text(detail).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true) }
        }
        .padding(.top, 12)
    }
}

/// A big number under an ink rule, its slate block off register: the overview's and scan page's figures.
struct StatTile<Accessory: View>: View {
    let symbol: String
    let tone: Tone
    let value: String
    let title: String
    var detail: String = ""
    @ViewBuilder var accessory: Accessory
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .center, spacing: 7) {
                Image(systemName: symbol).font(.system(size: 13, weight: .semibold)).foregroundStyle(tone.text).accessibilityHidden(true)
                Text(title).font(.headline)
                Spacer(minLength: 6)
                accessory
            }
            .frame(minHeight: 24)
            Text(value)
                .font(.display(28)).tracking(-0.8)
                .monospacedDigit()
                .contentTransition(.numericText())
                .lineLimit(1).minimumScaleFactor(0.6)
                .offRegister(2, tone == .alarm ? Palette.rust : Palette.slate)
                .animation(reduceMotion ? nil : .snappy, value: value)
            if !detail.isEmpty {
                Text(detail).font(.callout).foregroundStyle(.secondary).lineLimit(3).fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(.top, 10)
        .padding(.bottom, 6)
        .frame(maxWidth: .infinity, minHeight: 128, alignment: .topLeading)
        .overlay(alignment: .top) { Rectangle().fill(Palette.ink).frame(height: 2) }
    }
}

extension StatTile where Accessory == EmptyView {
    init(symbol: String, tone: Tone, value: String, title: String, detail: String = "") {
        self.init(symbol: symbol, tone: tone, value: value, title: title, detail: detail) { EmptyView() }
    }
}

/// A round seal cut from one block, the second block off register behind it, and a ring of gouges that turns while
/// something runs: the overview's status and the scan button.
struct Seal<Label: View>: View {
    let tone: Tone
    var size: CGFloat = 132
    var turning = false
    var fast = false
    @ViewBuilder var label: Label
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        TimelineView(.animation(minimumInterval: 1 / 30, paused: reduceMotion || !turning)) { t in
            let turn = turning && !reduceMotion ? t.date.timeIntervalSinceReferenceDate.truncatingRemainder(dividingBy: 360) * (fast ? 90 : 24) : 0
            ZStack {
                CutCircle(seed: 11, depth: size * 0.008).fill(tone == .calm ? Palette.ink : Palette.slate)
                    .offset(x: size * 0.035, y: size * 0.035)
                CutCircle(seed: 12, depth: size * 0.008).fill(tone.face)
                Circle().inset(by: size * 0.075)
                    .stroke(tone.glyph.opacity(0.5), style: StrokeStyle(lineWidth: max(1.5, size * 0.014), lineCap: .round,
                                                                         dash: [size * 0.03, size * 0.055]))
                    .rotationEffect(.degrees(turn))
                label.foregroundStyle(tone.glyph)
            }
            .animation(reduceMotion ? nil : .smooth(duration: 0.4), value: tone)
        }
        .frame(width: size, height: size)
    }
}

/// An ink arc on a ruled track, the score in the middle.
struct ScoreRing: View {
    let value: Int
    let total: Int
    var size: CGFloat = 92
    @State private var drawn = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        let f = total == 0 ? 0 : Double(value) / Double(total)
        ZStack {
            Circle().stroke(Palette.rule, lineWidth: size * 0.11)
            Circle()
                .trim(from: 0, to: drawn || reduceMotion ? f : 0)                // drawn round on arrival
                .stroke(Palette.ink, style: StrokeStyle(lineWidth: size * 0.11, lineCap: .butt))
                .rotationEffect(.degrees(-90))
            VStack(spacing: 0) {
                Text("\(value)").font(.display(size * 0.3)).contentTransition(.numericText())
                Text("of \(total)").font(.caption).foregroundStyle(.secondary)
            }
        }
        .frame(width: size, height: size)
        .animation(reduceMotion ? nil : .spring(duration: 0.8), value: value)
        .onAppear { if !reduceMotion { withAnimation(.easeOut(duration: 0.9).delay(0.25)) { drawn = true } } }
    }
}

// MARK: - The tripwire

/// The overview's signature: an ink wire strung between two stakes with the real decoys hanging from it as bait.
/// When something takes the bait, the wire is drawn snapped, in rust.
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
            SnappedWire(trips: shown, more: more, rest: baits.filter { b in !trips.contains { $0.label == b.label } })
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
            let wire = mode == .armed ? Palette.ink : Palette.slateInk

            ZStack {
                Posts(a: a, b: b)
                Wire()
                    .stroke(wire, style: StrokeStyle(lineWidth: 2, lineCap: .round, dash: mode == .packed ? [4, 6] : []))
                if live {
                    Wire()
                        .trim(from: max(0, glint - 0.06), to: min(1, max(0, glint)))
                        .stroke(Palette.slate, style: StrokeStyle(lineWidth: 3, lineCap: .round))
                }

                ForEach(Array(baits.enumerated()), id: \.offset) { i, bait in
                    let at = Self.point(ts[i], a, c, b)
                    Path { p in p.move(to: at); p.addLine(to: CGPoint(x: at.x, y: at.y + 18)) }
                        .stroke(wire, lineWidth: 1)
                    IconTile(symbol: bait.symbol, tone: mode == .packed ? .calm : .ink, size: 32)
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

/// The two stakes the wire is strung between, cut from ink.
private struct Posts: View {
    let a: CGPoint, b: CGPoint
    var body: some View {
        ForEach([a, b], id: \.x) { s in
            Cut(seed: UInt64(s.x), depth: 0.5, corner: 1).fill(Palette.ink)
                .frame(width: 5, height: 40)
                .position(x: s.x, y: s.y + 4)
        }
    }
}

/// The wire pulls taut under the first bait that tripped, snaps, and everything drops.
/// What tripped lands in the order it tripped, in rust; everything untouched slides up behind it into a counted pile.
/// Click the first bait to see it again.
private struct SnappedWire: View {
    let trips: [TripwireView.Bait]
    let more: [TripwireView.Bait]       // tripped too, but past the cap: one "+N" chip
    let rest: [TripwireView.Bait]

    @State private var start = Date()
    @State private var settled = false
    @State private var showPile = false
    @State private var showMore = false

    /// What lands on the ground in front of the pile: the tripped baits, then the chip for the rest.
    private var row: [TripwireView.Bait] { more.isEmpty ? trips : trips + [.init(label: "+\(more.count)", symbol: "plus")] }
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private let snapAt = 0.55, fall = 0.6, ground: CGFloat = 110, size: CGFloat = 32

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
                    .stroke(Palette.ink, style: StrokeStyle(lineWidth: 2, lineCap: .round))
            } else {
                Path { q in
                    q.move(to: a); q.addQuadCurve(to: leftEnd, control: leftCtl)
                    q.move(to: b); q.addQuadCurve(to: rightEnd, control: rightCtl)
                }
                .stroke(Palette.rust, style: StrokeStyle(lineWidth: 2.2, lineCap: .round))
                if u < 0.45 { Spark(at: p, progress: u / 0.45) }
            }

            // Strings for whatever still hangs
            Path { q in
                for i in order.indices where place(i).hanging {
                    let at = place(i)
                    q.move(to: CGPoint(x: at.x, y: at.y - 36)); q.addLine(to: CGPoint(x: at.x, y: at.y - size / 2))
                }
            }
            .stroke(Palette.ink, lineWidth: 1)

            // The pile first, so what tripped lands in front of it
            ForEach(Array(rest.prefix(5).enumerated()).reversed(), id: \.offset) { j, bait in
                let at = place(row.count + j)
                IconTile(symbol: bait.symbol, tone: .calm, size: size)
                    .rotationEffect(.degrees(at.angle))
                    .position(x: at.x, y: at.y)
            }
            if !rest.isEmpty {
                let front = place(row.count)
                Count(n: rest.count, tint: Palette.slateInk)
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
                    .font(.system(size: 13, weight: .heavy)).monospacedDigit()
                    .foregroundStyle(Palette.paper)
                    .frame(minWidth: size, minHeight: size)
                    .padding(.horizontal, 4)
                    .background { Cut(seed: 21, depth: 0.6, corner: 4).fill(Palette.rust) }
                    .position(x: at.x, y: at.y)
                    .onHover { showMore = $0 }
                    .popover(isPresented: $showMore, arrowEdge: .bottom) { moreList }
                    .accessibilityElement()
                    .accessibilityLabel("\(more.count) more tripped: " + more.map(\.label).joined(separator: ", "))
            }

            ForEach(Array(trips.enumerated()).reversed(), id: \.offset) { i, bait in
                let at = place(i)
                ZStack {
                    IconTile(symbol: bait.symbol, tone: .ink, size: size)
                    IconTile(symbol: bait.symbol, tone: .alarm, size: size).opacity(at.red)
                }
                .rotationEffect(.degrees(at.angle))
                .overlay(alignment: .topTrailing) { if bait.hits > 1 { Count(n: bait.hits, tint: Palette.rust).offset(x: 8, y: -8) } }
                .position(x: at.x, y: at.y)
                .onTapGesture { if i == 0 { start = .now } }
                .help(bait.label + (bait.date.map { ", tripped \($0.relative)" } ?? "") + (bait.hits > 1 ? ", \(bait.hits) times" : ""))
                .accessibilityElement()
                .accessibilityLabel("\(bait.label), tripped" + (bait.hits > 1 ? " \(bait.hits) times" : ""))
            }
        }
    }

    /// Plain rows, built only as they scroll into view: no marks or panels, however many there are.
    private var moreList: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 6) {
                ForEach(more, id: \.label) { bait in
                    HStack(spacing: 8) {
                        Image(systemName: bait.symbol).foregroundStyle(Palette.rust).frame(width: 16)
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
                    IconTile(symbol: bait.symbol, tone: .calm, size: 20)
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

/// Where the wire breaks: a rust ring and ten cuts flying out.
private struct Spark: View {
    let at: CGPoint
    let progress: Double
    var body: some View {
        let e = 1 - (1 - progress) * (1 - progress)
        ZStack {
            Circle().stroke(Palette.rust.opacity(1 - e), lineWidth: 2).frame(width: 8 + 70 * e, height: 8 + 70 * e)
            Path { q in
                for k in 0..<10 {
                    let angle = Double(k) * .pi / 5 + 0.3
                    let r0 = 4 + 30 * e, r1 = r0 + 12 * (1 - e)
                    q.move(to: CGPoint(x: cos(angle) * r0, y: sin(angle) * r0))
                    q.addLine(to: CGPoint(x: cos(angle) * r1, y: sin(angle) * r1))
                }
            }
            .stroke(Palette.rust, style: StrokeStyle(lineWidth: 2, lineCap: .butt))
            .offset(x: 40, y: 40)
            .frame(width: 80, height: 80)
            .opacity(1 - progress)
        }
        .position(at)
        .allowsHitTesting(false)
    }
}

/// A tiny count in a mark's corner.
private struct Count: View {
    let n: Int
    let tint: Color
    var body: some View {
        Text("\(n)")
            .font(.system(size: 10, weight: .heavy).monospacedDigit())
            .foregroundStyle(Palette.paper)
            .padding(.horizontal, 4)
            .frame(minWidth: 17, minHeight: 17)
            .background { RoundedRectangle(cornerRadius: 3).fill(tint) }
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
