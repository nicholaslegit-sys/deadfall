import SwiftUI
import UserNotifications

/// The first-run window: the icon's trap, built a piece at a time as you set Deadfall up, and a checklist that ticks itself off as you set Deadfall up.
/// Opens on first launch (and after the installer); Help › Welcome to Deadfall brings it back.
struct WelcomeView: View {
    static var showing = false
    @Environment(AppModel.self) private var model
    @Environment(\.openWindow) private var openWindow
    @Environment(\.dismissWindow) private var dismissWindow
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var start = Date()
    @State private var shown = false
    @State private var arrived: [Date] = []         // when each piece of the trap went in: one per essential done
    @State private var notificationsAllowed = false

    struct Step: Identifiable {
        enum Kind { case essential, recommended, optional }
        let id: String, title: String, detail: String, kind: Kind, done: Bool
    }

    private var steps: [Step] {
        let p = model.protection, i = Integrations.shared, t = Telemetry.shared
        let helper = p.state == .on || p.state == .needsAccess
        let share: [Step] = t.available ? [.init(id: "share", title: "Share threat counts and crash reports",
                                                  detail: "Anonymous, and off unless you switch them on. Counts feed the public threat map.",
                                                  kind: .optional, done: t.shareCounts || t.sendCrashes)] : []
        return [
            .init(id: "protect", title: "Put the decoys out and start the helper",
                  detail: helper ? "Fake passwords, cookies and wallets are where stealers look."
                      : Protection.misplaced() ?? "Fake passwords, cookies and wallets go where stealers look. macOS asks for your password once.",
                  kind: .essential, done: helper),
            .init(id: "access", title: "Let the helper see who opens them",
                  detail: "Drag local.deadfall.daemon into Full Disk Access and switch it on. This page notices by itself.",
                  kind: .essential, done: p.state == .on),
            .init(id: "notify", title: "Allow notifications", detail: "So a catch reaches you while Deadfall is in the background.",
                  kind: .essential, done: notificationsAllowed),
            .init(id: "login", title: "Open Deadfall at login", detail: "Daily scans and mic, camera and keyboard alerts keep running after a restart.",
                  kind: .essential, done: model.openAtLogin),
            .init(id: "drill", title: "Run the fire drill", detail: "Harmless fake malware tries fourteen tricks, and you watch each one get caught.",
                  kind: .recommended, done: UserDefaults.standard.bool(forKey: "drillRan")),
            .init(id: "apps", title: "Send catches to Telegram, Obsidian or Shortcuts", detail: "A message on your phone, a note in your vault, or any shortcut you like.",
                  kind: .optional, done: i.telegramReady || i.obsidianFolder != nil || i.shortcutName != nil),
            .init(id: "intel", title: "Add a VirusTotal key", detail: "Free. Lets Deadfall ask dozens of engines about a file it isn't sure of.",
                  kind: .optional, done: Secrets.get("virustotal") != nil),
        ] + share
    }

    var body: some View {
        let steps = steps
        let essentials = steps.filter { $0.kind == .essential }
        let done = essentials.filter(\.done).count
        let allSet = done == essentials.count

        VStack(spacing: 0) {
            ZStack(alignment: .bottomLeading) {
                TrapScene(start: start, arrived: arrived, still: reduceMotion)
                VStack(alignment: .leading, spacing: 6) {
                    Text(allSet ? "The trap is set." : "Welcome to Deadfall")
                        .font(.display(34)).tracking(-0.8)
                        .offRegister(2, Palette.Fixed.paper)
                        .contentTransition(.opacity)
                        .accessibilityAddTraits(.isHeader)
                    Text(allSet ? "Anything that goes for the bait is stopped where it stands. You decide what happens next."
                                : "A few steps and the trap is set. Each one you finish adds a piece.")
                        .font(.callout.weight(.medium)).frame(maxWidth: 330, alignment: .leading)
                }
                .foregroundStyle(Palette.Fixed.ink)                 // ink on the slate sky, 5.4:1
                .padding(.horizontal, 30).padding(.bottom, 62)
                .opacity(shown ? 1 : 0)
                .animation(reduceMotion ? nil : .easeOut(duration: 0.8).delay(1.1), value: shown)
                .animation(reduceMotion ? nil : .easeInOut(duration: 0.5), value: allSet)
            }
            .frame(height: 290)
            .clipped()

            VStack(spacing: 0) {
                ForEach(Array(steps.enumerated()), id: \.element.id) { n, step in
                    if n > 0 { Rectangle().fill(Palette.rule).frame(height: 1) }
                    row(step, ready: step.id != "access" || steps[0].done)
                        .opacity(shown ? 1 : 0)
                        .offset(y: shown || reduceMotion ? 0 : 16)
                        .animation(reduceMotion ? nil : .spring(duration: 0.6, bounce: 0.25).delay(1.45 + Double(n) * 0.07), value: shown)
                }
            }
            .padding(.horizontal, 18).padding(.vertical, 4)
            .panel(seed: 71)
            .padding(.horizontal, 20).padding(.top, 20)

            HStack(spacing: 14) {
                HStack(spacing: 5) {
                    ForEach(0..<essentials.count, id: \.self) { k in
                        Rectangle().fill(k < done ? Palette.ink : Palette.rule).frame(width: 22, height: 6)
                            .animation(reduceMotion ? nil : .easeOut(duration: 0.3).delay(Double(k) * 0.05), value: done)
                    }
                }
                Text(allSet ? "All set." : "\(done) of \(essentials.count) essentials done").font(.callout).foregroundStyle(.secondary)
                Spacer()
                Text("Help › Welcome to Deadfall brings this back.").font(.caption).foregroundStyle(.tertiary)
                Button(allSet ? "Start using Deadfall" : "Finish later") {
                    openWindow(id: "main")
                    dismissWindow(id: "welcome")
                }
                .buttonStyle(.inked).controlSize(.large)
            }
            .padding(.horizontal, 24).padding(.vertical, 18)
        }
        .frame(width: 720)
        .ignoresSafeArea(edges: .top)               // the sky runs up under the window's buttons
        .printed()
        .onDisappear { Self.showing = false }
        .onAppear {
            Self.showing = true
            UserDefaults.standard.set(true, forKey: "welcomed")
            start = .now
            shown = true
            arrived = (0..<done).map { Date.now.addingTimeInterval(0.5 + Double($0) * 0.35) }     // what's done already, built in a run
        }
        .onChange(of: done) { _, n in
            if n < arrived.count { arrived.removeLast(arrived.count - n) }
            while arrived.count < n { arrived.append(max(.now, (arrived.last ?? .distantPast).addingTimeInterval(0.35))) }
        }
        .task {
            while !Task.isCancelled {
                notificationsAllowed = await UNUserNotificationCenter.current().notificationSettings().authorizationStatus == .authorized
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }

    private func row(_ s: Step, ready: Bool) -> some View {
        HStack(spacing: 14) {
            CheckMark(done: s.done)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 8) {
                    Text(s.title).font(.headline)
                    if s.kind != .essential {
                        Text(s.kind == .recommended ? "Recommended" : "Optional").font(.caption).foregroundStyle(.secondary)
                    }
                }
                Text(s.detail).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 12)
            if !s.done || s.id == "share" { action(s).disabled(!ready) }      // its switches stay, to switch back off
        }
        .padding(.vertical, 10)
    }

    @ViewBuilder private func action(_ s: Step) -> some View {
        let p = model.protection
        switch s.id {
        case "protect":
            if p.busy { ProgressView().controlSize(.small) }
            else { Button("Turn on") { Task { await p.turnOn() } }.buttonStyle(.inked).disabled(Protection.misplaced() != nil) }
        case "access": Button("Show me") { p.openFullDiskAccess() }.buttonStyle(.inked)
        case "notify":
            Button("Allow") {
                Task {
                    let c = UNUserNotificationCenter.current()
                    if await c.notificationSettings().authorizationStatus == .notDetermined {
                        _ = try? await c.requestAuthorization(options: [.alert, .sound])
                    } else {
                        NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings.extension?id=\(Bundle.main.bundleIdentifier ?? "")")!)
                    }
                }
            }
            .buttonStyle(.outlined)
        case "login": Button("Turn on") { Task { await model.setOpenAtLogin(true) } }.buttonStyle(.outlined)
        case "drill": Button("Open the drill") { model.selection = .drill; openWindow(id: "main") }.buttonStyle(.outlined)
        case "apps": SettingsLink { Text("Open Settings") }.buttonStyle(.outlined)
        case "share":
            let t = Telemetry.shared
            VStack(alignment: .trailing, spacing: 6) {
                Toggle("Threat counts", isOn: Binding(get: { t.shareCounts }, set: { t.shareCounts = $0 }))
                Toggle("Crash reports", isOn: Binding(get: { t.sendCrashes }, set: { t.sendCrashes = $0 }))
            }
            .toggleStyle(.switch).controlSize(.small)
        default: Button("Add a key") { model.selection = .database; openWindow(id: "main") }.buttonStyle(.outlined)
        }
    }
}

/// An empty ring that fills with ink, a tick cut out of it.
private struct CheckMark: View {
    let done: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    struct Tick: Shape {
        func path(in r: CGRect) -> Path {
            Path { p in
                p.move(to: CGPoint(x: r.width * 0.28, y: r.height * 0.52))
                p.addLine(to: CGPoint(x: r.width * 0.44, y: r.height * 0.68))
                p.addLine(to: CGPoint(x: r.width * 0.73, y: r.height * 0.35))
            }
        }
    }
    var body: some View {
        ZStack {
            Circle().strokeBorder(Palette.ink, lineWidth: 2)
            CutCircle(seed: 9, depth: 0.6).fill(Palette.ink).scaleEffect(done ? 1 : 0.2).opacity(done ? 1 : 0)
            Tick().trim(from: 0, to: done ? 1 : 0)
                .stroke(Palette.paper, style: StrokeStyle(lineWidth: 2.6, lineCap: .square, lineJoin: .miter))
        }
        .frame(width: 26, height: 26)
        .animation(reduceMotion ? nil : .spring(response: 0.45, dampingFraction: 0.7), value: done)
        .accessibilityLabel(done ? "Done" : "Not done yet")
    }
}

// MARK: - The scene

/// The icon's picture, printed in its two blocks: a slate sky gouged with paper and black ground, empty at first. Each
/// essential you finish adds a piece of the figure-four: the upright, then the trigger and prop, then the bait, and with
/// the last one the slab drops onto it and the bait sends out one ring.
private struct TrapScene: View {
    let start: Date
    let arrived: [Date]
    let still: Bool

    var body: some View {
        TimelineView(.animation(minimumInterval: 1 / 30, paused: still)) { tl in
            let t = still ? 30 : tl.date.timeIntervalSince(start)
            let parts = arrived.map { still ? 1 : Self.clamp(tl.date.timeIntervalSince($0) / 0.8) }
            let pulse = still || arrived.count < 4 ? -1 : tl.date.timeIntervalSince(arrived[3]) - 0.3      // as the slab lands
            Canvas { gc, size in Self.draw(&gc, size, t, parts, pulse) }
        }
        .accessibilityHidden(true)
    }

    static func rand(_ i: Int, _ s: Int) -> Double { let v = sin(Double(i) * 12.9898 + Double(s) * 78.233) * 43758.5453; return v - v.rounded(.down) }
    static func clamp(_ x: Double) -> Double { min(1, max(0, x)) }
    static func backOut(_ x: Double) -> Double { let c = 1.9, u = x - 1; return 1 + (c + 1) * u * u * u + c * u * u }
    static func bounce(_ x: Double) -> Double {
        let n = 7.5625, d = 2.75
        if x < 1 / d { return n * x * x }
        if x < 2 / d { let u = x - 1.5 / d; return n * u * u + 0.75 }
        if x < 2.5 / d { let u = x - 2.25 / d; return n * u * u + 0.9375 }
        let u = x - 2.625 / d; return n * u * u + 0.984375
    }

    /// One stroke of the gouge: thin at both ends, fuller in the middle.
    static func gouge(_ x: Double, _ y: Double, _ len: Double, _ thick: Double) -> Path {
        Path { p in
            p.move(to: CGPoint(x: x, y: y))
            p.addQuadCurve(to: CGPoint(x: x + len, y: y + thick * 0.3), control: CGPoint(x: x + len * 0.45, y: y - thick))
            p.addQuadCurve(to: CGPoint(x: x, y: y), control: CGPoint(x: x + len * 0.55, y: y + thick * 0.9))
        }
    }

    static func draw(_ gc: inout GraphicsContext, _ size: CGSize, _ t: Double, _ parts: [Double], _ pulse: Double) {
        func part(_ k: Int) -> Double { k < parts.count ? parts[k] : 0 }
        let paper = Palette.Fixed.paper, ink = Palette.Fixed.ink
        let w = size.width, h = size.height, ground = h * 0.86
        gc.fill(Path(CGRect(origin: .zero, size: size)), with: .color(Palette.Fixed.slate))

        // The sky, gouged in long strokes that drift very slowly.
        for k in 0..<16 {
            let len = 40 + rand(k, 1) * 170, span = w + len
            let x = (rand(k, 2) * span + t * (2 + rand(k, 3) * 3)).truncatingRemainder(dividingBy: span) - len
            let y = 14 + rand(k, 4) * ground * 0.62
            gc.fill(gouge(x, y, len, 1.4 + rand(k, 5) * 2.2), with: .color(paper))
        }

        // The ground, a little uneven, with the paper showing through where it was cut.
        var land = Path()
        land.move(to: CGPoint(x: 0, y: ground + 3))
        land.addCurve(to: CGPoint(x: w, y: ground - 2), control1: CGPoint(x: w * 0.3, y: ground - 4), control2: CGPoint(x: w * 0.7, y: ground + 4))
        land.addLine(to: CGPoint(x: w, y: h)); land.addLine(to: CGPoint(x: 0, y: h)); land.closeSubpath()
        gc.fill(land, with: .color(ink))
        for k in 0..<9 {
            gc.fill(gouge(rand(k, 31) * w, ground + 10 + rand(k, 32) * (h - ground - 16), 14 + rand(k, 33) * 46, 1.2 + rand(k, 34)), with: .color(paper))
        }

        // Where everything ends up: the slab tipped about 17°, right end up, on its figure-four.
        let pivot = CGPoint(x: w * 0.6, y: ground), L = w * 0.32, T = 38.0, D = 11.0, angle = -0.3
        func underside(_ f: Double) -> CGPoint { CGPoint(x: pivot.x + L * f * cos(angle), y: pivot.y + L * f * sin(angle)) }
        let under = underside(0.86), bar = ground - 15
        let bait = CGPoint(x: pivot.x + L * 0.64, y: bar - 7)
        let stick = StrokeStyle(lineWidth: 7, lineCap: .butt)

        if pulse >= 0 && pulse < 1.8 {
            let r = 14 + pulse * 170
            gc.stroke(Path(ellipseIn: CGRect(x: bait.x - r, y: bait.y - r * 0.55, width: 2 * r, height: 1.1 * r)),
                      with: .color(paper.opacity(1 - pulse / 1.8)), lineWidth: 3)
        }

        // 1. The upright grows out of the ground.
        if part(0) > 0 {
            let top = ground + 2 - (ground - under.y) * backOut(part(0))
            gc.stroke(Path { p in p.move(to: CGPoint(x: under.x, y: ground + 2)); p.addLine(to: CGPoint(x: under.x, y: top)) },
                      with: .color(paper), style: stick)
        }

        // 2. The trigger slides in against it, and the prop swings up off the trigger.
        if part(1) > 0 {
            let e = backOut(part(1)), dx = (1 - e) * 70
            var layer = gc
            layer.opacity = clamp(part(1) * 4)
            layer.stroke(Path { p in p.move(to: CGPoint(x: pivot.x + L * 0.5 + dx, y: bar)); p.addLine(to: CGPoint(x: under.x + 14 + dx, y: bar)) },
                         with: .color(paper), style: stick)
            let foot = CGPoint(x: pivot.x + L * 0.53, y: bar + 3), tip = underside(0.76)
            let a = atan2(tip.y - foot.y, tip.x - foot.x) * e, len = hypot(tip.x - foot.x, tip.y - foot.y)
            layer.stroke(Path { p in p.move(to: foot); p.addLine(to: CGPoint(x: foot.x + len * cos(a), y: foot.y + len * sin(a))) },
                         with: .color(paper), style: stick)
        }

        // 3. The bait drops onto the trigger.
        if part(2) > 0 {
            let y = bait.y - (1 - bounce(part(2))) * 80
            gc.fill(Path(ellipseIn: CGRect(x: bait.x - 11, y: y - 7, width: 22, height: 14)), with: .color(ink))
        }

        // 4. The slab drops onto the prop: an ink block with a paper top, chipped where the gouge went in.
        if part(3) > 0 {
            gc.drawLayer { s in
                s.opacity = clamp(part(3) * 6)
                s.translateBy(x: pivot.x, y: pivot.y - (1 - bounce(part(3))) * 170)
                s.rotate(by: .radians(angle))
                var front = Path()
                front.addLines([CGPoint(x: 0, y: 0), CGPoint(x: -3, y: -T * 0.5), CGPoint(x: 5, y: -T), CGPoint(x: L * 0.3, y: -T - 2),
                                CGPoint(x: L * 0.65, y: -T + 1), CGPoint(x: L - 4, y: -T), CGPoint(x: L + 3, y: -T * 0.45),
                                CGPoint(x: L - 2, y: 1), CGPoint(x: L * 0.6, y: 3), CGPoint(x: L * 0.25, y: 0)])
                front.closeSubpath()
                var top = Path()
                top.addLines([CGPoint(x: 5, y: -T), CGPoint(x: 15, y: -T - D), CGPoint(x: L * 0.4, y: -T - D - 3), CGPoint(x: L - 6, y: -T - D),
                              CGPoint(x: L + 4, y: -T - D * 0.35), CGPoint(x: L - 4, y: -T), CGPoint(x: L * 0.65, y: -T + 1), CGPoint(x: L * 0.3, y: -T - 2)])
                top.closeSubpath()
                s.fill(top, with: .color(paper))
                s.stroke(top, with: .color(ink), lineWidth: 2)
                s.fill(front, with: .color(ink))
                for k in 0..<26 {                                   // chips
                    let x = 8 + rand(k, 41) * (L - 16), y = -4 - rand(k, 42) * (T - 10)
                    let a = rand(k, 43) * .pi, len = 3 + rand(k, 44) * 7
                    let chip = gouge(0, 0, len, 1 + rand(k, 45) * 1.4).applying(CGAffineTransform(rotationAngle: a).concatenating(.init(translationX: x, y: y)))
                    s.fill(chip, with: .color(paper))
                }
            }
        }
    }
}
