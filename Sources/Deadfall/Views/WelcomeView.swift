import SwiftUI
import UserNotifications

/// The first-run window: a living trap at dusk, and a checklist that ticks itself off as you set Deadfall up.
/// Opens on first launch (and after the installer); Help › Welcome to Deadfall brings it back.
struct WelcomeView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openWindow) private var openWindow
    @Environment(\.dismissWindow) private var dismissWindow
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var start = Date()
    @State private var shown = false
    @State private var setAt: Date?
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
                  detail: helper ? "Fake passwords, cookies and wallets are where stealers look." : "Fake passwords, cookies and wallets go where stealers look. macOS asks for your password once.",
                  kind: .essential, done: helper),
            .init(id: "access", title: "Let the helper see who opens them",
                  detail: "Drag local.deadfall.daemon into Full Disk Access and switch it on. This page notices by itself.",
                  kind: .essential, done: p.state == .on),
            .init(id: "notify", title: "Allow notifications", detail: "So a catch reaches you while Deadfall is in the background.",
                  kind: .essential, done: notificationsAllowed),
            .init(id: "login", title: "Open Deadfall at login", detail: "Daily scans and mic, camera and keyboard alerts keep running after a restart.",
                  kind: .essential, done: model.openAtLogin),
            .init(id: "drill", title: "Run the fire drill", detail: "Harmless fake malware tries thirteen tricks, and you watch each one get caught.",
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
                TrapScene(start: start, setAt: setAt, still: reduceMotion)
                VStack(alignment: .leading, spacing: 6) {
                    Text(allSet ? "The trap is set." : "Welcome to Deadfall")
                        .font(.system(size: 34, weight: .semibold, design: .serif))
                        .contentTransition(.opacity)
                    Text(allSet ? "Anything that goes for the bait is stopped where it stands. You decide what happens next."
                                : "A few steps and the trap is set. Each one ticks itself off as you go.")
                        .font(.callout).foregroundStyle(.white.opacity(0.75)).frame(maxWidth: 330, alignment: .leading)
                }
                .padding(.horizontal, 30).padding(.bottom, 26)
                .opacity(shown ? 1 : 0)
                .animation(reduceMotion ? nil : .easeOut(duration: 0.8).delay(1.1), value: shown)
                .animation(.easeInOut(duration: 0.5), value: allSet)
            }
            .frame(height: 290)
            .clipped()

            VStack(spacing: 0) {
                ForEach(Array(steps.enumerated()), id: \.element.id) { n, step in
                    if n > 0 { Divider().opacity(0.5) }
                    row(step, ready: step.id != "access" || steps[0].done)
                        .opacity(shown ? 1 : 0)
                        .offset(y: shown || reduceMotion ? 0 : 16)
                        .animation(reduceMotion ? nil : .spring(duration: 0.6, bounce: 0.25).delay(1.45 + Double(n) * 0.07), value: shown)
                }
            }
            .padding(.horizontal, 18).padding(.vertical, 4)
            .glassEffect(.regular.tint(Color(red: 0.16, green: 0.26, blue: 0.20).opacity(0.5)), in: .rect(cornerRadius: 22))
            .padding(.horizontal, 20).padding(.top, 18)

            HStack(spacing: 14) {
                HStack(spacing: 5) {
                    ForEach(0..<essentials.count, id: \.self) { k in
                        Capsule().fill(k < done ? Palette.lichen : .white.opacity(0.16)).frame(width: 22, height: 6)
                            .animation(.spring(duration: 0.5, bounce: 0.4).delay(Double(k) * 0.05), value: done)
                    }
                }
                Text(allSet ? "All set." : "\(done) of \(essentials.count) essentials done").font(.callout).foregroundStyle(.secondary)
                Spacer()
                Text("Help › Welcome to Deadfall brings this back.").font(.caption).foregroundStyle(.tertiary)
                Button(allSet ? "Start using Deadfall" : "Finish later") {
                    openWindow(id: "main")
                    dismissWindow(id: "welcome")
                }
                .buttonStyle(.glassProminent).controlSize(.large).tint(allSet ? Palette.lichen.mix(with: .black, by: 0.35) : nil)
            }
            .padding(.horizontal, 24).padding(.vertical, 18)
        }
        .frame(width: 720)
        .ignoresSafeArea(edges: .top)               // the dusk runs up under the window's buttons
        .background(Color(red: 0.06, green: 0.10, blue: 0.08))
        .preferredColorScheme(.dark)
        .onAppear {
            UserDefaults.standard.set(true, forKey: "welcomed")
            start = .now
            shown = true
            if allSet { setAt = .distantPast }          // already set up: no celebration, just the calm scene
        }
        .onChange(of: allSet) { _, now in setAt = now ? .now : nil }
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
        .opacity(s.done ? 0.72 : 1)
        .animation(.easeOut(duration: 0.4), value: s.done)
    }

    @ViewBuilder private func action(_ s: Step) -> some View {
        let p = model.protection
        switch s.id {
        case "protect":
            if p.busy { ProgressView().controlSize(.small) }
            else { Button("Turn on") { Task { await p.turnOn() } }.buttonStyle(.glassProminent) }
        case "access": Button("Show me") { p.openFullDiskAccess() }.buttonStyle(.glassProminent)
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
            .buttonStyle(.glass)
        case "login": Button("Turn on") { Task { await model.setOpenAtLogin(true) } }.buttonStyle(.glass)
        case "drill": Button("Open the drill") { model.selection = .drill; openWindow(id: "main") }.buttonStyle(.glass)
        case "apps": SettingsLink { Text("Open Settings") }.buttonStyle(.glass)
        case "share":
            let t = Telemetry.shared
            VStack(alignment: .trailing, spacing: 6) {
                Toggle("Threat counts", isOn: Binding(get: { t.shareCounts }, set: { t.shareCounts = $0 }))
                Toggle("Crash reports", isOn: Binding(get: { t.sendCrashes }, set: { t.sendCrashes = $0 }))
            }
            .toggleStyle(.switch).controlSize(.small)
        default: Button("Add a key") { model.selection = .database; openWindow(id: "main") }.buttonStyle(.glass)
        }
    }
}

/// An empty ring that springs into a filled check.
private struct CheckMark: View {
    let done: Bool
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
            Circle().stroke(.white.opacity(done ? 0 : 0.28), lineWidth: 1.5)
            Circle().fill(Palette.lichen).scaleEffect(done ? 1 : 0.2).opacity(done ? 1 : 0)
            Tick().trim(from: 0, to: done ? 1 : 0)
                .stroke(Color(red: 0.04, green: 0.16, blue: 0.10), style: StrokeStyle(lineWidth: 2.6, lineCap: .round, lineJoin: .round))
        }
        .frame(width: 26, height: 26)
        .animation(.spring(response: 0.45, dampingFraction: 0.55), value: done)
        .accessibilityLabel(done ? "Done" : "Not done yet")
    }
}

// MARK: - The scene

/// Dusk in the woods: the slab from Deadfall's icon is lifted onto its stick as the window opens, the bait lights,
/// fireflies drift and the grass moves. When the essentials are done, the bait sends out one pulse.
private struct TrapScene: View {
    let start: Date
    let setAt: Date?
    let still: Bool

    var body: some View {
        TimelineView(.animation(minimumInterval: nil, paused: still)) { tl in
            let t = still ? 30 : tl.date.timeIntervalSince(start)
            let pulse = still ? -1 : setAt.map { tl.date.timeIntervalSince($0) } ?? -1
            Canvas { gc, size in Self.draw(&gc, size, t, pulse) }
        }
        .accessibilityHidden(true)
    }

    static func rgb(_ v: UInt32, _ a: Double = 1) -> Color {
        Color(red: Double(v >> 16 & 255) / 255, green: Double(v >> 8 & 255) / 255, blue: Double(v & 255) / 255).opacity(a)
    }
    static func rand(_ i: Int, _ s: Int) -> Double { let v = sin(Double(i) * 12.9898 + Double(s) * 78.233) * 43758.5453; return v - v.rounded(.down) }
    static func clamp(_ x: Double) -> Double { min(1, max(0, x)) }
    static func backOut(_ x: Double) -> Double { let c = 1.9, u = x - 1; return 1 + (c + 1) * u * u * u + c * u * u }

    static func draw(_ gc: inout GraphicsContext, _ size: CGSize, _ t: Double, _ pulse: Double) {
        let w = size.width, h = size.height, ground = h * 0.86
        let full = Path(CGRect(origin: .zero, size: size))
        gc.fill(full, with: .linearGradient(Gradient(colors: [rgb(0x5B866E), rgb(0x2A4436), rgb(0x152319)]),
                                            startPoint: .zero, endPoint: CGPoint(x: 0, y: h)))
        gc.fill(full, with: .radialGradient(Gradient(colors: [.white.opacity(0.2), .clear]), center: CGPoint(x: w * 0.62, y: -h * 0.15),
                                            startRadius: 0, endRadius: w * 0.55))
        gc.opacity = clamp(t / 0.7)

        // Two rows of pines, the far one paler.
        for (row, (color, scale, count)) in [(rgb(0x3A5C49, 0.55), 0.7, 16), (rgb(0x1A2C22), 1.0, 11)].enumerated() {
            for k in 0..<count {
                let x = (Double(k) + rand(k, row + 3) * 0.8) * w / Double(count - 1) - 20
                let ht = (60 + rand(k, row + 7) * 70) * scale, wd = ht * 0.42
                var pine = Path()
                for tier in 0..<3 {
                    let top = ground - ht + Double(tier) * ht * 0.24, bw = wd * (0.55 + Double(tier) * 0.22)
                    pine.move(to: CGPoint(x: x, y: top))
                    pine.addLine(to: CGPoint(x: x + bw / 2, y: top + ht * 0.42))
                    pine.addLine(to: CGPoint(x: x - bw / 2, y: top + ht * 0.42))
                    pine.closeSubpath()
                }
                pine.addRect(CGRect(x: x - 3, y: ground - ht * 0.1, width: 6, height: ht * 0.1 + 4))
                gc.fill(pine, with: .color(color))
            }
        }

        // The ground.
        var land = Path()
        land.move(to: CGPoint(x: 0, y: ground + 4))
        land.addCurve(to: CGPoint(x: w, y: ground - 2), control1: CGPoint(x: w * 0.3, y: ground - 6), control2: CGPoint(x: w * 0.7, y: ground + 6))
        land.addLine(to: CGPoint(x: w, y: h)); land.addLine(to: CGPoint(x: 0, y: h)); land.closeSubpath()
        gc.fill(land, with: .color(rgb(0x0F1A13)))

        // The trap: lifted onto its stick as the window opens.
        let pivot = CGPoint(x: w * 0.55, y: ground), L = w * 0.33, T = 54.0, D = 17.0
        let lift = backOut(clamp((t - 0.45) / 1.0))
        let angle = -0.29 * lift                                    // about 16°, right end up
        let under = CGPoint(x: pivot.x + L * 0.9 * cos(angle), y: pivot.y + L * 0.9 * sin(angle))
        let bait = CGPoint(x: pivot.x + L * 0.55, y: ground - 10)
        let breathe = 0.85 + 0.15 * sin(t * 2.1)
        let baitIn = backOut(clamp((t - 1.3) / 0.5))

        gc.drawLayer { l in
            l.addFilter(.blur(radius: 9))
            l.fill(Path(ellipseIn: CGRect(x: pivot.x - 10, y: ground - 6, width: L + 30, height: 14)), with: .color(.black.opacity(0.5)))
        }
        if baitIn > 0 {
            let r = 78 * breathe * baitIn
            gc.fill(Path(ellipseIn: CGRect(x: bait.x - r, y: bait.y - r, width: 2 * r, height: 2 * r)),
                    with: .radialGradient(Gradient(colors: [rgb(0xFF7A3D, 0.5), rgb(0xFF7A3D, 0)]), center: bait, startRadius: 0, endRadius: r))
        }
        if pulse >= 0 && pulse < 1.8 {
            let r = 14 + pulse * 170
            gc.stroke(Path(ellipseIn: CGRect(x: bait.x - r, y: bait.y - r * 0.55, width: 2 * r, height: 1.1 * r)),
                      with: .color(rgb(0xFFB070, 0.55 * (1 - pulse / 1.8))), lineWidth: 2.5)
        }

        // The stick, once the slab is up.
        let stickIn = clamp((lift - 0.55) / 0.3)
        if stickIn > 0 {
            let top = under.y + 2, rect = CGRect(x: under.x - 5, y: top, width: 10, height: ground + 3 - top)
            gc.opacity = clamp(t / 0.7) * stickIn
            gc.fill(Path(roundedRect: rect, cornerRadius: 4),
                    with: .linearGradient(Gradient(colors: [rgb(0x2E1D0E), rgb(0x9A774C), rgb(0x23160A)]),
                                          startPoint: CGPoint(x: rect.minX, y: 0), endPoint: CGPoint(x: rect.maxX, y: 0)))
            gc.opacity = clamp(t / 0.7)
        }

        // The bait: a berry with a highlight.
        if baitIn > 0 {
            let r = 10 * baitIn
            gc.fill(Path(ellipseIn: CGRect(x: bait.x - r, y: bait.y - r, width: 2 * r, height: 2 * r)),
                    with: .radialGradient(Gradient(colors: [rgb(0xFFA88C), rgb(0xE02E2E), rgb(0x6A0A10)]),
                                          center: CGPoint(x: bait.x - r * 0.3, y: bait.y - r * 0.4), startRadius: 0, endRadius: r * 1.5))
            gc.fill(Path(ellipseIn: CGRect(x: bait.x - r * 0.55, y: bait.y - r * 0.62, width: r * 0.5, height: r * 0.34)), with: .color(.white.opacity(0.8)))
        }

        // The slab, in its own rotated frame; its underside catches the bait's light.
        gc.drawLayer { s in
            s.translateBy(x: pivot.x, y: pivot.y)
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
            s.fill(top, with: .linearGradient(Gradient(colors: [rgb(0xE0DBD0), rgb(0xABA497)]), startPoint: CGPoint(x: 0, y: -T - D), endPoint: CGPoint(x: 0, y: -T)))
            s.fill(front, with: .linearGradient(Gradient(colors: [rgb(0x8F887C), rgb(0x46423C)]), startPoint: CGPoint(x: 0, y: -T), endPoint: .zero))
            s.fill(front, with: .linearGradient(Gradient(colors: [rgb(0xFF8A4C, 0.45 * baitIn * breathe), .clear]),
                                                startPoint: .zero, endPoint: CGPoint(x: 0, y: -T * 0.7)))
            s.clip(to: front.union(top))
            for k in 0..<140 {                                      // granite speckle
                let p = CGPoint(x: rand(k, 1) * L, y: -rand(k, 2) * (T + D))
                s.fill(Path(ellipseIn: CGRect(x: p.x, y: p.y, width: 1.6, height: 1.6)), with: .color(.black.opacity(0.18 + rand(k, 4) * 0.2)))
            }
            var edge = Path()
            edge.addLines([CGPoint(x: 5, y: -T), CGPoint(x: L * 0.3, y: -T - 2), CGPoint(x: L * 0.65, y: -T + 1), CGPoint(x: L - 4, y: -T)])
            s.stroke(edge, with: .color(.white.opacity(0.5)), lineWidth: 1.5)
        }

        // Grass in front, moving in the evening air; none over the bait.
        for k in 0..<110 {
            let x = (Double(k) + rand(k, 9)) * w / 110
            if abs(x - bait.x) < 16 { continue }
            let ht = 7 + rand(k, 11) * 15, sway = sin(t * 1.5 + Double(k) * 0.55) * 2.6 * ht / 18
            let base = CGPoint(x: x, y: ground + 3 + rand(k, 13) * 6)
            var blade = Path()
            blade.move(to: base)
            blade.addQuadCurve(to: CGPoint(x: x + sway + (rand(k, 15) - 0.5) * 6, y: base.y - ht), control: CGPoint(x: x + sway * 0.3, y: base.y - ht * 0.55))
            gc.stroke(blade, with: .color(rand(k, 17) > 0.5 ? rgb(0x34533F) : rgb(0x24402F)), style: StrokeStyle(lineWidth: 1.8, lineCap: .round))
        }

        // Fireflies, drifting up and blinking.
        let flies = clamp((t - 1.2) / 1.5) * (pulse >= 0 && pulse < 1.8 ? 1.4 : 1)
        if flies > 0 {
            for k in 0..<18 {
                let speed = 5 + rand(k, 21) * 9, span = h * 0.78
                let y = ground - 8 - (t * speed + rand(k, 23) * span).truncatingRemainder(dividingBy: span)
                let x = rand(k, 25) * w + sin(t * 0.45 + Double(k)) * 26
                let blink = max(0, sin(t * (1.1 + rand(k, 27)) + Double(k) * 2.3)) * flies
                guard blink > 0.02 else { continue }
                gc.fill(Path(ellipseIn: CGRect(x: x - 7, y: y - 7, width: 14, height: 14)),
                        with: .radialGradient(Gradient(colors: [rgb(0xFFE08A, 0.45 * blink), rgb(0xFFE08A, 0)]), center: CGPoint(x: x, y: y), startRadius: 0, endRadius: 7))
                gc.fill(Path(ellipseIn: CGRect(x: x - 1.5, y: y - 1.5, width: 3, height: 3)), with: .color(rgb(0xFFF3C4, min(1, blink * 1.2))))
            }
        }
    }
}
