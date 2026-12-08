// Draws Deadfall's app icon: a glowing shield with a tripwire strung across it, colored bait hanging below.
// Usage: swift scripts/make-icon.swift Resources/AppIcon.icns
import AppKit

let output = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "Resources/AppIcon.icns"
let iconset = FileManager.default.temporaryDirectory.appending(path: "AppIcon.iconset")
try? FileManager.default.removeItem(at: iconset)
try! FileManager.default.createDirectory(at: iconset, withIntermediateDirectories: true)

let space = CGColorSpaceCreateDeviceRGB()
func rgb(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat, _ a: CGFloat = 1) -> CGColor { CGColor(red: r, green: g, blue: b, alpha: a) }
func gradient(_ colors: [CGColor], _ stops: [CGFloat]) -> CGGradient { CGGradient(colorsSpace: space, colors: colors as CFArray, locations: stops)! }

func render(_ px: Int) -> Data {
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: px, pixelsHigh: px, bitsPerSample: 8, samplesPerPixel: 4,
                               hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    let ctx = NSGraphicsContext.current!.cgContext
    ctx.scaleBy(x: CGFloat(px) / 1024, y: CGFloat(px) / 1024)      // draw on Apple's 1024 grid; y points up

    // Squircle body with a soft drop shadow.
    let body = CGPath(roundedRect: CGRect(x: 100, y: 100, width: 824, height: 824), cornerWidth: 186, cornerHeight: 186, transform: nil)
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -10), blur: 24, color: rgb(0, 0, 0, 0.4))
    ctx.addPath(body); ctx.setFillColor(rgb(0.1, 0.08, 0.3)); ctx.fillPath()
    ctx.restoreGState()

    ctx.saveGState()
    ctx.addPath(body); ctx.clip()
    ctx.drawLinearGradient(gradient([rgb(0.07, 0.06, 0.24), rgb(0.33, 0.18, 0.82), rgb(0.98, 0.34, 0.66)], [0, 0.55, 1]),
                           start: CGPoint(x: 160, y: 100), end: CGPoint(x: 880, y: 924), options: [])
    ctx.drawRadialGradient(gradient([rgb(0.2, 0.85, 1, 0.6), rgb(0.2, 0.85, 1, 0)], [0, 1]),
                           startCenter: CGPoint(x: 250, y: 830), startRadius: 0, endCenter: CGPoint(x: 250, y: 830), endRadius: 560, options: [])
    ctx.drawRadialGradient(gradient([rgb(1, 0.62, 0.2, 0.45), rgb(1, 0.62, 0.2, 0)], [0, 1]),
                           startCenter: CGPoint(x: 860, y: 180), startRadius: 0, endCenter: CGPoint(x: 860, y: 180), endRadius: 440, options: [])

    // The shield, white with a glow.
    let config = NSImage.SymbolConfiguration(pointSize: 400, weight: .bold).applying(.init(paletteColors: [.white]))
    let shield = NSImage(systemSymbolName: "shield.fill", accessibilityDescription: nil)!.withSymbolConfiguration(config)!
    let sz = shield.size
    let shieldRect = CGRect(x: 512 - sz.width / 2, y: 520 - sz.height / 2, width: sz.width, height: sz.height)
    ctx.saveGState()
    ctx.setShadow(offset: .zero, blur: 50, color: rgb(0.55, 0.85, 1, 0.9))
    shield.draw(in: shieldRect, from: .zero, operation: .sourceOver, fraction: 0.96)
    ctx.restoreGState()

    // Tripwire: a sagging, glowing gradient wire between two stakes.
    let a = CGPoint(x: 190, y: 560), b = CGPoint(x: 834, y: 560), c = CGPoint(x: 512, y: 440)
    for s in [a, b] {
        ctx.setFillColor(rgb(1, 1, 1, 0.95))
        ctx.addPath(CGPath(roundedRect: CGRect(x: s.x - 11, y: s.y - 70, width: 22, height: 120), cornerWidth: 11, cornerHeight: 11, transform: nil))
        ctx.fillPath()
    }
    let wire = CGMutablePath(); wire.move(to: a); wire.addQuadCurve(to: b, control: c)
    ctx.saveGState()
    ctx.setShadow(offset: .zero, blur: 26, color: rgb(1, 0.4, 0.75, 1))
    ctx.addPath(wire); ctx.setLineWidth(20); ctx.setLineCap(.round); ctx.replacePathWithStrokedPath(); ctx.clip()
    ctx.drawLinearGradient(gradient([rgb(1, 0.76, 0.2), rgb(1, 0.35, 0.65), rgb(0.6, 0.4, 1), rgb(0.2, 0.85, 1)], [0, 0.4, 0.7, 1]),
                           start: a, end: b, options: [])
    ctx.restoreGState()

    // Bait hanging from the wire: three colored tiles.
    func on(_ t: CGFloat) -> CGPoint {
        let u = 1 - t
        return CGPoint(x: u * u * a.x + 2 * u * t * c.x + t * t * b.x, y: u * u * a.y + 2 * u * t * c.y + t * t * b.y)
    }
    for (t, color) in [(0.28, rgb(0.2, 0.85, 1)), (0.5, rgb(1, 0.76, 0.2)), (0.72, rgb(0.25, 0.92, 0.62))] {
        let p = on(t)
        ctx.setStrokeColor(rgb(1, 1, 1, 0.9)); ctx.setLineWidth(6)
        ctx.move(to: p); ctx.addLine(to: CGPoint(x: p.x, y: p.y - 56)); ctx.strokePath()
        ctx.saveGState()
        ctx.setShadow(offset: CGSize(width: 0, height: -6), blur: 14, color: rgb(0, 0, 0, 0.35))
        ctx.addPath(CGPath(roundedRect: CGRect(x: p.x - 38, y: p.y - 130, width: 76, height: 76), cornerWidth: 20, cornerHeight: 20, transform: nil))
        ctx.setFillColor(color); ctx.fillPath()
        ctx.restoreGState()
    }

    // Top gloss.
    ctx.drawLinearGradient(gradient([rgb(1, 1, 1, 0.22), rgb(1, 1, 1, 0)], [0, 1]),
                           start: CGPoint(x: 512, y: 924), end: CGPoint(x: 512, y: 600), options: [])
    ctx.restoreGState()

    ctx.addPath(body); ctx.setStrokeColor(rgb(1, 1, 1, 0.25)); ctx.setLineWidth(3); ctx.strokePath()
    NSGraphicsContext.restoreGraphicsState()
    return rep.representation(using: .png, properties: [:])!
}

for base in [16, 32, 128, 256, 512] {
    try! render(base).write(to: iconset.appending(path: "icon_\(base)x\(base).png"))
    try! render(base * 2).write(to: iconset.appending(path: "icon_\(base)x\(base)@2x.png"))
}
let p = Process()
p.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
p.arguments = ["-c", "icns", iconset.path, "-o", output]
try! p.run(); p.waitUntilExit()
try! render(1024).write(to: URL(fileURLWithPath: output).deletingPathExtension().appendingPathExtension("png"))
print(p.terminationStatus == 0 ? "Wrote \(output)" : "iconutil failed")
