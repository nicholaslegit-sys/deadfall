// Renders Resources/AppIcon.svg (a trapper setting the deadfall, as a linocut) into the app icon, and
// Resources/AppIcon-small.svg (closer in, no texture) for the 16 and 32 px sizes, where the full drawing turns to mush.
// Quick Look draws the SVG, filters and all, but on a white page; the tile is cut back out here, with Apple's soft shadow.
// Usage: swift scripts/make-icon.swift   (writes Resources/AppIcon.icns and Resources/AppIcon.png)
import AppKit

let fm = FileManager.default
let tmp = fm.temporaryDirectory.appending(path: "deadfall-icon-\(UUID().uuidString)")
let iconset = tmp.appending(path: "AppIcon.iconset")
try! fm.createDirectory(at: iconset, withIntermediateDirectories: true)
defer { try? fm.removeItem(at: tmp) }

func draw(_ svg: String) -> CGImage {
    let ql = Process()
    ql.executableURL = URL(filePath: "/usr/bin/qlmanage")
    ql.arguments = ["-t", "-s", "1024", "-o", tmp.path, "Resources/\(svg)"]
    ql.standardOutput = FileHandle.nullDevice; ql.standardError = FileHandle.nullDevice
    try! ql.run(); ql.waitUntilExit()
    guard let art = NSImage(contentsOf: tmp.appending(path: "\(svg).png"))?.cgImage(forProposedRect: nil, context: nil, hints: nil),
          art.width == 1024 else { fatalError("Quick Look didn't render Resources/\(svg)") }
    return art
}
let full = draw("AppIcon.svg"), small = draw("AppIcon-small.svg")

func render(_ px: Int) -> Data {
    let art = px <= 32 ? small : full
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: px, pixelsHigh: px, bitsPerSample: 8, samplesPerPixel: 4,
                               hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    let ctx = NSGraphicsContext.current!.cgContext
    ctx.interpolationQuality = .high
    ctx.scaleBy(x: CGFloat(px) / 1024, y: CGFloat(px) / 1024)
    let tile = CGPath(roundedRect: CGRect(x: 100, y: 100, width: 824, height: 824), cornerWidth: 185, cornerHeight: 185, transform: nil)
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -10), blur: 28, color: CGColor(gray: 0, alpha: 0.32))
    ctx.addPath(tile); ctx.setFillColor(CGColor(gray: 0.1, alpha: 1)); ctx.fillPath()
    ctx.restoreGState()
    ctx.addPath(tile); ctx.clip()
    ctx.draw(art, in: CGRect(x: 0, y: 0, width: 1024, height: 1024))
    NSGraphicsContext.restoreGraphicsState()
    return rep.representation(using: .png, properties: [:])!
}

for size in [16, 32, 128, 256, 512] {
    try! render(size).write(to: iconset.appending(path: "icon_\(size)x\(size).png"))
    try! render(size * 2).write(to: iconset.appending(path: "icon_\(size)x\(size)@2x.png"))
}
try! render(1024).write(to: URL(filePath: "Resources/AppIcon.png"))
let iconutil = Process()
iconutil.executableURL = URL(filePath: "/usr/bin/iconutil")
iconutil.arguments = ["-c", "icns", iconset.path, "-o", "Resources/AppIcon.icns"]
try! iconutil.run(); iconutil.waitUntilExit()
precondition(iconutil.terminationStatus == 0, "iconutil failed")
print("Wrote Resources/AppIcon.icns and Resources/AppIcon.png")
