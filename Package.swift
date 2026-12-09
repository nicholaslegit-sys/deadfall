// swift-tools-version:6.0
import PackageDescription

let package = Package(
    name: "Deadfall",
    platforms: [.macOS("26.0")],
    targets: [
        // The app: scanner, threat database, and the security panels.
        .executableTarget(
            name: "Deadfall",
            path: "Sources/Deadfall",
            swiftSettings: [.swiftLanguageMode(.v5)],
            linkerSettings: [.linkedLibrary("sqlite3")]
        ),
        // The root helper: behavior engine fed by Apple's eslogger.
        .executableTarget(
            name: "deadfalld",
            path: "Sources/deadfalld",
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
        // The fire drill: harmless re-enactments of malware behavior, run by the app's Fire drill page.
        .executableTarget(
            name: "deadfall-drill",
            path: "Sources/deadfall-drill",
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
    ]
)
