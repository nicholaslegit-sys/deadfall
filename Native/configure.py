"""Generate only the entitlements needed by explicitly requested native components."""
from pathlib import Path
import plistlib
import re
import sys


def save(path, values):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(plistlib.dumps(values))


def configure(app, identity, flags):
    match = re.fullmatch(r"Developer ID Application: .+ \(([A-Z0-9]{10})\)", identity)
    if not match:
        sys.exit("Native builds require a full Developer ID Application identity.")
    team = match[1]
    host = {}
    if "VM" in flags:
        host["com.apple.security.virtualization"] = True
    if "ES" in flags:
        save(app.parent / "helper.entitlements", {"com.apple.developer.endpoint-security.client": True})
    if "FILTER" in flags:
        bundle = "local.deadfall.app"
        provider = bundle + ".filter"
        ext = app / "Contents/Library/SystemExtensions" / (provider + ".systemextension") / "Contents"
        info_path = app / "Contents/Info.plist"
        info = plistlib.loads(info_path.read_bytes())
        if info["CFBundleIdentifier"] != bundle:
            sys.exit("Unexpected Deadfall bundle ID.")
        info["NSSystemExtensionUsageDescription"] = "Filter new outbound sockets to addresses you block."
        save(info_path, info)
        save(ext / "Info.plist", {
            "CFBundleExecutable": "DeadfallFilter", "CFBundleIdentifier": provider,
            "CFBundleName": "Deadfall Network Guard", "CFBundlePackageType": "SYSX",
            "CFBundleInfoDictionaryVersion": "6.0", "LSMinimumSystemVersion": "26.0",
            "CFBundleVersion": info["CFBundleVersion"], "CFBundleShortVersionString": info["CFBundleShortVersionString"],
            "NetworkExtension": {"NEMachServiceName": team + "." + provider,
                                 "NEProviderClasses": {"com.apple.networkextension.filter-data": "DeadfallFilter"}},
        })

        def permissions(identifier):
            return {"com.apple.developer.networking.networkextension": ["content-filter-provider-systemextension"],
                    "com.apple.developer.team-identifier": team, "com.apple.application-identifier": team + "." + identifier}

        host.update(permissions(bundle))
        host["com.apple.developer.system-extension.install"] = True
        save(app.parent / "filter.entitlements", permissions(provider))
    if host:
        save(app.parent / "host.entitlements", host)


if __name__ == "__main__":
    configure(Path(sys.argv[1]), sys.argv[2], sys.argv[3:])
