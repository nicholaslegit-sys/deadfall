"""Exercise native-build metadata generation without signing anything."""
from pathlib import Path
from tempfile import TemporaryDirectory
import plistlib
import subprocess
import sys

for options in [["VM"], ["FILTER"], ["ES"], ["VM", "ES", "FILTER"]]:
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        app = root / "Deadfall.app"
        contents = app / "Contents"
        contents.mkdir(parents=True)
        (contents / "Info.plist").write_bytes(Path("Resources/Info.plist").read_bytes())
        subprocess.run([sys.executable, "Native/configure.py", str(app),
                        "Developer ID Application: Fixture (ABC1234567)", *options], check=True)
        assert (root / "helper.entitlements").exists() == ("ES" in options)
        assert (root / "filter.entitlements").exists() == ("FILTER" in options)
        host = root / "host.entitlements"
        entitlements = plistlib.loads(host.read_bytes()) if host.exists() else {}
        assert ("com.apple.security.virtualization" in entitlements) == ("VM" in options)
        assert ("com.apple.developer.system-extension.install" in entitlements) == ("FILTER" in options)
        if "FILTER" in options:
            provider = next(contents.rglob("*.systemextension"))
            info = plistlib.loads((provider / "Contents/Info.plist").read_bytes())
            assert info["CFBundleIdentifier"] == "local.deadfall.app.filter"
            assert info["NetworkExtension"]["NEProviderClasses"]["com.apple.networkextension.filter-data"] == "DeadfallFilter"
print("Native build metadata checks passed.")
