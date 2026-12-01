#!/usr/bin/env python3
"""Keep the release config's runtime dependencies in step with the resolved Swift packages.

The iOS release platform writes `.github/ios-release.json`'s `runtime_dependencies` into the
app's SBOM as name, version and source. Those are the Swift packages linked into the app, so
they must match `Package.resolved`.

Usage: scripts/ci/runtime_dependencies.py [--write]
Without --write it only checks, and exits 1 when the two differ.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONFIG = ROOT / ".github/ios-release.json"
RESOLVED = ROOT / "BaoBuddy.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved"


def resolved():
    pins = json.loads(RESOLVED.read_text())["pins"]
    return [{"name": pin["identity"], "version": pin["state"].get("version") or pin["state"]["revision"],
             "source": pin["location"].removesuffix(".git")}
            for pin in sorted(pins, key=lambda pin: pin["identity"])]


def main():
    config = json.loads(CONFIG.read_text())
    wanted = resolved()
    if config.get("runtime_dependencies") == wanted:
        print(f"runtime_dependencies matches Package.resolved ({len(wanted)} packages)")
        return 0
    if "--write" not in sys.argv[1:]:
        print("runtime_dependencies in .github/ios-release.json differs from Package.resolved.\n"
              "Run: scripts/ci/runtime_dependencies.py --write", file=sys.stderr)
        return 1
    config["runtime_dependencies"] = wanted
    CONFIG.write_text(json.dumps(config, indent=2, ensure_ascii=False) + "\n")
    print(f"wrote {len(wanted)} runtime dependencies")
    return 0


if __name__ == "__main__":
    sys.exit(main())
