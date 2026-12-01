# Contributing to BaoBuddy

Contributions, security reports, and bug fixes are welcome. This page is for people changing BaoBuddy: it covers the repository layout, local builds and tests, releases, and contribution guidelines.

## Security Issues
Please **do not** open a public GitHub issue for security vulnerabilities. Follow [SECURITY.md](SECURITY.md) for private disclosure, and review [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) before changing authentication, TLS pinning, SSH host-key verification, or profile validation code.

## Repository structure

- `Sources/BaoBuddyCore` — Shared Swift 6 library: Secure Enclave key store, ES256 JWT signer, pinned TLS client, OpenBao API client, multi-profile store, dynamic policy/request parser, GitHub App push token client, Mac Keychain store, and orchestrator.
- `Sources/BaoBuddySSH` — Pure-Swift SSH client on [`apple/swift-nio-ssh`](https://github.com/apple/swift-nio-ssh) with Secure Enclave P-256 client keys (legacy Ed25519 Keychain keys still work), host-key pinning, and half-close stdin delivery.
- `Sources/BaoBuddyHelper` — Mac helper: the Hardened Runtime CLI and menu bar app (`BaoBuddyHelper.app` / `bao-buddy`).
- `BaoBuddy/` + `BaoBuddy.xcodeproj` — Native SwiftUI iOS companion app with Liquid Glass styling, context-aware biometrics, Dynamic Type, 44pt touch targets, VoiceOver labels, and the BaoBuddy identity (`BaoTheme`).
- `BaoBuddyLiveActivity/` — WidgetKit Live Activity & Dynamic Island extension showing active grants and remaining time.
- `Branding/` — Single source of truth (`Branding/generate.py`) for the flat-vector logo, Liquid Glass `AppIcon.icon`, in-app template glyphs, and macOS menu bar PNGs. See [Branding/README.md](Branding/README.md).
- `receiver/` — The standalone Go receiver. See [its guide](receiver/README.md).
- `Tests/BaoBuddyCoreTests` & `BaoBuddyTests` — SwiftPM and iOS Simulator unit test suites.
- `.github/` — CI and release configuration for [`northcutted/ios-release-workflows`](https://github.com/northcutted/ios-release-workflows).

## Local Development

### Prerequisites
- macOS with the project’s Xcode toolchain. See [the tested Xcode versions](.github/ios-release.json).
- Optional: Go 1.24+ (for `receiver/`), OpenBao (`bao`) for live E2E tests, OpenTofu (`tofu`) for IaC validation, and SwiftLint (`brew install swiftlint`).

### Running Tests & Checks
```bash
# SwiftPM unit & security regression tests
swift test

# SwiftPM unit tests (BaoBuddyCoreTests)
make test-core

# iOS Simulator tests (BaoBuddyTests)
make test-ios

# SwiftLint
make lint

# Build the release Mac helper (menu bar app + CLI) with the Liquid Glass icon, then run codesign --verify --strict
# (uses ad-hoc signing by default if no Developer ID is installed)
make build-mac

# Regenerate AppIcon.icon, XCAssets, menu bar PNGs & SVGs from Branding/generate.py
make brand

# Go standalone receiver tests
make -C receiver test

# Live OpenBao + receiver + Swift JWT end-to-end integration test
bash scripts/integration-test-openbao.sh
```

### Preview the docs on your Mac

Edit the Markdown in the checkout, then render a local copy. The renderer uses Python and the Markdown version pinned in the script. With that dependency cached, add `--offline` to the `uv run` command to build without a network connection.

```bash
uv run --script site/render.py
open build/docs-preview/index.html
```

The pages link to assets in the checkout. You can open them directly without running a web server.

### Client and receiver compatibility

On macOS, run `bash scripts/integration-test-openbao.sh --wire` to send the production Swift client's three-line and JSON grant formats to a real receiver against a temporary OpenBao server. The check verifies token delivery, artifact contents, active status and revocation. CI runs this check against the current source even before the first release.

For each product with a published stable release, CI also builds from the most recently published matching tag. It pairs the current receiver with each released Apple client’s encoder and pairs the current encoder with the released receiver. To reproduce a pairing, set `CLIENT_SOURCE_DIR` to a client checkout containing the wire fixture test, or `RECEIVER_SOURCE_DIR` to a checkout's `receiver/` directory.

## Release workflows

- **iOS**: uses [`northcutted/ios-release-workflows`](https://github.com/northcutted/ios-release-workflows) from `.github/ios-release.json`. **Release Prep** (`main.yml`) checks each push to `main` and builds a candidate for release-eligible changes; **Release** (`ios-release.yml`) promotes a chosen candidate to TestFlight or the App Store; **App Store Deploy** and **Release Maintenance** handle submission and status. Metadata and review notes live in `app-store/metadata/`. One-time setup: [docs/RELEASE_SETUP.md](docs/RELEASE_SETUP.md).
- **macOS**: `.github/workflows/release-mac.yml` runs on `helper-v*` tags (or manual dispatch from `main`) in two jobs; `v*` tags belong to the iOS release platform. The signing job uses a `helper-release` environment with required reviewers and the signing secrets (`scripts/provision-repo.sh` sets it up). The `build` job tests and builds a universal (`arm64` + `x86_64`) `BaoBuddyHelper.app` with read-only permissions and no secrets. The `release` job never builds code: it signs with Hardened Runtime, notarizes the `.zip` and `.dmg`, attests build provenance, and publishes them with `SHA256SUMS.txt`, a CycloneDX SBOM, and a rendered Homebrew cask. Verify a download with `gh attestation verify <file> --repo northcutted/baobuddy`. Required GitHub Actions secrets:
  - `DEVELOPER_ID_CERT_P12` (base64-encoded Developer ID Application `.p12`)
  - `DEVELOPER_ID_CERT_PASSWORD`
  - `DEVELOPER_ID_IDENTITY` (e.g., `Developer ID Application: Edward Northcutt (BDQ47H73HH)`)
  - `APP_STORE_CONNECT_API_KEY_P8` (base64-encoded `.p8` key for `notarytool`)
  - `APP_STORE_CONNECT_KEY_ID` and `APP_STORE_CONNECT_ISSUER_ID`
- **Receiver** releases use `receiver-v*` tags or a manual **Release Receiver** run from `main`. The dedicated `receiver-release` environment publishes five Go binaries and their checksums with GitHub build attestations. See the [receiver install instructions](receiver/README.md#install-the-binary).

## Guidelines
- Keep **zero external runtime dependencies** in `receiver/` (Go standard library only) and minimal audited dependencies in SwiftPM.
- Every security-sensitive fix should include a regression test in `Tests/BaoBuddyCoreTests/SecurityRegressionTests.swift` or `receiver/internal/receiver/receiver_test.go`.
- Never log or print raw OpenBao tokens, SSH private keys, or credentials to stdout, stderr, audit logs, or telemetry sinks.
