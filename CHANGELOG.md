# Changelog

All notable changes to **BaoBuddy** are documented in this file.

## Unreleased

### Agency and agent approvals

- Connect an iPhone to Agency Ops once to verify signed revocations on refresh. Confirmed grants move to Activity automatically. Unconfirmed grants retain manual recovery.

- On iPhone and iPad, the Grants tab shows **Cancel** and **Revoke** together before ending a remote grant or revoking saved grants through OpenBao.
- [Finish revocation through OpenBao](docs/IPHONE.md#finish-revocation-after-a-remote-grant-disappears) on the approving iPhone even after the receiver stops reporting an active grant. On iPhone and Mac, recovery uses the saved records and leaves a replacement on the host alone.
- Review a [workspace request](docs/AGENCY.md) on iPhone or Mac. Check the workspace, request ID, policies, and receiver before approving. BaoBuddy checks the link against the saved site profile.
- [Practice a workspace review](docs/DEMO.md#review-a-sample-agency-request) without a server. The iPhone ignores real approval links during the demo.
- [Connect a Mac agent](examples/agent-prompts/README.md) and approve a waiting task on the Mac or a paired iPhone. Each task has its own grant, countdown, and revocation record.
- Inspect interrupted tasks in **Task history**. An iPhone that approved a task can request revocation directly from the issuer even if the Mac is offline.

## Earlier beta features

### Added
- **Built-in Demo Mode (iOS)**: In-memory simulated OpenBao server and remote host (`demo.baobuddy.invalid`) that cryptographically verifies real Secure Enclave ES256 JWT signatures with Face ID so first-time users and App Review can experience the full approval, credential extension, and revocation workflow without a server.
- **5-Minute Docker Compose Quickstart**: Self-contained OpenBao dev server + `baobuddy-receiver` container stack (`examples/quickstart/compose.yaml`).
- **Hardware-Backed Biometric Approvals (iOS & macOS)**: Non-exportable EC P-256 keys stored inside Apple's Secure Enclave gated by Face ID, Touch ID, or Optic ID (`.biometryCurrentSet`).
- **macOS Menu Bar App & Hardened CLI (`bao-buddy`)**: Native popover with quick approvals, multi-server switcher, deep-link approval (`baobuddy://grant?...`), Launch at Login (`SMAppService`), expiry notifications, and local non-secret activity log.
- **iOS Companion App & Live Activities**: Guided first-server setup wizard, dynamic policy approval sheets, Live Activity countdowns, 2-minute local-only clipboard for direct tokens, and QR code pairing scanner (`baobuddy://import?p=...`).
- **Enterprise & Government Governance**:
  - Vault Enterprise / HCP Vault / OpenBao 2.x **Namespaces** (`X-Vault-Namespace`).
  - **Mutual TLS (mTLS)** client certificate authentication via Apple Keychain (`mtls_client_identity`).
  - **Audit & Change-Ticket Policies** (`require_reason`, `require_reason_for_elevated`, ticket regex validation).
  - **macOS & iOS MDM Managed Configuration** (`lock_profiles`, `disable_clipboard`, `enforce_tls_pinning`, `require_reason_for_elevated`) plus sample `.mobileconfig`.
- **Workflow-Agnostic Credential Extensions**: Declarative OpenBao / Vault dynamic secrets engine extensions (5 built-in templates disabled by default: AWS STS, Kubernetes, Database, PKI, GitHub App) minted with the grant token so leases terminate with the grant.
- **Standalone Go Receiver (`baobuddy-receiver`)**: Zero-dependency static binaries (`linux/amd64`, `linux/arm64`, `darwin/arm64`, `darwin/amd64`, `freebsd/amd64`) with server-side token verification, v2 JSON artifact delivery, structured JSONL audit logs, Prometheus textfile metrics, and native OpenTelemetry OTLP/HTTP export.
- **Scoped Grants**: Grant one secret, or one SSH command, at a time. Policy catalog entries gain `group`, a `write` variant and a display `path`; `grant_policy_patterns`, `no_secrets_policy`, `personal_token_policies`, `bundles` and `ssh.commands` are new, and requests gain `POLICIES=none`, `CMD=` and `BUNDLE=`. A fixed command is signed as `force-command` and the returned certificate is checked, with the grant revoked on any mismatch. `bao-buddy scopes plan|apply` writes one policy per KV item (names only) and updates the token role and profile. The approval screens list every policy and show a command in full, and the receiver accepts `allowed_policy_globs`. See `docs/SCOPES.md`.
- **Scoped-Grant Composers (iPhone and Mac)**: The Grants tab and the Mac **New Grant** card now build scoped grants by hand. Secrets show under their group with the `path`, an entry with a write variant offers Off / Read / Read & write, a catalog of more than eight entries adds a filter and folding groups, bundles fill the composer in one tap, a grant with no secrets is allowed when the profile has a `no_secrets_policy` and SSH or a credential is chosen, and a **Run only this command** field sits under the SSH hosts (mandatory when `ssh.commands` is `required`). Both apps build the request with one shared type (`GrantComposerState`) and check it against the same rules as a link before the review sheet or Touch ID. See `docs/SCOPES.md`.
- **`bao-buddy exec`**: `bao-buddy exec -- <command>` runs a command with this Mac's grant as `BAO_TOKEN`/`VAULT_TOKEN` and the profile's server as `BAO_ADDR`/`VAULT_ADDR`, without the login keychain password prompt that `security find-generic-password` triggers for each new grant. The agent skill and AGENTS.md text now use it.
- **Receiver External Credential Store**: `credential_store_command` hands the delivered token and extension credentials to an external command instead of writing grant files.
- **Mac as a Remote Host**: The Mac app bundles the receiver (`Contents/Helpers/baobuddy-receiver`) so a Mac can receive grants approved on an iPhone over SSH. `bao-buddy receive-setup` authorizes the phone's key with a forced command and prints the values to enter on the phone; the menu bar app stores the delivered grant in the login Keychain through a per-user Unix socket, so it appears like a grant approved on the Mac.
- **Built-in Listener for Receiving on the Mac**: `bao-buddy receive-setup --listener [--port N]` registers the phone's key with an SSH listener inside the menu bar app (default port 22622), so a Mac can receive grants without Remote Login or administrator rights. It accepts only registered public keys and one `install`, `status`, `revoke`, `tasks` or `pubkey` command per connection, runs the bundled receiver as the forced command would, and presents a host key made in the Secure Enclave (a software Ed25519 key where there is none). Keys live in `~/.config/baobuddy/listener.json`.
- **OpenTofu / Terraform Module & Built-in Builder**: Reusable `for_each` module (`examples/opentofu/modules/baobuddy/`) plus interactive macOS builder and `bao-buddy tofu-init`.
- The `bao-buddy mcp` server includes tools for task approvals and shared grants. The [agent templates](examples/agent-prompts/README.md) explain how to keep credentials out of prompts and command output.
