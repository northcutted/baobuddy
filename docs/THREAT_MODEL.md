# BaoBuddy threat model

This document states what BaoBuddy protects, what it relies on, and where its protection ends.
Read it if you are deciding whether to use BaoBuddy, running it for others, or changing its
security-sensitive code.
Each limitation below is a known gap, not something on a hidden roadmap. If you find something
that isn't listed here, please report it as described in [SECURITY.md](../SECURITY.md).

## What BaoBuddy does

BaoBuddy replaces a long-lived OpenBao or HashiCorp Vault credential with short grants that a
person approves on an Apple device:

1. The app shows the request: server, target, policies, duration, and reason.
2. After a fresh Face ID or Touch ID check, the Secure Enclave signs a 30-second ES256 JWT.
3. OpenBao verifies the JWT against the device public keys registered on a JWT auth mount and
   returns a 2-minute `granter` token.
4. The app uses the `granter` token to mint the approved grant through a token role, checks the
   result, and revokes the `granter` token.
5. The grant is shown once in the app, saved to the macOS Keychain, or delivered over SSH to a
   remote host.

## Trust anchors

| Component | Trusted for |
| --- | --- |
| Apple Secure Enclave and biometrics | Keeping the signing key on the device and requiring a fresh biometric check for every signature |
| The BaoBuddy app or helper binary | Showing the true scope and minting only that scope |
| OpenBao or Vault, and its policy configuration | Enforcing the token role's allowed policies and maximum TTL |
| The registered device keys on a JWT mount | Representing one person |

## What the server enforces and what the app enforces

The most important limit is in this table. OpenBao only learns that a registered device key
signed a JWT. It doesn't learn what the user saw.

| Property | Enforced by |
| --- | --- |
| A registered device key signed the sign-in JWT | Server |
| Policies are within the token role's `allowed_policies` or `allowed_policies_glob` | Server |
| TTL is within the role's `token_explicit_max_ttl` | Server |
| The grant is orphan and non-renewable | Server role settings. The app also checks every minted token and revokes it on a mismatch. |
| The grant has exactly the policies, duration, and target the user approved | **App only** |
| A fixed SSH command is in the certificate, with nothing wider | The SSH role signs it. **The app checks the signed certificate** and revokes the grant if it differs |

**Consequence:** anyone who can make the Secure Enclave key sign with one biometric approval can
mint any policy in `allowed_policies` for up to the role's maximum TTL. Keep `allowed_policies`
small. Give elevated policies their own token role, and their own JWT mount with a separate
device key, if you need the server to tell them apart.

The JWT carries a `scope` claim with the approved request text, and `server-setup` maps it into
the `granter` token's metadata. Audit logs then show the approved scope next to what was minted.
This helps reviewers catch a mismatch after the fact. It isn't enforcement: a compromised client
can write any `scope`.

## Threats

| Threat | Status | Notes |
| --- | --- | --- |
| Stolen phone or Mac (locked) | Mitigated | The key can't leave the Secure Enclave (access control `[.privateKeyUsage, .biometryCurrentSet]`), and signing needs the enrolled biometric. Adding or changing enrolled biometrics invalidates the key. |
| Network attacker between the device and OpenBao | Mitigated when TLS is pinned | With `ca_pem` set, TLS is pinned to that certificate or CA. A CA pin still checks hostname and expiry; an exact leaf-certificate pin is the trust decision by itself (the handshake proves the server holds that key), so hostname and expiry aren't checked and rotation means updating `ca_pem`. With `ca_pem` empty, the system CA store is trusted, and the app shows "TLS not pinned". Plain `http://` is refused except for loopback addresses (including before admin/export requests), and HTTP redirects are never followed, so credentials can't be forwarded to another host. |
| Cross-server JWT replay or bearer disclosure | Mitigated | Every deployment uses a dedicated Secure Enclave key (`signing-key.v3.<hash>`) derived from the full trust-domain binding `(origin, base path, namespace, TLS CA/leaf pin, mTLS client identity)` plus JWT mount with no implicit fallback to an unscoped legacy key, and a matching trust-domain-bound audience (`baobuddy://<host[:port]>[/ns/<ns>]/auth/<mount>[?base=<path>&mtls=<hash>&pin=<hash>]`). BaoBuddy refuses to sign an empty or mismatched `baobuddy://` audience. Local macOS Keychain grants and artifacts use the same trust-domain binding (`openbao-grant.<v3-hash>` / `openbao-grant-artifact.<v3-hash>`), so distinct backends routed by path, TLS pin, or mTLS identity never share signing keys, audiences, or bearer tokens. Deliberate trust changes (rotating a pinned leaf certificate, changing `ca_pem`, or switching `mtls_client_identity`) create a new trust domain and require re-enrolling the new scoped device key and updating `bound_audiences`. |
| Replay of a sniffed sign-in JWT | Partly mitigated | The JWT is valid for 30 seconds, and `server-setup` sets 5 s leeways (Vault's defaults would allow about 3 minutes). OpenBao doesn't check `jti`, so a JWT captured inside TLS could be replayed within that window. TLS pinning makes capture hard. |
| Malicious `baobuddy://` link | Mitigated | Links only pre-fill the approval sheet and never approve. Without a `grant_policies` catalog, a link can't name policies. Links bind exact profile and remote-target IDs (with server/mount/namespace verification), reject ambiguous display names and conflicting endpoint/mount/namespace hints, and never fall back to another server or host. A link never changes the saved active server, and links are ignored while an approval is in progress. With a catalog, a link can also name policies that match `grant_policy_patterns`; the approval screen flags each one as not in the catalog and treats the request as elevated. The sheet always lists every policy and SSH login and shows a fixed command in full, and `root` and `default` are never accepted. |
| Malicious profile import (QR code, `baobuddy://import` link, pasted JSON) | Mitigated | Imports are validated (canonical endpoint URLs without userinfo/query/fragment/percent-escapes), shown for confirmation with the server address, and flagged when they turn on telemetry, leave TLS unpinned, use a non-deployment-bound audience, define SSH principals, or replace an existing profile (listing changed pins, host keys, SSH role/principals, and endpoints). An imported profile's `id` is never trusted, so it can't take over another profile, including a managed one. |
| Misleading profile text (labels, bidi characters) | Mitigated | Imported and MDM profiles reject control and invisible formatting characters, and so do policy names typed into the CLI or sent by an agent. Policy names, server identity/base path/namespace, and SSH signing roles & exact principals are always shown in prompts and signed scopes. Server error text is stripped of formatting characters and never echoes a non-JSON body or URL credentials. |
| Prompt-injected AI agent | Partly mitigated | See [AI agents and the MCP server](#ai-agents-and-the-mcp-server). |
| Misconfigured token role or SSH CA (renewable, wrong policies, long TTL) | Mitigated | Every minted token is checked for exact policies, orphan status, non-renewal, and TTL. A single conservative grant deadline is anchored before token creation, remaining TTL is recomputed right before SSH signing, and returned SSH certificates are parsed and verified with zero positive grace window (`validBefore <= grantDeadline`); any mismatch revokes the grant before delivery. A fixed-command certificate must carry exactly the approved `force-command`, no critical option but `source-address`, and no extension but `permit-pty`. |
| Compromised remote host | Partly mitigated | The host receives the grant and can use it until it expires. Before SSH delivery, the approving device requires a non-empty accessor and atomically persists it under a cross-process file lock scoped to `(profile, issuer, target)` (failing closed and revoking the newly minted token if persistence fails). Revocation revokes all live accessors for that target through OpenBao without trusting the host, never inferring legacy untargeted records onto today's target. SSH command output is bounded and timeouts terminate child processes cleanly. SSH certificates can't be revoked and last at most as long as the grant. |
| Same-user malware on macOS | **Not mitigated** | See [Limitations on macOS](#limitations-on-macos). |
| Malware on a jailbroken iPhone, or a compromised OS | Out of scope | |
| Compromised OpenBao server or admin | Out of scope | |
| Coercion of the device owner | Out of scope | |

## Known limitations

### Face ID doesn't display the scope

On iPhone, Face ID shows the app's usage description, not the request. The approval sheet,
which is drawn by the app, is the only place the scope appears. Touch ID on the Mac shows the
scope in the system prompt.

### One mount per person

Every key on a JWT mount can sign in to every role on that mount. A device can also claim any
`sub`, `device`, or `scope` value it likes. `server-setup` refuses to add a second subject to a
mount that already has one, but mounts configured by hand aren't checked. Use one mount per
person (`--mount jwt-<name>`), or per device if you need the audit log to identify the device
reliably.

### The device chooses the JWT expiry

OpenBao's JWT auth has no maximum JWT lifetime. A client that controls the Secure Enclave key
could sign a JWT with a distant `exp` after one biometric approval, and then sign in with it
repeatedly. Grants still follow the token role's limits. Removing the device key from the mount
ends this.

### Limitations on macOS

- New biometric approval handles use the provisioned helper’s explicit data-protection Keychain group. Provisioning and real Touch ID still require signed acceptance on a clean Mac user account. An old login-Keychain handle remains usable under its previous ACL while its public key remains enrolled at an issuer. Register a fresh Mac key, verify approval and cancellation, then retire the old public key at each issuer.
- `bao-buddy grant --on local` saves a bearer token, valid for up to the requested hours, in the
  login keychain for local scripts. Same-user malware that can read it can use it.
- Local state in `~/.config/baobuddy` (profiles, the activity log, and remote-grant accessors,
  which can only revoke) is written 0600 in a 0700 directory, so other users can't read it.
- Without `bao-buddy ssh-key`, remote delivery falls back to `/usr/bin/ssh` with
  `~/.ssh/id_ed25519`. That path ignores your ssh configuration and requires a pinned host key,
  but the key file is your general-purpose key.

### The SSH delivery key isn't presence-gated

Remote delivery requires a pinned SSH host key. New SSH keys live in the Secure Enclave and can't be copied off the device. They aren't gated by
biometrics, because status checks run without a prompt. Code running in the app's context could
call `status`, `tasks`, `revoke`, or `install` on the remote host. Grants it installs must still
come from a biometric sign-in. Installs from older versions may still hold a software Ed25519 key;
Settings offers to replace it.

### Remote revocation needs the accessor

The device that approved a remote grant keeps its accessor and revokes through OpenBao. A grant
approved on another device can only be revoked by that device, by the remote host, or by an
admin.

### Revoking a lost device

`bao-buddy device remove` stops new sign-ins. It doesn't:

1. revoke grants the device already minted (they last up to the token role's maximum TTL), or
2. remove the device's SSH key from a remote host's `authorized_keys`.

Do both. The command prints the steps.

### GitHub push tokens

The recommended setup mints push tokens on the server through a GitHub secrets plugin permission
set (`github_token_path`), so the App private key never leaves OpenBao. The legacy
`github_app_item` mode reads the App private key into the client. Any sign-in can then read a
credential that never expires. Use legacy mode only if you accept that.

### Agency workspace access

Agency grants apply to the entire workspace identity. An agent name, reason, or request ID provides context only. Another workload in the same workspace can use the same access. Separate workloads that need different permissions or trust levels.

A link can come from anyone. BaoBuddy checks the saved profile, remote destination, and policy mapping. Only Agency can check whether the request is still pending. Compare its ID with the record in Ops before approving. The issuer enforces the permissions behind the policy names. The gateway enforces which workspace can use the delivered token.

The optional [iPhone sync](AGENCY.md#sync-revocations-on-iphone) trusts a separate Agency gateway signing key for the selected profile, issuer and SSH destination. Check its code on the authenticated Ops page independently of any link. BaoBuddy also checks the public key over pinned SSH before saving it. An existing pin cannot be replaced by a link. The gateway signs a domain-separated digest of the issuer's accessor after OpenBao confirms revocation. BaoBuddy checks the signature and removes only matching records under the store lock. SSH status alone cannot clear them. A compromised receiver can withhold a receipt. A compromised gateway signing key could falsely attest to a known grant's revocation. Disconnect and investigate through the issuer if that key is suspect.

Ending gateway access can succeed even if issuer revocation fails. Until the issuer confirms revocation or the token expires, a copy of that token could still work. Neither action can recall data already read. See [Review an Agency workspace request](AGENCY.md).

### AI agents and the MCP server

[`bao-buddy mcp`](../examples/agent-prompts/README.md) lets an agent ask for a grant. The human
reviews the scope and approves with biometrics. MCP responses never include a bearer token.

For `baobuddy_request_access`, the helper chooses a fresh UUID and waits for that request's
approval on the Mac or a paired phone, issuance, verification and storage. The Keychain service includes the profile ID,
issuer binding and UUID. `agent-exec` checks that grant with the issuer before launching the command.
`baobuddy_end_access` accepts only IDs issued on this connection. Cancellation and disconnection
trigger best-effort cleanup. A crash, power loss or server failure can leave a live grant until
expiry and a stale entry in the login Keychain. Shared grant status and revoke do not cover these entries.

The Mac maintains a private task journal containing request metadata, reasons and connection IDs. It keeps the newest 120 entries and any older open tasks. It stores no bearer tokens. The local socket accepts same-user clients. The agent-supplied client name and reason are untrusted. Review the actual policy names and server. The owner heartbeat limits how long a lost connection goes unnoticed while the app runs. The server lifetime still governs when a token stops working.

Pairing authorizes a phone's SSH key for one Mac profile. It enables the built-in listener on all interfaces. The QR code identifies the SSH host and key, server binding and phone public key fingerprint. Verify the fingerprints on both devices. The phone accepts a new code for ten minutes. The authorization on the Mac persists until removed. Creating a pairing for an existing shared key retains that key's shared capability.

A paired key may list task reasons and policies, deny requests, end access or deliver a grant for a pending task. A new task-only key cannot use shared receiver commands. The phone verifies the Mac host key and saves a separate revocation accessor before delivery. The Mac checks the grant against its own issuer, including effective policies, remaining time, nonrenewable orphan status and task metadata. The metadata correlates delivery and is supplied by the issuer's client. Server roles and policies must independently enforce privileges. Other tasks never satisfy the waiting call.

The UUID selects a grant. It does not authenticate the caller. The child receives a reusable bearer
token and can expose it through logs, output or subprocesses. A process under the same account
with the ID and profile can use the grant. The command is chosen after approval. Use a separate
execution identity or sandbox for jobs that must distrust each other.

Shared grants use the existing approval UI or a deep link. The following limits also apply.

- An agent with shell access can run `bao-buddy grant --on direct` or `bao-buddy personal-token`.
  Both print a token to the caller. The biometric prompt says so ("Print token to the program
  that asked"), and the JWT scope carries `DIRECT=1`, but if the user approves, the token is in
  the agent's context.
- An agent that can run `bao-buddy` can use a local grant. `bao-buddy exec` reads it from the login
  keychain through BaoBuddy's own binary, so any process that can run `bao-buddy` gets the token
  in a command's environment without a prompt. This is the same same-user exposure as before:
  other same-user processes can read the item with `security` once the user allows that (see
  [Limitations on macOS](#limitations-on-macos)).
- Any agent that can run `bao-buddy` can revoke grants without approval. That's denial of
  service only.
- `baobuddy_wait_for_grant` reports a matching active grant; it can't tell whether that grant was
  approved for this request or earlier.
- Remote status text comes from the remote host. The MCP server strips formatting characters and
  labels it `status_reported_by_host`, but a compromised host can still put misleading text in it.

### Organization (MDM) policy is enforced by the client

`lock_profiles`, `enforce_tls_pinning`, `require_reason_for_elevated`, and `disable_clipboard`
are applied by the app, the menu bar, the CLI, and the MCP server, at the point of use. On macOS
only keys forced by an installed configuration profile count, so `defaults write` can't turn them
off. They still aren't a boundary against the device's owner: someone who can run a modified
binary can skip them. The server-side controls are the token role and one JWT mount per person.
`reason_pattern` matching has a time limit, and a pattern that doesn't compile or times out
counts as a mismatch.

### Telemetry

Off by default. A profile with `telemetry.otlp_endpoint` makes the menu bar send grant events
(subject, server, namespace, policies, reason) to that collector, trusting the system CA store.
Importing such a profile shows the endpoint first. Telemetry headers usually hold a collector
API key, so they're removed whenever a profile is shared (QR code, link, clipboard, export) and
should come from MDM. Only the menu bar emits events today; the iOS app, CLI, and MCP server don't.

### The remote receiver

[`baobuddy-receiver`](../receiver/README.md) checks each token with OpenBao before installing it, never follows
redirects, validates `lookup-self` JSON envelopes and required TTL fields, and keeps the token file
and `.grant.json` expiry metadata whenever OpenBao returns an ambiguous error (`missing client token`,
generic `permission denied`, non-canonical prose, or malformed HTTP 200) instead of confirmed
invalidity. It can't tell where a valid token came from: any key in its `authorized_keys` can
install one. `allowed_policies` and `required_meta` narrow what it accepts, but token metadata is
written by whoever minted the token. Its forced-command sandbox is OpenSSH's `restrict`; the
systemd hardening applies only to the cleanup timer.

### Receiving grants on the Mac

Using a Mac as the remote host (see [Receive grants approved on your iPhone](MAC.md#receive-grants-approved-on-your-iphone)) adds these trust points.

- **Remote Login is a new open port.** SSH on port 22 accepts connections from anything on the network that can reach the Mac. Allow key logins only (`PasswordAuthentication no`), allow only your own user, and keep the Mac off networks you don’t control or behind your VPN.
- **The phone’s key can run one command.** `receive-setup` writes the key with `command="…/BaoBuddyHelper receive --profile <id>",restrict`, so it gets no shell, forwarding or terminal. The client can still choose among the receiver’s words (`status`, `tasks`, `install`, `revoke`), as on any [remote receiver](#the-remote-receiver). The key isn’t presence-gated, as described in [The SSH delivery key isn’t presence-gated](#the-ssh-delivery-key-isnt-presence-gated).
- **The receiver still checks the server.** It validates each token with OpenBao or Vault, requires `on=remote` metadata and applies the profile’s maximum lifetime. It doesn’t set `allowed_policies`, so the token role on the server decides which policies can arrive.
- **The store socket accepts only the same user.** The menu bar app listens on `~/.config/baobuddy/receiver.sock` (mode 0600 in a 0700 directory) and answers only a peer whose user id matches. A process running as you can still use it, so it can read or replace the grant stored for a saved profile without the Keychain prompt another app would get. That is the same user-level exposure as any [local grant](#limitations-on-macos): the stored token is readable by the processes that can read a grant approved on the Mac.
- **SSH certificates and push tokens aren’t accepted on this path.** The receiver refuses an install that carries either one, and `pubkey` returns an error.
- **If BaoBuddy isn’t running, the grant is refused.** There is no fallback that writes the Keychain from the SSH session.

The built-in listener (`receive-setup --listener`) replaces Remote Login with an SSH server inside the menu bar app. It changes these points:

- **It is an open port too.** While BaoBuddy runs with the listener on, port 22622 (or the port you chose) accepts connections on every network the Mac joins. Before a client signs in, it reaches the SSH version exchange, key exchange and authentication request. That code ([swift-nio-ssh](https://github.com/apple/swift-nio-ssh)) runs in the menu bar app’s process, which also holds Keychain access, so a parsing flaw there reaches more than a flaw in a separate `sshd` would. The listener accepts public keys only, closes a connection after 3 failed sign-ins or 10 seconds without one, keeps a connection at most 90 seconds, and allows 8 connections at once.
- **A registered key can do what the forced command allows, and no more.** It gets one session with one `exec` request; terminals, shells, environment variables, subsystems and forwarding are refused. The app runs `BaoBuddyHelper receive --profile <id>` without a shell, with only `HOME`, `USER`, `LOGNAME`, a fixed `PATH`, `TMPDIR` and the command in `SSH_ORIGINAL_COMMAND`, and passes no other open files. The receiver uses only the command’s first word. Input is limited to 1 MiB, the command to 256 bytes, each output stream to 1 MiB, and the run to 60 seconds before the process is stopped.
- **The host key stays on the Mac.** It is an ECDSA P-256 key made in the Secure Enclave, with its reference saved in the login Keychain (service `com.northcutt.baogrant.ssh`, account `ssh-listener-host-p256`). Where there is no Secure Enclave, it is a software Ed25519 key in the same service (account `ssh-listener-host-ed25519`), which a process that can read your Keychain items can copy. The key can be used after the first unlock, so the listener answers while the screen is locked.
- **`listener.json` is as trusted as `authorized_keys`.** Whoever can write it can register a key. BaoBuddy ignores it unless it’s a regular file you own that no one else can write, and it writes the file with mode 0600 in a 0700 directory. A process running as you can still change it, as it can change `authorized_keys`.

### Credential extensions

Selected [extensions](EXTENSIONS.md) are part of the approved scope (sheet, biometric prompt, JWT `scope`). They're
called with the grant token, so the server's policy on the grant decides what they reach, and
their leases end with the grant (checked against OpenBao: revoking the sign-in token leaves them,
revoking the grant by token or accessor removes them). Validation rejects control-plane endpoints
(`sys/`, `auth/`, `identity/`, `cubbyhole/`), a `root` policy, and responses that carry a token.
Limits: the server sees only the policies, not which extension the user picked; credentials
without a lease (STS sessions, unleased PKI certificates) outlive a revoked grant until their own
TTL; and local copies sit in the login keychain with the same same-user exposure as the grant.

### Scoped grants

[Scoped grants](SCOPES.md) narrow what a grant carries. They add input from links and agents, so
these checks apply:

- A link or an agent may name only catalog policies (read or write) and names that match a
  profile pattern. A pattern needs three literal characters before its first `*`, so `*` alone is
  refused. A matching name is "uncatalogued": the screen warns, shows the raw name, and the
  request is elevated. The server's token role, not the pattern, decides whether it exists.
  `root` and `default` are refused everywhere, and an empty policy list is never sent, because a
  role with `allowed_policies` would answer it with all of them.
- A command is untrusted text. It is limited to printable ASCII, 256 bytes, no `WHY=`. It is
  shown in full on the approval screen (the only place Face ID users see it), appears in the
  Touch ID prompt on the Mac and the signed `scope` claim,
  and is compared byte for byte with the certificate the server returns. The check fails closed:
  the certificate isn't delivered and the grant is revoked.
- The SSH role decides what it signs. An empty `allowed_critical_options` allows any option, and
  a request with no `extensions` gets the role's `default_extensions`, so the app can't ask for
  none. That is why the certificate is checked, and why a role whose defaults include a
  forwarding extension makes every command grant fail until it is fixed.

Limits: a fixed command limits what is started, not what that program can do (`docker exec -it
x sh` is a shell); a grant can't be narrower than one stored item; every process on the
receiving account can use an active grant or certificate; an app from before this feature
reads `POLICIES=none` in a catalog profile as "no policies given" and uses the defaults, which
is why BaoBuddy's links name the no-secrets policy instead.

### Concurrent admin changes

Device-key changes read, merge, and write the JWT mount's config. OpenBao offers no
compare-and-set for auth config, so two admins changing keys at the same moment can overwrite each
other. A failed read never writes.

## Recommended server configuration

`bao-buddy server-setup` applies these settings. If you configure the server by hand, match them:

- `granter` policy: `create`/`update` on `auth/token/create/<role>`; `update` on
  `auth/token/revoke`, `auth/token/revoke-accessor`, and `auth/token/revoke-self`; optionally
  SSH signing and a GitHub token path. No `sudo`, and no access to secrets.
- JWT role: `token_no_default_policy=true`, `token_ttl=2m`, `token_max_ttl=2m`,
  `expiration_leeway=5`, `not_before_leeway=5`, `clock_skew_leeway=5`, `bound_subject`,
  `bound_audiences`, `claim_mappings` for `device` and `scope`, and `token_bound_cidrs` where you can.
- Token role: small `allowed_policies`, `disallowed_policies=root`, `orphan=true`,
  `renewable=false`, and `token_explicit_max_ttl` set to the longest grant you accept.
- One JWT mount per person.
- Put secret paths in the policies a grant can carry, never in the `granter` policy. Give each
  credential extension its own policy and list it in `allowed_policies`.
