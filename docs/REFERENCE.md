# BaoBuddy configuration reference

**Applies to:** iPhone app, Mac app, Receiver

Use this page to look up the profile format, the Mac CLI’s commands, deep links, and the remote SSH protocol. It’s for people setting up or operating BaoBuddy. For a first install, follow [Set up BaoBuddy](SETUP.md). The server configuration is in [Prepare your server](SERVER.md), and app installation is in the [iPhone](IPHONE.md) and [Mac](MAC.md) pages. To build, test, or release BaoBuddy, see [Contributing](../CONTRIBUTING.md). If something fails, see [Troubleshooting](support.md).

## Profile JSON

**Applies to:** iPhone app, Mac app

A version 1 profile tells BaoBuddy which server, policies, and roles to use. To load one on the iPhone, open **Settings → Add Server → Import Profile JSON…** and paste it. You can import several profiles and switch between them from the **Server** menu at the top right of the **Grants** tab. On the Mac, use **Settings → Servers → Add Server → Import Profile JSON…** or `bao-buddy import-profile` ([CLI commands](#cli-commands-bao-buddy)). Managed deployments can push profiles with [MDM](ENTERPRISE_AND_COMPLIANCE.md#6-mdm-deployment-jamf-kandji-intune).

### Minimal standalone profile (custom dynamic policies, Direct Token mode)

```json
{
  "version": 1,
  "name": "Production OpenBao",
  "openbao": {
    "address": "https://openbao.example.com:8200",
    "ca_pem": "",
    "jwt_auth": {
      "mount": "jwt-alice",
      "role": "granter",
      "issuer": "bao-granter",
      "audience": "baobuddy://openbao.example.com:8200/auth/jwt-alice",
      "subject": "alice"
    },
    "token_roles": {
      "local": "grant-alice"
    },
    "grant_policies": [
      {
        "name": "db-readonly",
        "label": "Database Read-Only",
        "description": "Read replica credentials",
        "default_selected": true
      },
      {
        "name": "k8s-deploy",
        "label": "Kubernetes Deploy",
        "description": "Deploy workloads to production",
        "elevated": true
      },
      {
        "name": "terraform-apply",
        "label": "Terraform State Write",
        "elevated": true
      }
    ],
    "max_hours": 12
  }
}
```

### Full profile with remote SSH delivery, SSH certificates, and restricted keys

```json
{
  "version": 1,
  "name": "Team Lab",
  "openbao": {
    "address": "https://openbao.example.com:8200",
    "ca_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----",
    "jwt_auth": {
      "mount": "jwt-alice",
      "role": "granter",
      "issuer": "bao-granter",
      "audience": "",
      "subject": "alice"
    },
    "token_roles": {
      "local": "grant-alice",
      "remote": "grant-alice-remote"
    },
    "policies": {
      "read": "secrets-read",
      "write": "secrets-write",
      "key_prefix": "secrets-key-",
      "key_write_suffix": "-write"
    },
    "max_hours": 12,
    "keys": [
      { "name": "cluster", "item": "cluster" }
    ],
    "ssh": {
      "role": "ops",
      "hosts": [
        { "name": "docker", "user": "root", "principal": "root-docker" }
      ]
    },
    "github_token_path": "github/token/push"
  },
  "remote_target": {
    "name": "Agent VM",
    "host": "agent-vm.example.com",
    "port": 22,
    "user": "granter",
    "host_key": "ssh-ed25519 AAAA..."
  }
}
```

*(Leaving `"audience": ""` — or omitting it — automatically derives the trust-domain-bound `baobuddy://...` audience from `address`, `namespace`, `mount`, `ca_pem`, and `mtls_client_identity`, matching `bao-buddy server-setup` and OpenTofu so you never have to hand-compute `?pin=` or `?mtls=` hashes; `bao-buddy export-profile` also writes the exact derived value. Non-`baobuddy://` custom audiences are preserved verbatim for external JWT roles. Legacy `t3_granter` and `token_roles.mac` / `token_roles.t3` keys are still read. Imported profiles are validated: `https://` only, plain-text names and labels, unique policy/key/host names, and a pinned `host_key` for any remote target.)*

`github_token_path` points at a server-side GitHub token endpoint, such as a [vault-plugin-secrets-github](https://github.com/martinbaillie/vault-plugin-secrets-github) permission set, so the GitHub App private key never leaves the server. The older `github_app_item` setting still works but reads the App private key into the client. See the [threat model](THREAT_MODEL.md#github-push-tokens) before using it.

### Scoped grant settings

**Applies to:** iPhone app, Mac app

These optional keys let a profile grant one secret, or one command, at a time. A profile that omits them behaves as before. They're written only when set. [Scoped grants](SCOPES.md) explains how to set up the server side.

| Key | Type | Rule |
| --- | --- | --- |
| `grant_policies[].group` | string | Plain text, at most 64 characters. The app groups entries by it |
| `grant_policies[].write` | policy name | The policy that adds write access to the same thing. It must differ from `name`. Choosing "read and write" puts both on the token. A selected write policy always makes the request elevated |
| `grant_policies[].path` | string | Plain text, at most 256 characters. What the policy covers, such as `kv/lab/unifi-iac`. Display only: it is never used to build a request |
| `grant_policy_patterns` | list of globs | At most 16. `*` is the only wildcard, and each pattern has at least three literal characters before the first `*`. A requested policy that isn't in the catalog is accepted when it matches one. The app marks it as not in the catalog and treats the request as elevated. The server's token role decides whether it is allowed |
| `no_secrets_policy` | policy name | A policy that grants nothing. `POLICIES=none` selects it, and the request must also use SSH, `PUSH=1` or an extension. It can't be in the catalog |
| `personal_token_policies` | list of policy names | At most 64 catalog names or write policies. A 15-minute `personal-token` carries exactly these instead of the default-selected entries |
| `bundles[]` | `id`, `label`, `description`, `request` | At most 32. A named, pre-written request. `id` is unique ignoring case, `label` is at most 64 characters, `description` at most 256, and `request` has no `WHY=` or `BUNDLE=` |
| `ssh.commands` | `allowed`, `off`, `required` | Whether an SSH request may carry `CMD=` (`allowed`, the default), may not (`off`), or must (`required`) |

Across the catalog, every `name` and every `write` is unique ignoring case, and none is `root` or `default`. `grant_policy_patterns` and `no_secrets_policy` need a non-empty `grant_policies`. The profile `version` stays 1, and a client that doesn't know a key ignores it.

## CLI commands (`bao-buddy`)

**Applies to:** Mac app

The CLI is part of the Mac app. To install it, see [Set up the Mac app](MAC.md#install-the-mac-helper). `bao-buddy help` prints the usage summary.

### One-time setup

```bash
bao-buddy import-profile < profile.json # saves profile to ~/.config/baobuddy/profiles.json
bao-buddy init                          # creates server-scoped Secure Enclave P-256 key, prints PEM
bao-buddy pubkey                        # prints server-scoped PEM public key for OpenBao JWT auth
bao-buddy ssh-key                       # Secure Enclave SSH key for remote delivery (optional)
```

### Daily use

```bash
bao-buddy grant --on local --hours 2 --why "terraform plan"
bao-buddy grant --on remote --hours 2 --ssh docker --why "inspect logs"
bao-buddy grant --on local --hours 1 --ext db-creds --why "migration"   # credential lands in the Keychain
bao-buddy grant --on remote --ssh docker --cmd="docker ps" --why "list containers"   # one command, no shell
bao-buddy grant --policies item-lab.unifi-iac --why "read the router config"          # one stored item
bao-buddy grant --on remote --bundle deploy --why "release 42"                       # a pre-written scope
bao-buddy exec -- bao kv get secret/app # runs one command with this Mac's grant
bao-buddy revoke --on remote            # revokes through OpenBao by accessor, then cleans up the host
bao-buddy personal-token --why "quick check"   # prints a 15-minute token: for you, never for an agent
bao-buddy status
open /Applications/BaoBuddyHelper.app   # or `bao-buddy menubar` for the live menu bar icon
bao-buddy health                        # reachability, TLS pin, and seal state
bao-buddy profile list                  # also: profile use|show|remove NAME
```

`bao-buddy exec [--profile NAME | --profile-id ID] -- COMMAND [ARGS...]` is the way to use a local grant. It reads the grant from the Keychain and runs the command with `BAO_TOKEN` and `VAULT_TOKEN` set to the token, and `BAO_ADDR` and `VAULT_ADDR` set to the profile's server. Any address already in your environment is replaced, so the token only goes to the server that issued it. `BAO_NAMESPACE` and `VAULT_NAMESPACE` match the profile's namespace, or are removed when it has none. Everything after `--` is passed to the command unchanged. There's no Touch ID prompt and no network call, and the token is never printed.

`exec` exits with 3 when no grant is saved for the profile (the command doesn't run), 2 for a usage error, and 127 or 126 when the command can't be found or started. Otherwise the exit status is the command's.

You can still read the token with `security find-generic-password -s openbao-grant.<binding> -w`, but `security` isn't the app that saved it, so macOS asks for your login keychain password, and asks again for each new grant. Extension credentials (`openbao-grant-artifact.<binding>`) are read with `security` for now.

### Temporary access for a local agent

The [agent setup guide](../examples/agent-prompts/README.md) covers the stdio MCP flow. The agent calls `baobuddy_request_access`, waits on that call and uses the returned `exec_prefix` only after approval. Its form is `bao-buddy agent-exec GRANT_ID PROFILE_ID -- COMMAND [ARGS...]`. The helper supplies its executable path. This command uses the named request's Keychain entry and checks it online before starting the child with the same environment variables as `exec`. Missing, inactive or unverifiable grants stop execution.

Use `minutes` for 15, 30 or 45 minutes, or `hours` for whole hours up to the profile maximum. Supply only one duration. The request expires after 90 seconds. The MCP call waits while you review on the Mac or a [paired phone](../examples/agent-prompts/README.md#approve-on-a-paired-iphone). Only the exact request can resume the agent.

Call `baobuddy_end_access` with the returned `grant_id` on the same connection. The ordinary `status`, `exec` and `revoke` commands operate on shared grants only.

### Receiving grants on this Mac

```bash
pbpaste | bao-buddy receive-setup --key - --profile "My Vault" --listener                # built-in listener, port 22622
bao-buddy receive-setup --key - --profile "My Vault" --listener --port 40022 < key.pub   # change the listener's port
bao-buddy receive-setup --key - --profile "My Vault" --listener --remove < key.pub       # remove that key
bao-buddy receive-setup --key "ssh-ed25519 AAAA… iphone" --profile "My Vault"            # Remote Login: authorize a key
pbpaste | bao-buddy receive-setup --key - --profile "My Vault"                           # read the key from stdin
bao-buddy receive-setup --key - --profile "My Vault" --remove < key.pub                  # remove that key's line
```

With `--listener`, `receive-setup` registers the key with the menu bar app's built-in SSH listener instead of `~/.ssh/authorized_keys`. It turns the listener on, makes sure the listener's host key exists, tells the running app, and prints whether the app is listening and the values to enter on the iPhone. `--port N` (1024–65535) changes the port; without it, the port stays as it was, and the default is 22622. With `--remove`, it removes the key, and turns the listener off when no keys remain. The listener needs no Remote Login, and works only while BaoBuddy runs.

The listener's settings are in `~/.config/baobuddy/listener.json` (mode 0600):

```json
{
  "enabled" : true,
  "keys" : [
    { "comment" : "iphone", "key" : "ssh-ed25519 AAAA…", "profile_id" : "<profile id>" }
  ],
  "port" : 22622
}
```

Each key signs in as exactly one profile. BaoBuddy reads the file on every sign-in, so a removed key stops working at once. It ignores the file unless it's a regular file you own that no one else can write. The app reports its state in `~/.config/baobuddy/listener-state.json`.

Without `--listener`, `receive-setup` adds a `command="…",restrict` line for the key to `~/.ssh/authorized_keys`, checks whether Remote Login answers on this Mac, and prints the values to enter for this Mac as a remote host on the iPhone. Without `--profile` it uses the active profile. See [Receive grants approved on your iPhone](MAC.md#receive-grants-approved-on-your-iphone). The line it writes runs `bao-buddy receive`, and the bundled receiver runs `bao-buddy receiver-store`. SSH and the receiver start those two commands; don’t run them by hand.

### Server administration

These commands set up the server and register devices. See [Prepare your server](SERVER.md#from-a-mac-with-bao-buddy) for how to use them.

| Command | What it does |
| --- | --- |
| `server-setup` | Sets up the granter policy, token role, and ES256 JWT auth |
| `device add`, `device list`, `device remove` | Registers, lists, and removes device public keys |
| `export-profile` | Prints a version 1 profile JSON; `--save`, `--copy`, and `--qr` also save, copy, or show it |
| `scopes plan`, `scopes apply` | Writes one policy per stored KV item (names only, never values), adds `item-*` to the token role's `allowed_policies_glob`, and merges the entries into the saved profile. `plan` changes nothing. See [Scoped grants](SCOPES.md#quick-path-bao-buddy-scopes) |

## Deep links (`baobuddy://`)

**Applies to:** iPhone app, Mac app

External tools, chat bots, or scripts can open the BaoBuddy approval sheet directly with a pre-filled request:

```text
baobuddy://grant?r=HOURS%3D2%20POLICIES%3Ddb-readonly,k8s-deploy%20WHY%3Drelease%20v1.4
```

Query parameters:
- `profile_id` *(optional)* — exact saved server profile ID (preferred; takes precedence over `profile`).
- `profile` *(optional)* — matches a saved server profile by `id` or unambiguous case-insensitive `name`. Defaults to the currently active server.
- `server`, `mount`, `namespace` *(optional)* — verified against the resolved profile (conflicting hints are rejected; used for exact cross-device matching when a link generated on Mac opens on iPhone).
- `target` *(optional)* — `local` or `remote`. Defaults to `remote` when the profile has a remote target.
- `remote_target_id` / `remote_target` *(optional)* — exact remote target ID or unambiguous name; an unknown or ambiguous target is an error.
- `r` — space-separated canonical grant parameters:
  - `HOURS=<1..max_hours>`
  - `POLICIES=<p1,p2>` (listed in the profile's `grant_policies`, as a `name` or a `write` policy, or matching a `grant_policy_patterns` entry; links can't name policies for a profile without that catalog). `POLICIES=none` selects the profile's `no_secrets_policy` and must come with `SSH=`, `PUSH=1` or `EXT=`. Nothing is added for you: `POLICIES=x-write` puts only `x-write` on the token
  - `WRITE=1` (standard read/write mode)
  - `KEYS=<k1,k2>` (restricted keys in standard mode)
  - `SSH=<host1,host2>` (hosts defined in `openbao.ssh.hosts`)
  - `PUSH=1` (1-hour GitHub App push token when `github_token_path` or `github_app_item` is configured)
  - `EXT=<id1,id2>` (enabled [credential extensions](EXTENSIONS.md) to mint with the grant)
  - `CMD=<command>` (with `SSH=`: limits the SSH certificate to this one command; takes the rest of the line, so it goes after every other word and before `WHY=`; 1 to 256 bytes of printable ASCII; see [Scoped grants](SCOPES.md#fixed-ssh-commands))
  - `BUNDLE=<id>` (a bundle from the profile, which expands to its own request; combine only with `HOURS=` and `WHY=`)
  - `WHY=<reason>` (sanitized, max 120 chars, recorded in OpenBao token metadata & audit log)

A command, or any other value with `&`, `=`, `+`, `%`, quotes or `;`, must be percent-encoded in the link. BaoBuddy's own links encode everything except letters, digits and `-._~`.

Every link is validated against the local profile and shown in the **Approve Grant** sheet, which lists each policy and SSH login and shows a command in full. BaoBuddy never approves on its own or asks for biometrics until you tap **Approve**. A link's `profile` applies to that approval only: it never changes your active server, and a `profile` that isn't set up is an error rather than a fallback to another server. Links that arrive while an approval is in progress are ignored.

### Agency workspace requests

See [Review an Agency workspace request](AGENCY.md) for setup, approval, and revocation on Mac or iPhone. **Every workload in the named workspace can use the grant.** Compare the workspace, request ID, reason, read or write access, duration and receiver with Ops before approving. A link can come from anyone. Only the Agency gateway can confirm that a matching request is still pending.

For a new installation, have the operator generate a pairing file or QR code with `agency-pair`. Check the server address and verify the receiver fingerprint independently. Import the unique `Agency-<site>` profile in Servers and register each device’s public keys. The v2 request link names the saved read policy and, for an elevated request, the write policy. Both must match the saved profile. Links carry no issuer URL, receiver override or credential. A catalog of arbitrary policies cannot be substituted for an explicit mapping. The workspace gets a short-lived remote grant. The agent on a paired Mac uses a separate flow.

For the original deployment, save a unique profile named `Agency` with one SSH receiver and its trusted host key. Register the device's approval and SSH keys. Use the standard `policies` mapping with `read` set to `lab-read` and `write` set to `lab-write`. Omit `grant_policies`. Use the remote token role configured for the Agency host. The issued token must have exactly the requested policies, plus optional `default`. Use a dedicated profile for these links.

This example requests one hour of read access.

```text
baobuddy://grant?profile=Agency&target=remote&r=HOURS%3D1%20WHY%3Dlab-ops%3A%20agency%20gr-0123456789abcdef01234567%3A%20Check%20health
```

A write request adds `WRITE=1` between the duration and reason.

```text
HOURS=1 WRITE=1 WHY=lab-ops: agency gr-0123456789abcdef01234567: Check health
```

- Send only `profile=Agency`, `target=remote` and one percent-encoded `r`. Use whole hours from 1 through 12 within the profile limit. Additional selectors, scope flags and changes to the saved profile invalidate the review.
- The reason starts with a lowercase DNS label of up to 63 characters, then `: agency gr-`, 24 lowercase hexadecimal digits, `: ` and the human reason. Use ASCII letters, digits, single spaces and `.,:;()/_+-#`. The entire value after `WHY=` must fit in 120 bytes without trimming or filtering.
- BaoBuddy checks the policies, lifetime, orphan and renewal flags, and any echoed metadata in the mint response. A failed check stops delivery and triggers revocation. The receiver gets the original three-line format with empty certificate and push fields. Only Agency performs `lookup-self` with the issued token, which may be restricted to the gateway’s IP. The gateway must check `on=remote`, the entire decoded request in `scope`, the entire prefixed reason in `why`, the policies and the remaining lifetime against the pending request.
- **Close** dismisses the review locally. Use Agency Ops to deny, cancel, follow the request or end workspace access. Delivery to the receiver alone cannot establish that the waiting agent resumed. The local Mac task inbox and paired iPhone task controls are separate.

## Remote SSH target protocol (optional)

**Applies to:** Receiver, with the iPhone app or the Mac app

When a profile defines `remote_target`, BaoBuddy connects over SSH (`apple/swift-nio-ssh`) using:
- A P-256 client key in the Secure Enclave (`ecdsa-sha2-nistp256`; **Settings → Remote Host SSH Key** on iOS, `bao-buddy ssh-key` on macOS). It can't be copied off the device. It isn't biometric-gated, because status checks run without a prompt.
- Host-key pinning against `remote_target.host_key`. BaoBuddy refuses to connect without a pin.
- A 30-second limit per command. A command that ends without an exit status counts as a failure.

The device that approved a remote grant records its accessor and revokes it through OpenBao (`auth/token/revoke-accessor`), so revoking doesn't depend on the remote host cooperating.

Your remote host's `authorized_keys` can lock that SSH key to a forced-command script implementing five simple commands. The [receiver](../receiver/README.md) implements them. To install it, see [Set up a remote host](../receiver/README.md).

The commands are:

| Command | Stdin | Expected stdout |
| --- | --- | --- |
| `status` | *(none)* | Human-readable status lines (`Secrets: ...`, `SSH: ...`, `Push: ...`) |
| `tasks` | *(none)* | Zero or more active workload lines, or `!` if the task broker is unreachable |
| `pubkey` | *(none)* | `ssh-ed25519 AAAA...` (the remote host's ephemeral SSH key to sign via OpenBao) |
| `install` | 3 lines: `<token>\n<ssh_cert>\n<push_token>\n`, or, when the grant includes [credential extensions](EXTENSIONS.md), one line of JSON: `{"version":2,"token":...,"ssh_cert":...,"push_token":...,"artifacts":[{"name":...,"content":...,"expires_at":...}]}` | `Granted until ...` on success (any other result revokes the minted token, its extension leases, and the push token) |
| `revoke` | *(none)* | Confirmation message after revoking the active grant and deleting local copies |

## Security & privacy model

**Applies to:** iPhone app, Mac app, Receiver, Server

The [threat model](THREAT_MODEL.md) covers what BaoBuddy protects and what it doesn’t. The [privacy policy](privacy.md) covers the data it handles; to report a vulnerability, see [SECURITY.md](../SECURITY.md).
