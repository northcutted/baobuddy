# Set up a remote host (receiver)

**Applies to:** Receiver, with the iPhone app or the Mac app

This page sets up another machine to receive a grant from your iPhone or Mac. Before you start, [prepare your server](../docs/SERVER.md), set up the [iPhone app](../docs/IPHONE.md) or the [Mac app](../docs/MAC.md), and make sure you can administer the remote host.

## When you need the receiver

Install the receiver on a machine where a workload needs credentials. You only need it to send a grant to another machine. Local Mac grants and iPhone Direct Token mode don’t need it.

`baobuddy-receiver` is a small Go program. When your iPhone or Mac connects, the host’s existing SSH service runs it for that request. On install, the receiver checks the token with your OpenBao or Vault server, writes the approved files, and exits. There’s no separate BaoBuddy server to run.

The Mac app includes this receiver. To use a Mac as the remote host, read [Receive grants approved on your iPhone](../docs/MAC.md#receive-grants-approved-on-your-iphone) instead of installing it.

## What must reach what

| From | To | How |
| --- | --- | --- |
| Your iPhone or Mac | The remote host | SSH |
| Your iPhone or Mac | OpenBao or Vault | HTTPS |
| The remote host | OpenBao or Vault | HTTPS |

## Install the binary

On the destination, from a source checkout, use Go 1.24 or later and Make. The receiver uses the Go standard library.

```bash
cd receiver
make build
sudo install -m 0755 baobuddy-receiver /usr/local/bin/baobuddy-receiver
```

For a published receiver build, follow [Verify a release binary](#verify-a-release-binary). Build from source if there’s no binary release for your system.

## Create the receiver account

Create a dedicated SSH login named `granter`, with its own group and home directory. It needs a shell that can execute the SSH forced command and no administrative privileges.

## Configure the receiver

As an administrator, create `/etc/baobuddy`. On a fresh host, install [config.example.json](deploy/config.example.json) there as `receiver.json`, owned by `root:granter` with mode `0640`. Keep existing configurations when upgrading.

Set `openbao_addr` to the server’s HTTPS address. Set `namespace` if you use one. Point `ca_cert_path` at the trusted PEM, or omit the setting to use system roots. Set `allowed_policies` to the policies intended for this workload. The example uses `app-read`. Leave `required_meta.on` set to `remote`, so the host accepts only grants minted for remote delivery. See the [configuration reference](#configuration-reference).

## Create the state directory

On Linux with systemd, install [the tmpfiles entry](deploy/baobuddy-receiver.tmpfiles.conf) as `/etc/tmpfiles.d/baobuddy-receiver.conf` and run `sudo systemd-tmpfiles --create /etc/tmpfiles.d/baobuddy-receiver.conf`. This recreates `/run/baobuddy` after a reboot. On macOS or FreeBSD, choose a `state_dir` owned by `granter` with mode `0750`.

On systemd hosts, the optional cleanup [service](deploy/baobuddy-receiver-cleanup.service) and [timer](deploy/baobuddy-receiver-cleanup.timer) sweep expired files.

## Authorize the device’s SSH key

Each device that sends grants has its own SSH key. It is separate from the approval key registered with your server. In the receiver account’s `~/.ssh/authorized_keys`, append one line per approving device. Replace the example key below with that device’s full public key. Keep the command and restrictions on the same line as the key. Give the account ownership of `.ssh` (mode `0700`) and `authorized_keys` (mode `0600`).

```text
command="/usr/local/bin/baobuddy-receiver --config /etc/baobuddy/receiver.json",restrict ecdsa-sha2-nistp256 AAAA... baobuddy-mac
```

### From the Mac app

On the Mac, run this and copy the public key it prints.

```bash
/Applications/BaoBuddyHelper.app/Contents/MacOS/BaoBuddyHelper ssh-key
```

It creates a Secure Enclave key if there isn’t one yet. The app also shows it under **Settings → Hardware Keys → Remote Host SSH Key**.

### From the iPhone app

The **Remote Host SSH Key** section appears in **Settings** once a server has a remote target. [Add the remote target](#add-the-target-on-the-iphone) first, then:

1. Open **Settings → Remote Host SSH Key**.
2. Tap **Create Secure Enclave SSH Key**.
3. Tap **Copy SSH Public Key** and move the key to the remote host.

If you added the server with **Guided Server Setup…**, the **Authorize Remote SSH Delivery** step creates and copies the same key.

## Pin the host’s SSH key

At the host’s trusted console, read its public host key (for example, `/etc/ssh/ssh_host_ed25519_key.pub`). Move that public key to your Mac or iPhone. You’ll put it in the server profile. Pinning it tells BaoBuddy which SSH server to trust, and BaoBuddy refuses to connect without a pin.

## Add the remote target to the server profile

Use the same server address, TLS settings, mount, and subject as your existing profile. The device then uses the same approval key. The server’s token role must allow the policies you plan to send.

### Add the target on the Mac

Save the host key on the Mac as `runner-host-key.pub`. In a Bash shell with [the server details set](../docs/SERVER.md#set-the-server-details) and `helper` pointing at your CLI, replace the example hostname and save a remote profile.

```bash
"$helper" export-profile --name "Build runner" --mount "$mount" --subject "$subject" \
  --policies "$policy" --max-hours 1 --ssh-host runner.example.com \
  --ssh-user granter --ssh-host-key "$(cat runner-host-key.pub)" --save
```

`--ssh-port` sets a port other than 22, and `--ssh-name` sets the name shown for the host. In the app’s server form, the same settings are under **Remote SSH Target (Optional)**.

### Add the target on the iPhone

You can [enter the target by hand](#enter-it-on-the-iphone) or [send it from a Mac as a QR code](#send-it-from-a-mac-as-a-qr-code).

#### Enter it on the iPhone

Add a server with **Settings → Add Server → Add Server Manually…** and fill in the same fields as [your first server](../docs/IPHONE.md#3-add-your-server), with a different **Display Name**. Then, under **Remote SSH Target (Optional)**:

1. Turn on **Deliver Grants Over SSH**.
2. Enter a **Target Name**, the **Host or IP**, the **Port**, and the **SSH User** (`granter`).
3. Leave **Remote Token Role** empty to use the same token role as your other grants.
4. Paste the host key into **Pinned SSH Host Key**.
5. Tap **Save**.

Adding a second server keeps your Direct Token server. A server with a remote target sends its grants to that host.

#### Send it from a Mac as a QR code

Run the Mac `export-profile` command above with `--qr` in place of `--save`. On the iPhone, open **Settings → Add Server → Scan Pairing QR Code…**, scan it, check the details, and tap **Import**.

## Run the receiver’s checks

On the destination, run `doctor` as the receiver account.

```bash
sudo -u granter /usr/local/bin/baobuddy-receiver --config /etc/baobuddy/receiver.json doctor
```

It checks the configuration, the state directory’s permissions, the connection to your server, and any local log or metrics files. Correct any errors before sending credentials. For a separate workload account, also [share credentials with a workload](#share-credentials-with-a-workload). `doctor` doesn’t test your SSH setup.

## Approve a first remote grant and check it

### With the Mac app

```bash
"$helper" status --profile "Build runner" --on remote
"$helper" grant --profile "Build runner" --on remote --hours 1 \
  --policies "$policy" --why "Let the runner read its configuration"
"$helper" status --profile "Build runner" --on remote
```

The first `status` checks the SSH connection. After the grant, check the remote grant’s expiry in the status output. In the menu bar window, choose the host as the target under **New Grant**.

### With the iPhone app

1. On **Grants**, select the remote server from the **Server** menu. The new grant section is headed **New Grant for** and the host’s name.
2. Choose **1h** and the policy, then tap **Review & Approve**.
3. Check the target and the policy names, then approve.
4. Check the **Active Grant** and its remaining time. Pull down on the **Grants** tab to refresh.

### Check the files on the host

With the example receiver configuration the token is at `/run/baobuddy/token`. From the workload account, run `test -r /run/baobuddy/token && echo readable` to check access without printing the token.

## Revoke and clean up

Revoke from the device that approved the grant. On the iPhone, tap **Revoke Grant** and confirm. On the Mac:

```bash
"$helper" revoke --profile "Build runner" --on remote
"$helper" status --profile "Build runner" --on remote
```

The approving device can revoke the token even if the remote host is offline. Removing the files on the host needs the host. If cleanup fails, restore connectivity or file permissions and retry. The receiver can report a cleanup error after the token has already been revoked. A grant approved on another device can only be revoked by that device, by the remote host, or by an admin.

## Share credentials with a workload

Use separate accounts for the receiver and the workload. Create a dedicated group for credential readers and add both accounts to it. Set `file_mode` to `"0640"` and `file_owner_gid` to that group’s numeric GID. Give the group traversal through the delivery path. On Linux, for a group named `app-readers`, the tmpfiles entry is `d /run/baobuddy 0750 granter app-readers -`. Keep the configuration file in the receiver’s private group.

Use receiver-owned directories, or root-owned directories that grant write access specifically to the receiver. The receiver owns the credential files. Workload accounts need read access to credentials and traverse access to their directories. Keep parent directories and any inherited ACLs under administrator or receiver control. The receiver writes its grant metadata with mode `0600`.

Earlier builds accepted `0620` and `0660`. Change either setting to `0600` or `0640` before upgrading. If workloads could write an existing token or grant record, revoke the original grant by its OpenBao accessor and retire the old delivery files before installing a fresh grant. Changing the mode alone cannot establish who last wrote the file.

## Keep credentials in an external store

By default the receiver writes the grant to files. Set `credential_store_command` when the grant belongs in storage that the receiver can't write itself, such as a keychain. The receiver then passes the grant to your command and writes no grant files. The BaoBuddy Mac app uses this to keep delivered grants in the Keychain.

The value is the command and its arguments as an array of strings. The first element must be an absolute path.

```json
"credential_store_command": ["/usr/local/libexec/baobuddy-store"]
```

You can't combine it with `token_path`, `ssh_cert_path`, `push_token_path`, `ssh_pubkey_path`, or a non-zero `file_owner_gid`. The receiver still uses `state_dir`, with the same ownership requirements, for its lock and for a record of the stored token's digest and expiry. The record holds no secret. With it, an expired grant is removed from the store even when OpenBao can't be reached. Without `ssh_pubkey_path`, `pubkey` returns an error. Revoke the active grant before switching a host between files and an external store, because the receiver doesn't move or remove a grant kept the other way.

An external store holds a token and extension credentials. The receiver refuses an install that carries `ssh_cert` or `push_token`, before it contacts your server or runs the command. Turn off SSH certificate and push token delivery for this host.

### The store command

The receiver runs the command directly, without a shell, once for each operation. It writes one JSON object and a newline to standard input, then closes it. The command writes one JSON object to standard output and exits with status 0. Secrets are passed only through these two pipes, never in arguments or environment variables. The command inherits the receiver's environment. `version` is `1`.

`put` replaces the stored token and the whole set of extension credentials. `expires_at` is a Unix time no later than the token's expiry. A credential with no expiry of its own gets the token's expiry. The command removes each credential when its expiry passes.

```json
{"version":1,"op":"put","token":"<token>","artifacts":[{"name":"<name>","content":"<content>","expires_at":1800000600}]}
```

Respond with the token this call replaced, or an empty string. The receiver revokes a replaced token that differs from the new one. If that revocation fails, the install succeeds with a warning.

```json
{"previous_token":""}
```

`get` reports what is stored. An empty `token` means nothing is stored.

```json
{"version":1,"op":"get"}
```

```json
{"token":"<token>","artifacts":["<name>"]}
```

`delete` removes the token and its extension credentials, but only if the stored token equals the one in the request. If nothing is stored, or the stored token is different, change nothing and still report success.

```json
{"version":1,"op":"delete","token":"<token>"}
```

```json
{}
```

`status` and `cleanup` delete the stored grant only when your server reports that the token is invalid. `revoke` deletes it only after your server confirms that the token is revoked or invalid. Otherwise the grant stays stored so you can retry. `status` always reports no SSH certificate and no push token. `doctor` runs `get` once to check the command.

### Store failures

Each run has 10 seconds, within the receiver's 20-second command budget. On timeout the receiver kills the command's process group. An operation fails on any of these:

- the command can't be run, or exits with a non-zero status
- the run times out
- the response isn't a single JSON object, or has a field not shown above
- standard output exceeds 64 KiB
- `get` returns a malformed token

The error includes the first line the command wrote to standard error, from at most the first 4 KiB, with control characters removed. It never includes standard output. Don't write secrets to standard error: this line can reach the SSH client and your logs. The receiver drops the line if it contains the token sent in the request, but it can't recognize other secrets.

Apply `put` completely or not at all, so a failed `put` leaves the previous grant in place. When `put` fails, the install fails and the approving device revokes the new token. If the command times out after it has already stored the grant, the next `status` or `cleanup` deletes the revoked token. The receiver never learns which token that `put` replaced, so a replaced grant stays valid until it expires or you revoke it.

## Verify a release binary

Receiver releases carry five builds: Linux and macOS for amd64 and arm64, and FreeBSD for amd64. In an empty directory, set the version to a published `receiver-v*` tag’s numeric version and select the asset for your host. This example verifies and installs Linux amd64.

```bash
version=0.1.0
asset="baobuddy-receiver-${version}-linux-amd64"
repo=northcutted/baobuddy
workflow="$repo/.github/workflows/release-receiver.yml"
gh release download "receiver-v${version}" --repo "$repo" --pattern "$asset" --pattern SHA256SUMS.txt &&
  gh attestation verify SHA256SUMS.txt --repo "$repo" --signer-workflow "$workflow" &&
  gh attestation verify "$asset" --repo "$repo" --signer-workflow "$workflow" &&
  shasum -a 256 "$asset" | grep -Fx -f SHA256SUMS.txt &&
  sudo install -m 0755 "$asset" /usr/local/bin/baobuddy-receiver
```

## What happens to existing credentials?

The receiver checks the token with `lookup-self` before installing it. It rejects redirects, renewable or non-orphan tokens, batch tokens, and grants that exceed the configured lifetime. It also checks any configured policy and metadata restrictions.

When you replace a grant, the receiver stages the new files first. A failed install restores the previous files. If the process exits partway through publication, the next locked receiver command recovers the grant. Bring an unavailable delivery mount back at the original path before retrying. Revoke the active grant before changing delivery paths. A workload reading several files separately can see a replacement in progress.

When you revoke, a disk error can leave files behind after the issuer has invalidated the token. The receiver reports the error. Restore filesystem access and retry cleanup.

## Configuration reference

The configuration is a JSON file, read from `/etc/baobuddy/receiver.json` unless you pass `--config`. Unknown keys are an error. Start from [config.example.json](deploy/config.example.json).

| Key | Meaning | Default |
| --- | --- | --- |
| `openbao_addr` | The server’s HTTPS base URL. Plain `http://` is allowed for loopback addresses only. | Required |
| `namespace` | Namespace, if your server uses one | None |
| `ca_cert_path` | PEM file of CA or server certificates that replace the system roots | System roots |
| `state_dir` | Absolute path of the directory for the active grant’s files. The receiver account must be able to write to it. | `/run/baobuddy` |
| `token_path` | Where the token is written | `<state_dir>/token` |
| `ssh_cert_path` | Where a signed SSH user certificate is written | `<state_dir>/ssh-cert.pub` |
| `push_token_path` | Where a GitHub push token is written | `<state_dir>/push-token` |
| `ssh_pubkey_path` | The host’s Ed25519 SSH public key, returned by `pubkey` | None |
| `file_mode` | Mode of the grant files: `"0600"` or `"0640"` | `"0600"` |
| `file_owner_gid` | Numeric group for grant files, to share them with a workload | None |
| `max_ttl_seconds` | Longest remaining lifetime accepted for a grant | `86400` |
| `allowed_policies` | If set, every policy on an installed token, other than `default`, must be in this list | Not set |
| `allowed_policy_globs` | Policy names allowed in addition to `allowed_policies`. `*` is the only wildcard. A glob is never a bare `*` and has at least three literal characters before its first `*`, for example `item-*` for per-item policies. A token policy passes when it is in `allowed_policies` or matches a glob. Matching is case-sensitive | Not set |
| `required_meta` | If set, the token’s metadata must contain each of these pairs | Not set |
| `tasks_command` | Command run by `tasks` to list active workloads, one per line | None |
| `credential_store_command` | Command and arguments that keep the grant instead of files. See [Keep credentials in an external store](#keep-credentials-in-an-external-store). | None |
| `service_name` | Name reported in logs and telemetry | `baobuddy-receiver` |
| `audit_log_path` | File for structured JSON audit log lines | None |
| `metrics_file_path` | Prometheus textfile collector path | None |
| `otlp_endpoint` | OTLP/HTTP endpoint for remote telemetry export | None |
| `otlp_headers` | Static HTTP headers for OTLP export | None |

The file can hold collector authentication headers, so keep it readable only by the receiver’s group.

The example accepts the quickstart’s `app-read` policy and the issuer’s `default` policy. Set `allowed_policies` to the policy names intended for this workload before installation. If the workload gets per-item policies from `bao-buddy scopes`, add `allowed_policy_globs` such as `["item-*"]` too. When both lists are empty the check is off. The receiver checks direct and identity policies. With an allowlist, it rejects grants that carry policies in another namespace. Existing configurations that omit the list continue to use issuer-side policy restrictions.

Use base URLs for `openbao_addr` and `otlp_endpoint`. A reverse-proxy path is supported. Put collector authentication in `otlp_headers`. User information, query strings and fragments are rejected. `doctor` displays the endpoint origin and expects an initialized, unsealed, active issuer.

The example leaves telemetry disabled. To enable the local audit log or Prometheus textfile, provision a receiver-writable parent directory and set `audit_log_path` or `metrics_file_path`. Set `otlp_endpoint` for remote export ([what telemetry contains](../docs/privacy.md#optional-user-configured-telemetry-otlp)). Run `doctor` as the receiver account to check local sink access. The audit check opens the configured regular file for append and creates an empty file if needed. If a sink fails during a grant command, its response includes a warning and retains the grant operation’s exit status.

An install must finish reading SSH input within the receiver’s 20-second command budget. The optional `tasks_command` has five seconds and a 64 KiB output limit. On timeout or excess output the receiver returns `! task check unavailable`.

## Limits

The [threat model](../docs/THREAT_MODEL.md#the-remote-receiver) covers what the receiver can and can’t protect against.

- The forced-command path runs outside systemd, so the unit's sandboxing applies only to the `cleanup` timer. The `restrict` option in `authorized_keys` is what limits the SSH session.
- The receiver can delete its copies of SSH certificates, push tokens, and artifacts, but it can't revoke those credentials. They stay valid until they expire.
- Any key in `authorized_keys` can install a token. `allowed_policies` and `required_meta` narrow what's accepted, but metadata is set by whoever minted the token.

**Next:** [Add database credentials or other secrets to a grant](../docs/EXTENSIONS.md).
