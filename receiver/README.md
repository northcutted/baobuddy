# Receive a grant over SSH

Install the receiver on a machine where a workload needs credentials. When your iPhone or Mac connects, the host’s existing SSH service runs `baobuddy-receiver` for that request. On install, the receiver checks the token with your OpenBao or Vault server, writes the approved files, and exits. Local Mac grants and iPhone Direct Token mode don’t need a receiver.

If you haven’t made a grant yet, start with [the setup guide](../docs/SETUP.md). This page covers the destination host.

## Quick Install

### 1. Install the binary on the destination

From the source checkout, use Go 1.24 or later and Make. The receiver uses the Go standard library.

```bash
cd receiver
make build
sudo install -m 0755 baobuddy-receiver /usr/local/bin/baobuddy-receiver
```

For a published receiver build, follow [Verify a release binary](#verify-a-release-binary).

### 2. Create the receiver account

Create a dedicated SSH login named `granter`, with its own group and home directory. It needs a shell that can execute the SSH forced command and no administrative privileges. As an administrator, create `/etc/baobuddy`. On a fresh host, install [config.example.json](deploy/config.example.json) there as `receiver.json`, owned by `root:granter` with mode `0640`. Keep existing configurations when upgrading.

### 3. Edit the configuration

Set `openbao_addr` to the issuer’s HTTPS address. Set `namespace` if you use one. Point `ca_cert_path` at the trusted PEM, or omit the setting to use system roots. Set `allowed_policies` to the policies intended for this workload. Leave `required_meta.on` set to `remote` for the setup guide.

### 4. Create the state directory

On Linux with systemd, install [the tmpfiles entry](deploy/baobuddy-receiver.tmpfiles.conf) as `/etc/tmpfiles.d/baobuddy-receiver.conf` and run `sudo systemd-tmpfiles --create /etc/tmpfiles.d/baobuddy-receiver.conf`. This recreates `/run/baobuddy` after a reboot. On macOS or FreeBSD, choose a `state_dir` owned by `granter` with mode `0750`.

### 5. Restrict the delivery key

In the receiver account’s `~/.ssh/authorized_keys`, append one line per approving device. Replace the example key below with the full public key from `bao-buddy ssh-key` on the Mac or **Remote Host SSH Key** in Settings on the iPhone. Keep the command and restrictions on the same line as the key. Give the account ownership of `.ssh` (mode `0700`) and `authorized_keys` (mode `0600`).

```text
command="/usr/local/bin/baobuddy-receiver --config /etc/baobuddy/receiver.json",restrict ecdsa-sha2-nistp256 AAAA... baobuddy-mac
```

### 6. Run the checks as the receiver account

```bash
sudo -u granter /usr/local/bin/baobuddy-receiver --config /etc/baobuddy/receiver.json doctor
```

Check the issuer and state directory results. For a separate workload account, set [read permissions](#share-credentials-with-a-workload). Return to the [remote grant walkthrough](../docs/SETUP.md#6-deliver-a-grant-to-a-remote-host) to pin the SSH host key, send a grant, and revoke it. On systemd hosts, the [optional cleanup timer](deploy/baobuddy-receiver-cleanup.timer) sweeps expired files.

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

## Receiver configuration

The example accepts the quickstart’s `app-read` policy and the issuer’s `default` policy. Set `allowed_policies` to the policy names intended for this workload before installation. The receiver checks direct and identity policies. With an allowlist, it rejects grants that carry policies in another namespace. Existing configurations that omit the list continue to use issuer-side policy restrictions.

Use base URLs for `openbao_addr` and `otlp_endpoint`. A reverse-proxy path is supported. Put collector authentication in `otlp_headers`. User information, query strings and fragments are rejected. `doctor` displays the endpoint origin and expects an initialized, unsealed, active issuer.

The example leaves telemetry disabled. To enable the local audit log or Prometheus textfile, provision a receiver-writable parent directory and set `audit_log_path` or `metrics_file_path`. Set `otlp_endpoint` for remote export. Run `doctor` as the receiver account to check local sink access. The audit check opens the configured regular file for append and creates an empty file if needed. If a sink fails during a grant command, its response includes a warning and retains the grant operation’s exit status.

An install must finish reading SSH input within the receiver’s 20-second command budget. The optional `tasks_command` has five seconds and a 64 KiB output limit. On timeout or excess output the receiver returns `! task check unavailable`.

## Share credentials with a workload

Use separate accounts for the receiver and the workload. Create a dedicated group for credential readers and add both accounts to it. Set `file_mode` to `"0640"` and `file_owner_gid` to that group’s numeric GID. Give the group traversal through the delivery path. On Linux, for a group named `app-readers`, the tmpfiles entry is `d /run/baobuddy 0750 granter app-readers -`. Keep the configuration file in the receiver’s private group.

Use receiver-owned directories, or root-owned directories that grant write access specifically to the receiver. The receiver owns the credential files. Workload accounts need read access to credentials and traverse access to their directories. Keep parent directories and any inherited ACLs under administrator or receiver control. The receiver writes its grant metadata with mode `0600`.

Earlier builds accepted `0620` and `0660`. Change either setting to `0600` or `0640` before upgrading. If workloads could write an existing token or grant record, revoke the original grant by its OpenBao accessor and retire the old delivery files before installing a fresh grant. Changing the mode alone cannot establish who last wrote the file.

## Limits

- The forced-command path runs outside systemd, so the unit's sandboxing applies only to the `cleanup` timer. The `restrict` option in `authorized_keys` is what limits the SSH session.
- The receiver can delete its copies of SSH certificates, push tokens, and artifacts, but it can't revoke those credentials. They stay valid until they expire.
- Any key in `authorized_keys` can install a token. `allowed_policies` and `required_meta` narrow what's accepted, but metadata is set by whoever minted the token.
