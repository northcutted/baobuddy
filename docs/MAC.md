# Set up the Mac app

**Applies to:** Mac app

The Mac app, called the Mac helper in these docs, is the menu bar app and the `bao-buddy` CLI in one bundle, **BaoBuddyHelper.app**. This page installs it and takes you to a first grant. You need a Mac with macOS 15 or later and Touch ID enrolled, and an OpenBao or Vault server you can administer. You don’t need an iPhone.

To practise on a throwaway server first, use the [local OpenBao walkthrough](../examples/quickstart/README.md).

## Install the Mac helper

Real grants need a provisioned copy. An ad-hoc development build can display the UI and run CLI commands that don’t sign, but it can’t use the private Keychain group that holds an approval key.

### Install with Homebrew (packaged release)

Once a macOS release is published to GitHub Releases and `northcutted/homebrew-tap`:

```bash
brew install --cask northcutted/tap/baobuddy
```

This installs `/Applications/BaoBuddyHelper.app` and puts `bao-buddy` on your `PATH`. You can also download the notarized `.dmg` or `.zip` directly from GitHub Releases.

### Build from source

If you have a Developer ID Application signing identity and a matching provisioning profile, you can build from the checkout. Download or clone the repository and run these in the folder containing `Makefile`. Set the path to your profile first. Most people building from a fresh clone won’t have those signing assets.

```bash
export MAC_HELPER_PROFILE="/path/to/BaoBuddy Helper Developer ID.provisionprofile"
make build-mac     # builds & signs build/BaoBuddyHelper.app (Developer ID + Hardened Runtime)
make install-mac   # installs /Applications/BaoBuddyHelper.app & symlinks ~/.local/bin/bao-buddy
make dist-mac      # creates local .zip, .dmg, SHA256SUMS.txt & rendered Homebrew Cask
```

For local UI and CLI development without a provisioning profile, use ad-hoc signing. Biometric enrollment and signing require the provisioned build.

```bash
make build-mac SIGN_IDENTITY="-"
```

### Check the CLI

Start a Bash shell and use it for the rest of this page. The commands call the CLI inside the app bundle.

```bash
bash
```

```bash
helper=/Applications/BaoBuddyHelper.app/Contents/MacOS/BaoBuddyHelper
"$helper" help
```

## 1. Register this Mac with your server

In the same shell, follow [From a Mac with `bao-buddy`](SERVER.md#from-a-mac-with-bao-buddy): set the server details, then run the setup with `--add-self`. If your mount already exists, [add this Mac to it](SERVER.md#register-another-device-later) with `device add --self` in place of `--file iphone-public.pem`.

The server now trusts the public part of this Mac’s approval key. Another person needs their own mount.

## 2. Save a profile and test the connection

```bash
"$helper" export-profile --name "My Vault" --mount "$mount" --subject "$subject" \
  --policies "$policy" --max-hours 1 --save
"$helper" health --profile "My Vault"
```

The profile tells BaoBuddy which server, policy, and role to use. Check the address in the output and confirm the server is reachable and unsealed.

## 3. Approve a local grant, then revoke it

```bash
"$helper" grant --profile "My Vault" --on local --hours 1 \
  --policies "$policy" --why "Check read access on this Mac"
"$helper" status --profile "My Vault" --on local
```

Check the Touch ID prompt and approve it. Status prints **Active**, the remaining time, and your policy. The token is saved in your login Keychain.

To use the grant, run the command through `bao-buddy exec`. It gets the token as `BAO_TOKEN` and `VAULT_TOKEN`, and the profile's address as `BAO_ADDR` and `VAULT_ADDR`:

```bash
"$helper" exec --profile "My Vault" -- bao token lookup
```

`security find-generic-password` can read the token too, but macOS asks for your login keychain password each time you approve a new grant.

```bash
"$helper" revoke --profile "My Vault" --on local
"$helper" status --profile "My Vault" --on local
```

Look for **No active grant.**

## Approve an agent request

In **Settings → Integrations**, choose **Start walkthrough** to try approval, denial and ending access without credentials. For a real task, choose the MCP client, copy its configuration and project rules, and follow the [agent guide](../examples/agent-prompts/README.md). The same flow works with OpenBao and Vault.

A new request opens the menu bar window. Check the server, the raw policies, the supplied reason and the countdown. The client name is self-reported. Select **Approve** to use Touch ID, or decide on a [paired iPhone](../examples/agent-prompts/README.md#approve-on-a-paired-iphone). The agent gets a reply when that task's grant is ready. Select **Revoke** on a task to end only that grant.

Use **Task history** to retry cleanup after an interruption. Keep the original profile until cleanup is complete. Shared Mac grants still have separate status and revoke controls.

For [Agency workspace requests](AGENCY.md), start in Agency Ops. Check the workspace and request ID in BaoBuddy before approving. The grant applies to all workloads in that workspace. Closing the review leaves the decision in Ops.

## Tour the app

Open **BaoBuddyHelper.app** from Applications. Opened without CLI arguments (from Finder, Spotlight, or Login Items), it runs in the menu bar. You can also run `bao-buddy menubar`. The menu bar glyph is locked when idle and unlocked, with the remaining time, while a grant is active.

### Menu bar window

<img src="media/mac/raw/01_MenuBar.png" width="360" alt="BaoBuddy menu bar window with the server, grant target, and status">

- The server menu under the title switches servers and has **Test OpenBao Connection**.
- The buttons at the top open **Recent Activity**, refresh grant status (**⌘R**), and open **Manage Servers & Keys** (**⌘,**).
- The status card shows **This Mac**, and the remote host if the server has one, each with **Revoke** when there’s something to revoke. It also offers a one-click 1-hour Mac grant, approved with Touch ID.
- **New Grant** opens the target, duration, and policy choices. Approve with **Approve with Touch ID**. If your server uses [scoped grants](SCOPES.md), it also offers:
  - **Bundles**: tap one to fill in a ready-made scope, then adjust it. A bundle that needs a remote host is hidden when the target is **This Mac**.
  - Secrets under their group. A secret that can be written has **Off**, **Read** and **Read & write**. With more than eight secrets, a **Filter secrets** field appears and the groups fold.
  - **No secrets**: turn every secret off and choose an SSH host or a credential.
  - **Run only this command** under the SSH hosts. Empty means **Shell**, a full login; a command limits the certificate to that one command.

  The grant is checked against the server's rules before Touch ID is asked for, and the reason shows above the button if it fails. The Touch ID prompt text includes the command.

### Settings

| Tab | What’s there |
| --- | --- |
| **Servers** | **Add Server** (**Add Server Manually…** or **Import Profile JSON…**) and the **OpenTofu Builder…**. Each server has **Test Connection**, **Edit…**, **Share & Export**, and **Remove…**. |
| **Hardware Keys** | The **Hardware Approval Key** (Touch ID) for the active server, and the optional **Remote Host SSH Key** |
| **Integrations** | Client configuration, a helper test, offline practice, task notifications, paired phones and task history. |
| **Activity** | Approvals and revocations made on this Mac, from the menu bar and the CLI. It stores metadata only, never tokens or keys. |
| **General** | **Start BaoBuddy at Login**, **Expiry Notifications**, the AI agent and MCP configuration buttons, support links, **Copy Diagnostics**, and version information |

## Receive grants approved on your iPhone

This section covers shared grants. For an agent waiting on its own request, use [task pairing](../examples/agent-prompts/README.md#approve-on-a-paired-iphone).

**Applies to:** Mac app, iPhone app

Your Mac can be the remote host for grants you approve on your iPhone. The grant arrives over SSH and goes into your login Keychain. It then appears in the menu bar and in `bao-buddy status` like a grant you approved on the Mac. You don’t install a separate receiver: the Mac app contains the [receiver](../receiver/README.md), and the running menu bar app stores the grant.

You can receive them in two ways:

- **BaoBuddy’s built-in listener.** The menu bar app accepts SSH on its own port. You don’t need Remote Login or an administrator account. Use this way unless you already run Remote Login.
- **Remote Login.** macOS’s own SSH server runs BaoBuddy for the phone’s key.

### What you need

- BaoBuddy running in the menu bar. Turn on **Start BaoBuddy at Login** in **Settings → General**. With the built-in listener, BaoBuddy is the SSH server, so nothing answers while it’s closed. With Remote Login, macOS keeps the login Keychain locked for programs that SSH starts, so the receiver hands each store operation to the running app. If a request arrives and BaoBuddy isn’t running, the command tries to start it and waits up to five seconds. If it still can’t reach BaoBuddy, the grant is refused and the iPhone revokes the new token.
- The Mac awake, and reachable from the iPhone on your network or VPN.
- A saved server profile for the same server the iPhone uses. A profile with an mTLS client identity can’t be used, because the receiver can’t present a client certificate.
- An SSH key on the iPhone. Create it under **Settings → Remote Host SSH Key**, as described in [Set up a remote host](../receiver/README.md#from-the-iphone-app).
- For the Remote Login way only: Remote Login turned on for this Mac.

### Set it up with the built-in listener

1. On the iPhone, tap **Copy SSH Public Key** and send the key to the Mac. Universal Clipboard works.
2. On the Mac, register that key with the listener. This example reads it from the clipboard; use `--key "ssh-… "` to pass the line instead.

   ```bash
   pbpaste | "$helper" receive-setup --key - --profile "My Vault" --listener
   ```

   The command adds the key to `~/.config/baobuddy/listener.json` and turns the listener on. It listens on port 22622. To use another port, add `--port N` with a number from 1024 to 65535. The key can sign in only to deliver, check or end grants for that profile. A key belongs to one profile: if it’s already registered for another one, the command stops and asks you to remove it first.
3. The command tells BaoBuddy about the change and prints whether it’s listening. If BaoBuddy isn’t running, open it.
4. If the macOS firewall is on, macOS may ask once whether BaoBuddyHelper may accept incoming connections. Allow it.
5. Add the Mac as a remote host on the iPhone with the values the command prints: the computer name, `<host name>.local`, the listener’s port, your user name and the listener’s host key. The host key is BaoBuddy’s own, not the one Remote Login uses. The steps are in [Enter it on the iPhone](../receiver/README.md#enter-it-on-the-iphone). The command also prints the same entry as `remote_targets` JSON.
6. Approve a grant on the iPhone with this Mac as the target.

To stop receiving with that key, run the same command with `--remove`. When no keys remain, the listener turns off and closes its port.

Know what the listener opens up:

- It works only while BaoBuddy runs. When you quit BaoBuddy, the port closes and the iPhone can’t reach the Mac.
- While BaoBuddy runs, the port is open on every network the Mac joins, not just your home network.
- Only the keys you registered can sign in. They can deliver, check or end a grant, and nothing else: no shell, terminal or forwarding.
- The host key is made in the Mac’s Secure Enclave and stays on this Mac. On a Mac without one, BaoBuddy uses a software key in the login Keychain.

### Set it up with Remote Login

1. On the iPhone, tap **Copy SSH Public Key** and send the key to the Mac.
2. On the Mac, authorize that key:

   ```bash
   pbpaste | "$helper" receive-setup --key - --profile "My Vault"
   ```

   The command adds one line to `~/.ssh/authorized_keys`. The line limits the key to `bao-buddy receive` for that profile (`command="…",restrict`). It leaves your other lines as they are. If the key is already authorized in this way, it changes nothing. If the same key is authorized some other way, it stops and asks you to remove that line first.
3. The command then prints whether Remote Login answers on this Mac. If it doesn’t, turn it on in **System Settings → General → Sharing → Remote Login** and allow only your own user. Allow key logins only, as the command explains.
4. Add the Mac as a remote host on the iPhone with the values the command prints: the computer name, `<host name>.local`, port 22, your user name and this Mac’s SSH host key. The command also prints the same entry as `remote_targets` JSON.
5. Approve a grant on the iPhone with this Mac as the target.

To stop receiving, run the same command with `--remove` and the same profile. It deletes only the line it would have written for that key.

### What you see when a grant arrives

The menu bar glyph unlocks and shows the remaining time. **This Mac** in the menu bar window and `bao-buddy status` list the grant, and any credentials from [extensions](EXTENSIONS.md) are in the Keychain. **Recent Activity** has an **Approved Grant** entry for **This Mac**, and the CSV export marks it as `another-device`. If you allow notifications, BaoBuddy posts **BaoBuddy Grant Received**. The grant expires on its own and can be revoked from the menu bar or from the iPhone.

If BaoBuddy isn’t running on the Mac, the iPhone shows a refusal and nothing is stored. Open BaoBuddy and approve again.

### Limits

This path delivers a token and credentials from extensions. It doesn’t accept SSH certificates or GitHub push tokens: turn them off for grants sent to this Mac. See [the threat model](THREAT_MODEL.md#receiving-grants-on-the-mac) for what it opens up.

## Keep going

- [CLI commands](REFERENCE.md#cli-commands-bao-buddy)
- [AI agents and MCP](../examples/agent-prompts/README.md)
- [A disposable local OpenBao to practise on](../examples/quickstart/README.md)

**Next:** To send grants to another machine, [set up a remote host](../receiver/README.md) (optional). If you have the iPhone app too, see [Use the iPhone and Mac apps together](BOTH.md).
