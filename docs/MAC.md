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
| **Activity** | Approvals and revocations made on this Mac, from the menu bar and the CLI. It stores metadata only, never tokens or keys. |
| **General** | **Start BaoBuddy at Login**, **Expiry Notifications**, the AI agent and MCP configuration buttons, support links, **Copy Diagnostics**, and version information |

## Keep going

- [CLI commands](REFERENCE.md#cli-commands-bao-buddy)
- [AI agents and MCP](../examples/agent-prompts/README.md)
- [A disposable local OpenBao to practise on](../examples/quickstart/README.md)

**Next:** To send grants to another machine, [set up a remote host](../receiver/README.md) (optional). If you have the iPhone app too, see [Use the iPhone and Mac apps together](BOTH.md).
