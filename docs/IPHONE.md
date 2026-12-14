# Set up the iPhone app

**Applies to:** iPhone app

You can approve and revoke a grant from an iPhone running iOS 18 or later. The phone must reach the issuer over HTTPS. You or your operator must register the phone’s public key.

If you also have the Mac app, [the easy option](#if-you-also-have-a-mac) replaces steps 2 to 4.

## Approve a waiting agent

Open **Requests → Try a sample request** for a local walkthrough. You can approve, end access, try again and deny. The sample issues no credentials.

For real requests, select **Requests → Set up a server** or choose **Agent or automation** in guided setup. Register the phone's server approval key, then [pair the Mac](../examples/agent-prompts/README.md#approve-on-a-paired-iphone) using the phone's SSH public key. Keep the Mac awake and both devices on a trusted network or VPN.

Select the paired Mac, tap a waiting task, and check the server, destination, host key, reason, permissions and maximum time. The client name is self-reported. Approving signs in to the issuer, saves the task's revocation record and delivers the grant over the pinned SSH connection. The waiting agent resumes after delivery. Choose **Deny request** to refuse.

An approved task has its own countdown and can be revoked independently. The Live Activity uses a short task ID in place of the supplied reason. It can lag behind a Mac-side revocation until the app refreshes. The optional local expiry warning can fire while the app is closed. New requests are checked only while the app is active and the paired Mac is selected.

For [Agency workspace requests](AGENCY.md), start in Agency Ops. Check the workspace and request ID in BaoBuddy before approving. The grant applies to all workloads in that workspace. Closing the review leaves the decision in Ops.

## 1. Install the app

Use a signed build on a physical device for real grants. The simulator supports the [offline demo](DEMO.md).

**With a TestFlight invitation**, install TestFlight on your iPhone, accept the invitation, and install BaoBuddy. Check the version and build number in TestFlight. Open **Try Demo** to [practice without a server](DEMO.md). If your operator supplied an Agency profile, [connect your site](AGENCY.md#connect-your-site). Otherwise, continue with step 2.

**To build from source**, use Xcode on a Mac.

1. Download or clone the BaoBuddy repository.
2. Open `BaoBuddy.xcodeproj` with the Xcode version named in [the project configuration](../.github/ios-release.json).
3. Select the **BaoBuddy** scheme and your device.
4. Configure signing for the app and its extension, then run (**⌘R**).

## 2. Prepare your server

On any machine with the `bao` or `vault` CLI, do steps 1 and 2 of [the by-hand server setup](SERVER.md#by-hand-with-the-bao-or-vault-cli): create the granter policy and the token role. You’ll finish the server setup after the phone has created its key.

## 3. Add your server

In the app, open **Settings → Add Server → Add Server Manually…**. Fill in these fields. The values match the server examples.

| Field | What to enter |
| --- | --- |
| **Display Name** | A name for the server, such as `My Vault` |
| **Address** | The server’s HTTPS address |
| **Max Grant TTL** | No more than the token role’s maximum. The form starts at 12h; the example role allows 1h. |
| **Auth Mount** | `jwt-alice`. Replace the default, `jwt-user`. |
| **JWT Role** | `granter`, the default |
| **Bound Subject (sub)** | `alice` |
| **Policies** | Keep **Custom Policies**. Enter the exact policy name, `app-read`, and tap **Add Policy**. You can also set a display label, a description, **Elevated**, and **Selected by default**. |
| **Custom TLS Certificate / mTLS** | Paste a CA or server certificate PEM to pin TLS. Leave it empty to use the system certificate store. |

Leave **Deliver Grants Over SSH** off. The grant’s token then stays on the phone.

Turn on **Advanced Options** only if you need one of these:

- **Namespace**, if your server uses namespaces.
- **Bound Issuer (iss)**, which defaults to `bao-granter`.
- **Bound Audience (aud)**. Leave it empty and the app derives it from the address, namespace, mount, and TLS settings.
- **Token Role**. Leave it empty to use `grant-` followed by the mount name without `jwt-`, which is `grant-alice` here. Enter it if your role has another name.
- An mTLS client certificate, audit rules, or [credential extensions](EXTENSIONS.md).

Tap **Save**. To change the server later, tap the info button next to it in **Settings**.

## 4. Create the approval key and register it

1. With the server selected, open **Settings → Hardware Approval Key**.
2. Tap **Create Secure Enclave Key**.
3. Tap **Share Public Key…** and send the key to the machine with the server CLI, by AirDrop or by copying it from the share sheet. Save it there as `device.pem`.
4. Do [step 4 of the by-hand server setup](SERVER.md#4-create-the-jwt-mount-and-register-the-key). **OpenBao JWT Auth Snippet**, in the same section of Settings, shows the key and these commands with your server’s mount, subject, and exact audience. It leaves out `token_bound_cidrs`.

The private key stays on the phone. Each server has its own approval key.

To check that the phone can reach the server, open the **Server** menu at the top right of the **Grants** tab and tap **Test OpenBao Connection**.

## 5. Approve a first grant, then revoke it

1. On **Grants**, choose **1h** and select your policy.
2. Add a reason if you want one, then tap **Review & Approve**.
3. On the **Approve Grant** sheet, check the target and the policy names. The target is **Direct Token**.
4. Tap the approval button, such as **Approve with Face ID**, and authenticate.
5. The app shows the **Minted Token**. You can **Reveal** it or **Copy Token**; the copy leaves the clipboard after 2 minutes.
6. Tap **Revoke Token** to end the grant.

A server without a remote host always gives you a Direct Token. A server with a remote host sends its grants there, and the Grants tab has no target picker for it. (The demo has one.) To keep both choices, add two servers: one with **Deliver Grants Over SSH** off, and one with it on.

<img src="../app-store/screenshots-raw/en-US/iPhone%2018%20Pro%20Max-04_DirectToken.png" width="245" alt="Direct Token screen in Demo Mode with an on-device token and its revoke button">

The **Activity** button at the top left of the **Grants** tab lists grants approved or revoked on this iPhone.

### Finish revocation after a remote grant disappears

For Agency, [connect revocation sync once](AGENCY.md#sync-revocations-on-iphone). After revoking in Ops, return to **Grants** or pull down to refresh. If **Revoked by Agency** appears, the phone verified the matching confirmation. You can also see it in **Activity**.

**No Active Grant** describes what the remote host reports. The issuer may still have a valid token. When the approving device has an unexpired revocation record, you can finish the job even if the host is offline.

1. Open **Grants**, select the server you approved on and pull down to refresh.
2. Choose **Revoke with server** and check the host name. The alert covers all remaining grants recorded on this device for that server and host. Choose **Cancel** to keep the records and leave access unchanged.
3. To proceed, choose **Revoke**, authenticate and wait for OpenBao to confirm. If the issuer is unavailable, keep the server profile and retry on this device.

The phone uses the saved records to contact OpenBao directly. It does not send a new revoke command to the remote host during recovery. A later grant from another device stays in place.

### Build a scoped grant

If your server uses [scoped grants](SCOPES.md), the **Grants** tab offers more than one switch per policy:

- **Bundles** at the top fill in a ready-made scope. Tap one, check what it filled in, change anything you like, then review.
- Secrets are listed under their group. A secret that can be written has **Off**, **Read** and **Read & write**; **Read & write** puts both policies on the grant. With more than eight secrets, a **Filter secrets** field appears and the groups fold.
- Turn every secret off and choose an SSH host or a credential to ask for **No secrets**. The screen says so.
- Under **SSH Certificates**, choose a host and a **Run only this command** field appears. Empty means **Shell**, a full login. A command limits the certificate to that one command. If your server requires a command, you can't review without one.

**Review & Approve** checks the grant against the server's rules first and explains any problem instead of opening the sheet. The sheet then lists every policy and shows the command in full. Face ID shows no request text, so read the sheet before you approve. See [Scoped grants](SCOPES.md#building-a-grant-by-hand) for the rules.

### What the Live Activity shows

If Live Activities are allowed for the app, an approved grant starts one, which also appears in the Dynamic Island. It shows the server, the target, the granted scope, your reason if you gave one, and a countdown of the time left. An elevated grant is orange with a warning triangle. On a locked iPhone, the server, scope, and reason are hidden, and the countdown stays visible. Revoking the grant in the app ends the Live Activity.

## If you also have a Mac

This is the easy option. The Mac does the server setup, hands the profile to the phone as a QR code, and registers the phone’s key. It replaces steps 2 to 4. The Mac doesn’t need its own approval key, so an ad-hoc build is enough.

1. On the Mac, get the CLI and [set the server details](SERVER.md#set-the-server-details). Use a new mount for this person.
2. Print a profile QR code.

   ```bash
   "$helper" export-profile --name "My Vault" --mount "$mount" --subject "$subject" \
     --policies "$policy" --max-hours 1 --qr
   ```

3. On the phone, open **Settings → Add Server → Scan Pairing QR Code…** and scan it. Check the server address, then tap **Import**.
4. Create the approval key, as in steps 1 and 2 of [Create the approval key](#4-create-the-approval-key-and-register-it). Tap **Share Public Key…** and send it to the Mac as `iphone-public.pem`.
5. In the same Bash shell, run the setup with the phone’s key. This is the `--pubkey-file` command from [Run the setup](SERVER.md#run-the-setup).

   ```bash
   read -rs -p "Server admin token: " setup_token; echo
   printf '%s\n' "$setup_token" | "$helper" server-setup --token-stdin \
     --mount "$mount" --subject "$subject" --policies "$policy" --max-hours 1 \
     --pubkey-file iphone-public.pem
   unset setup_token
   ```

   If the mount is already set up for you, you only need to add the phone’s key. On the phone, tap **Copy `bao-buddy device add` Command**, then paste it into Terminal on the Mac. The command carries the key, so there is nothing else to copy. Put the admin token in the environment first, because the command’s input is the key:

   ```bash
   read -rs -p "Server admin token: " BAO_TOKEN; echo; export BAO_TOKEN
   # paste the command from the phone here
   unset BAO_TOKEN
   ```

   If the server uses a private certificate, the Mac takes it from its saved profile for that server. Without a saved profile, add `--cacert /path/to/ca.pem` to the pasted command, or [register the key from a file](SERVER.md#register-another-device-later).

6. Continue with [your first grant](#5-approve-a-first-grant-then-revoke-it).

**Next:** To send grants from the phone to another machine, [set up a remote host](../receiver/README.md) (optional). If you use the Mac app too, see [Use the iPhone and Mac apps together](BOTH.md).
