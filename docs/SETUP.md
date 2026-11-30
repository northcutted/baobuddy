# Set up BaoBuddy with your own server

Start on one Mac with one read-only policy. By the end of step 4, you’ll have approved a real grant, checked it against the server, and revoked it. The phone and remote host are optional.

If you don’t have a server yet, use the [local OpenBao walkthrough](../examples/quickstart/README.md). If you just want to see the screens, [try the offline demo](DEMO.md).

## 1. Get the Mac helper

You need a Mac with Touch ID enrolled and a provisioned copy of **BaoBuddyHelper.app**. The app contains both the menu bar and the CLI. An ad-hoc development build can display the UI but cannot use the private Keychain group that holds an approval key.

For the source-build commands, download or clone the BaoBuddy repository and open a terminal in the folder containing `BaoBuddy.xcodeproj` and `Makefile`. Start a Bash shell and use it throughout the guide.

```bash
bash
```

If the provisioned app is already in Applications, check that you can run its CLI.

```bash
helper=/Applications/BaoBuddyHelper.app/Contents/MacOS/BaoBuddyHelper
"$helper" help
```

If you maintain the app and have its Developer ID Application signing identity and matching provisioning profile, you can build it from the checkout instead. Set the path to your profile before running this block. Most people building from a fresh clone won’t have those signing assets. To approve real grants on an iPhone without signing a Mac helper, follow the [iPhone-only setup](#use-an-iphone-as-your-only-approval-device).

```bash
export MAC_HELPER_PROFILE="/path/to/helper.provisionprofile"
make build-mac
helper="$PWD/build/BaoBuddyHelper.app/Contents/MacOS/BaoBuddyHelper"
```

## 2. Register your Mac with OpenBao or Vault

Choose an existing server you administer and a **pre-existing read-only policy**. The example calls it `app-read`. Use a fresh, dedicated JWT mount for this person. Server setup writes a policy, token role, and JWT configuration at the chosen names. All devices registered on that mount can sign in as the same person.

Replace the example address and subject below. Use the same address, namespace, TLS settings, and mount whenever you export a profile or register another device.

```bash
export BAO_ADDR=https://vault.example.com:8200
subject=alice
mount="jwt-$subject"
policy=app-read
# For a private CA, export BAO_CACERT=/path/to/ca.pem
# If your server uses namespaces, export BAO_NAMESPACE=your/namespace
```

Read your setup token at the hidden prompt. The command uses it once. Your daily grant commands use Touch ID.

```bash
read -rs -p "Server admin token: " setup_token; echo
printf '%s\n' "$setup_token" | "$helper" server-setup --token-stdin \
  --mount "$mount" --subject "$subject" --policies "$policy" --max-hours 1 --add-self
unset setup_token
```

Look for the mount and token role in the output. The server now trusts the public part of this Mac’s approval key. Another operator needs their own mount. [Manual server configuration](REFERENCE.md#manual-openbao--vault-cli-setup-linux-or-without-bao-buddy)

## 3. Save a profile and check the connection

```bash
"$helper" export-profile --name "My Vault" --mount "$mount" --subject "$subject" \
  --policies "$policy" --max-hours 1 --save
"$helper" health --profile "My Vault"
```

The profile tells BaoBuddy which server, policy, and role to use. Check the address in the output and confirm the server is reachable and unsealed.

## 4. Approve a local grant, then revoke it

```bash
"$helper" grant --profile "My Vault" --on local --hours 1 \
  --policies "$policy" --why "Check read access on this Mac"
"$helper" status --profile "My Vault" --on local
```

Check the Touch ID prompt and approve it. Status prints **Active**, the remaining time, and your policy. The token lives in your login Keychain. You can also open the helper from Applications to see the grant in the menu bar.

<img src="media/mac/raw/01_MenuBar.png" width="360" alt="BaoBuddy menu bar window with the server, grant target, and status">

```bash
"$helper" revoke --profile "My Vault" --on local
"$helper" status --profile "My Vault" --on local
```

Look for **No active grant.** You can stop here if you only want to approve access for local scripts.

## 5. Add your iPhone

Open the iOS app on the phone. To run it from source, open `BaoBuddy.xcodeproj` in Xcode, select the **BaoBuddy** scheme and your device, configure signing for the app and its extension, and run. The phone must be able to reach the same HTTPS address as the Mac.

On the Mac, print a profile QR code.

```bash
"$helper" export-profile --name "My Vault" --mount "$mount" --subject "$subject" \
  --policies "$policy" --max-hours 1 --qr
```

On the phone, open **Settings → Add Server → Scan Pairing QR Code…** and scan the code. Confirm the server address and policies before importing. With that profile selected, open **Settings → Hardware Approval Key**. Tap **Create Secure Enclave Key**, then **Copy P-256 Public Key PEM**. Transfer that public PEM to the Mac as `iphone-public.pem`.

From the same Bash shell, register the phone’s key. This adds the phone alongside the Mac.

```bash
read -rs -p "Server admin token: " setup_token; echo
printf '%s\n' "$setup_token" | "$helper" device add --mount "$mount" \
  --file iphone-public.pem --token-stdin
unset setup_token
```

On **Grants**, select **Direct Token** if a target picker appears. Choose the policy and one hour, then tap **Review & Approve**. After approval, the app shows the token. Tap **Revoke Token** when you’re done.

<img src="../app-store/screenshots-raw/en-US/iPhone%2018%20Pro%20Max-04_DirectToken.png" width="245" alt="Direct Token screen in Demo Mode with an on-device token and its revoke button">

## 6. Deliver a grant to a remote host

Use this path when a script on a different machine needs the token. Your device must reach the host over SSH, and both the device and the host must reach OpenBao or Vault over HTTPS.

1. **On the destination**, follow the [receiver installation steps](../receiver/README.md#quick-install). Build from source if there’s no binary release for your system. Configure the issuer address, CA, namespace, and allowed policies for this workload. Use the dedicated receiver account. If a separate user runs the workload, follow [Share credentials with a workload](../receiver/README.md#share-credentials-with-a-workload).
2. **On the approving Mac**, run `"$helper" ssh-key`. Add its public key to the remote account’s `authorized_keys` with the exact forced command and `restrict` options in the receiver guide. For an approving iPhone, create its own **Remote Host SSH Key** in Settings (it appears once the server delivers to a remote host) and authorize that public key too. These keys are separate from the approval keys registered with Vault.
3. **At the host’s trusted console**, read its public host key (for example, `/etc/ssh/ssh_host_ed25519_key.pub`). Transfer that public key to the Mac as `runner-host-key.pub`. Pinning it tells BaoBuddy which SSH server to trust.
4. **On the destination**, run the receiver’s `doctor` command as the receiver account. Correct any issuer or file permission errors before sending credentials.
5. **Back on the Mac**, replace the example hostname below and save the remote profile. Keep the same issuer settings and policy as in step 2.

```bash
"$helper" export-profile --name "Build runner" --mount "$mount" --subject "$subject" \
  --policies "$policy" --max-hours 1 --ssh-host runner.example.com \
  --ssh-user granter --ssh-host-key "$(cat runner-host-key.pub)" --save
"$helper" status --profile "Build runner" --on remote
"$helper" grant --profile "Build runner" --on remote --hours 1 \
  --policies "$policy" --why "Let the runner read its configuration"
"$helper" status --profile "Build runner" --on remote
```

Check the remote grant expiry in the status output. With the example receiver configuration the token is at `/run/baobuddy/token`. From the workload account, run `test -r /run/baobuddy/token && echo readable` to check access without printing the token.

```bash
"$helper" revoke --profile "Build runner" --on remote
"$helper" status --profile "Build runner" --on remote
```

The approving device can revoke the Vault token even if the remote host is offline. Remote file cleanup needs the host. If cleanup fails, restore connectivity or file permissions and retry. The receiver can report a cleanup error after the token has already been revoked. [Receiver behavior and limits](../receiver/README.md#limits)

To send future grants from your iPhone, run the same remote `export-profile` command with `--qr`. Import the profile on the phone, choose **Remote Host** on the Grants tab, and approve the request. The receiver account must authorize that phone’s SSH delivery key. Revoke the remote grant from the device that approved it.

## Use an iPhone as your only approval device

You can run the admin CLI on a Mac and keep the approval key entirely on your phone. You’ll need Xcode, a signed iOS build on a physical device, and the server access described in step 2. The simulator is for the offline demo.

1. On the Mac, run `make build-mac SIGN_IDENTITY=-` from the checkout. In Bash, set `helper="$PWD/build/BaoBuddyHelper.app/Contents/MacOS/BaoBuddyHelper"`.
2. Set the address, subject, mount, and policy variables from step 2. Choose a new per-person mount for this setup. Skip the command with `--add-self`.
3. Run the QR export command in step 5. Import the profile on the phone, create its approval key, and transfer the public key to your Mac as `iphone-public.pem`.
4. Register that public key during server setup using the command below. The Mac does the administrative work. It does not need its own approval key for this path.

```bash
read -rs -p "Server admin token: " setup_token; echo
printf '%s\n' "$setup_token" | "$helper" server-setup --token-stdin \
  --mount "$mount" --subject "$subject" --policies "$policy" --max-hours 1 \
  --pubkey-file iphone-public.pem
unset setup_token
```

On the phone, select **Direct Token**, choose one hour, and tap **Review & Approve**. After approval, tap **Revoke Token** to end the grant. If your profile has no remote host, direct delivery is already selected.
