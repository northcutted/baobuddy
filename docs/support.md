# BaoBuddy support

**Applies to:** iPhone app, Mac app, Receiver, Server

If you’re setting things up for the first time, start with [your first local grant](../examples/quickstart/README.md) or [the setup guide for your own server](SETUP.md). These checks help narrow down where a request stopped.

## An Agency request does not open

Exit Demo Mode before opening a real link. On the approving device, open **Agency Ops → Grants** and find the same ID under **Request details**. If the request is still pending, choose **Review in BaoBuddy**. A workspace with a pending request or active grant cannot start a second one.

If BaoBuddy reports a profile mismatch, check the profile name, read and write policies, and pinned receiver with your operator. A profile name must identify exactly one saved server. If a key changed, verify the replacement independently before importing it. [Connect your site](AGENCY.md#connect-your-site)

## Agency cannot confirm revocation

In **Grants → Recent activity**, find the request ID. **OpenBao confirmed** means the issuer accepted the revocation. If you see **OpenBao revocation unconfirmed** or a local removal, record the original expiration time. A failed read through Agency alone cannot prove that the issuer revoked the token.

On the approving iPhone, [finish revocation through OpenBao](IPHONE.md#finish-revocation-after-a-remote-grant-disappears) with **Revoke with server**. On the approving Mac, select the original server and remote host, then choose **Revoke** beside **Recorded Grant**. If neither device has a matching record, ask the issuer operator to check the grant. Treat the token as potentially usable until revocation is confirmed or the token expires.

## A Mac agent is still waiting

Open **Settings → Integrations** on the Mac. If you review on iPhone, keep BaoBuddy open in **Requests** with the paired Mac selected. Both devices need to reach each other. A suspended phone cannot discover a new task.

If the client timed out, check **Task history** on the Mac before trying again. Review any remaining access on the phone. [Recover or end a task](../examples/agent-prompts/README.md#recover-or-end-access)

## The app opens but can’t reach my server

**Applies to:** iPhone app, Mac app

On iPhone, try **Settings → Try Demo Mode** ([demo guide](DEMO.md)) to see the approval flow offline. For a real grant, check that the device can reach your server’s HTTPS address. A phone’s `127.0.0.1` points to the phone. If your server uses a private CA, confirm that the profile contains the right PEM. On the Mac, run `bao-buddy health --profile "My Vault"` with your profile name.

## Face ID, Touch ID, or sign-in fails

**Applies to:** iPhone app, Mac app

An ad-hoc Mac build can open the menu bar but cannot sign grants. Use a [provisioned helper](MAC.md#install-the-mac-helper). If signing succeeds but Vault rejects the login, check the registered device key, JWT mount, subject, and audience for this profile. The sign-in JWT lasts 30 seconds, so check the device and server clocks too.

## A grant works locally but fails on the remote host

**Applies to:** Receiver, with the iPhone app or the Mac app

Check the two SSH keys separately. The destination’s public host key belongs in the BaoBuddy profile. The approving device’s public SSH delivery key belongs in the receiver account’s restricted `authorized_keys` entry. Run `baobuddy-receiver --config /etc/baobuddy/receiver.json doctor` as that account to check issuer access and filesystem permissions. [Remote setup](../receiver/README.md)

## Revoke reports a cleanup error

**Applies to:** iPhone app, Mac app, Receiver

Check the message for which operation failed. The issuer may already have invalidated the token. Restore access to the configured credential paths and retry cleanup. [Revoke and clean up](../receiver/README.md#revoke-and-clean-up)

## Ask for help

**Applies to:** iPhone app, Mac app, Receiver, Server

For ordinary bugs, [open a GitHub issue](https://github.com/northcutted/baobuddy/issues). Include the component, OS, and the step where the result first differed from the guide. **Copy Diagnostics** can help: on iPhone it is in Help & About, and on Mac it is in **Settings → General → Support & Links**. Leave out tokens, private keys, and internal certificates. For a security issue, use the [private reporting instructions](../SECURITY.md).
