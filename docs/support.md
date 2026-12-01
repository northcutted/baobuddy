# BaoBuddy support

**Applies to:** iPhone app, Mac app, Receiver, Server

If you’re setting things up for the first time, start with [your first local grant](../examples/quickstart/README.md) or [the setup guide for your own server](SETUP.md). These checks help narrow down where a request stopped.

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
