# Use the iPhone and Mac apps together

**Applies to:** iPhone app, Mac app

This page is for people who use both apps. They are independent. You need a [prepared server](SERVER.md) and, for pairing, a [server profile on the Mac](MAC.md#2-save-a-profile-and-test-the-connection).

## Pair the iPhone from the Mac

Pairing copies a server profile to the phone as a QR code, so you don’t have to type it in.

1. On the Mac, open **Settings → Servers**, find the server, and choose **Share & Export → Pair iPhone (QR Code)…**. Or run `bao-buddy export-profile --qr` with the same server flags you use to export a profile.
2. On the iPhone, open **Settings → Add Server → Scan Pairing QR Code…** and scan it.
3. Check the server address, then tap **Import**.

Pairing doesn’t copy keys. Next, [create the iPhone’s approval key](IPHONE.md#4-create-the-approval-key-and-register-it) and [register it on the server](SERVER.md#register-another-device-later).

## Send grants from the iPhone to your Mac

The Mac can be the remote host for a grant you approve on the iPhone. The grant lands in the Mac’s login Keychain and shows in the menu bar. See [Receive grants approved on your iPhone](MAC.md#receive-grants-approved-on-your-iphone).

## What the apps don’t share

| On each device | What it means |
| --- | --- |
| Approval key | The iPhone and the Mac each create their own. Register each public key on the server. |
| SSH key for remote hosts | Each device has its own. A [remote host](../receiver/README.md#authorize-the-devices-ssh-key) must authorize each one that sends it grants. |
| Server profiles | Each app keeps its own list. Pairing or importing makes a copy, so a later edit on one device doesn’t change the other. |
| Activity log | Each device records the approvals and revocations made on it. |

## Revoke a grant from the other device

For a remote grant, the device that approved it keeps its accessor and revokes it through OpenBao or Vault. A grant approved on another device can only be revoked by that device, by the remote host, or by an admin. See [the threat model](THREAT_MODEL.md#remote-revocation-needs-the-accessor).

If you lose a device, [remove its key from the server](SERVER.md#list-and-remove-devices), revoke the grants it minted, and remove its SSH key from any remote host.
