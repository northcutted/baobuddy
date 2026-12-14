# Review an Agency workspace request

**Applies to:** iPhone app, Mac app, Agency Ops

An agent in an Agency workspace can ask for temporary access to OpenBao. You review the request in BaoBuddy on your iPhone or Mac. Agency tracks the decision and the time left.

**Everyone who can run code in that workspace can use the grant.** Check what else is running before you approve. If only one job should have access, give it a separate workspace.

## Try it offline

On iPhone, choose **Try Demo → Grants → Try an Agency request**. In **Requests**, choose **Review write access**. On Mac, open **Settings → Integrations → Agency workspace** and choose **Review write access**.

<img src="media/agency-review.png" width="264" alt="Practice request for demo-staging. The review shows read and write access, one hour, the reason, request ID, policies, receiver and issuer.">

The example asks to update a staging backup schedule. Check both policies, then choose **Simulate approval**. End the sample access and [try denying a request](DEMO.md#review-a-sample-agency-request). Practice uses no credentials.

## Connect your site

Ask your operator for the Agency profile file or QR code and a trusted copy of the receiver’s SSH host fingerprint. You can use an enrolled iPhone directly. Pairing with a Mac is for [tasks running on that Mac](../examples/agent-prompts/README.md).

1. Leave Demo Mode. Connect to the network or VPN that serves your site.
2. Import the profile in **Servers**. On iPhone you can also scan the profile QR code.
3. Compare the issuer, receiver, and host fingerprint with the operator’s records. Save the profile under the supplied name, such as `Agency-demo`. If that name already exists, check the existing registration before making a change.
4. Register this device’s approval public key with the issuer and its SSH public key with the receiver. Keep both private keys on the device.

If you run the site, use `agency-pair` from the Agency client kit to generate the profile. The [profile and link reference](REFERENCE.md#agency-workspace-requests) describes the policy mapping. A local profile check alone cannot confirm enrollment. See [what each system enforces](THREAT_MODEL.md#agency-workspace-access).

## Sync revocations on iPhone

Connect once per saved server and remote host. The gateway must support signed revocation receipts and the SSH receiver must support the Agency v5 command. You can keep your existing profile and enrolled keys.

1. In BaoBuddy, select the Agency server under **Grants**.
2. On the same iPhone, open your usual signed-in Agency Ops site. Under **Grants → Sync revocations with BaoBuddy**, note the code and choose **Connect BaoBuddy**.
3. Check the profile name and compare the code in the alert with the code on that Ops page. If either differs, choose **Cancel**. If they match, choose **Connect**. Connecting authorizes no grants.
4. Return to BaoBuddy after revoking in Ops, or pull down on **Grants**. A verified confirmation shows **Revoked by Agency** and adds an entry to **Activity**. No second revoke is needed for that grant.

**Disconnect Agency sync** removes the verification key for this profile and host. It leaves saved records and live access unchanged. To rotate the key, disconnect first and reconnect from Ops after verifying the new code.

## Review a live request

1. Open **Agency Ops → Grants** on the approving device. Find the pending request. For a first test, choose **Request access**, a test workspace, **Read only**, and **1 hour**. Enter a reason without secrets and choose **Create request**.
2. Expand **Request details** to find the ID. Choose **Review in BaoBuddy**.
3. Match the ID, workspace, reason, duration, and access level to Ops. Check the destination and policy names against your saved profile. A write request includes both the read and write policies.
4. If anything differs, close the review and choose **Deny** in Ops. Closing the sheet leaves the request pending.
5. To approve, confirm in BaoBuddy with biometrics. Return to Ops and wait for **Active** on the same ID before starting the work. A delivery message alone cannot confirm access.

## End access and verify the result

For a first test, check that one permitted read works and an unrelated read fails. Report only the outcome. Never paste a token or a secret value into chat.

Choose **Revoke** in Ops as soon as the work ends. Check **Recent activity** for **OpenBao confirmed**, then repeat the permitted read. It should now fail. If the issuer cannot confirm revocation, [investigate the remaining token lifetime](support.md#agency-cannot-confirm-revocation).

If you sent the grant directly from BaoBuddy, you can also revoke it from Ops. A workspace can lose access before OpenBao confirms revocation. On the approving iPhone, open **Grants**, select the original server and pull down to refresh.

If you see **Verification pending** or **Revoke with server**, the phone still has at least one unconfirmed record for this host. This can happen if sync is off, the gateway restarted, the receipt left recent history, or a different grant remains. Reconnect to the network and refresh. For manual recovery, check the host in the alert. Choose **Cancel** to leave the records alone or **Revoke** to [check all saved grants for that server and host](IPHONE.md#finish-revocation-after-a-remote-grant-disappears) and end any that are still active. Grants from other devices stay in place.
