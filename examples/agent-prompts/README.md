# Let an agent request temporary access on your Mac

Connect an agent to the [BaoBuddy Mac helper](../../docs/MAC.md) with a saved OpenBao or HashiCorp Vault profile. Register an approval key for each device you want to approve from. The agent and helper must run on the same Mac. The agent needs an MCP client that keeps the connection open and can run a local command.

If your agent runs in an Agency workspace, [review the workspace request in Agency Ops](../../docs/AGENCY.md). The rest of this guide covers agents running on your Mac.

**Try a read-only task first.** Pick one policy that covers a harmless check and a trusted command that prints only a result such as "staging healthy". Check which permissions that policy grants on your server.

## Connect the helper

Open the menu bar app and select **Integrations**. Choose your client, copy its configuration, then restart the client. **Test helper and server** checks the helper’s advertised tools, server reachability and the Mac signing key. The first real approval tests server registration. **Copy project rules** gives the agent instructions specific to your profile.

You can also run `bao-buddy mcp --print-config` and copy the block for your client. For a client that accepts `.mcp.json`, the default installation uses this configuration.

```json
{
  "mcpServers": {
    "baobuddy": {
      "command": "/Applications/BaoBuddyHelper.app/Contents/MacOS/BaoBuddyHelper",
      "args": ["mcp"]
    }
  }
}
```

For Codex, add this block to `~/.codex/config.toml`.

```toml
[mcp_servers.baobuddy]
command = "/Applications/BaoBuddyHelper.app/Contents/MacOS/BaoBuddyHelper"
args = ["mcp"]
tool_timeout_sec = 120
```

For an agent that only needs these three MCP tools, you can add `enabled_tools = ["baobuddy_list_profiles", "baobuddy_request_access", "baobuddy_end_access"]` to that block. This [Codex setting](https://developers.openai.com/codex/mcp/) limits which tools the client lists. It leaves shell permissions unchanged.

Set the client timeout to at least 120 seconds. Review and delivery must finish within 90 seconds. One request can wait on each connection. The Mac shows requests from different connections together.

## Approve on a paired iPhone

This is optional. For a Mac-only setup, go straight to [Ask once and resume](#ask-once-and-resume).

1. [Set up the iPhone](../../docs/IPHONE.md) for the same server. Its profile must match the Mac’s origin, base path, namespace, CA and mTLS identity setting. Both profiles must resolve the request to the same policies and risk level. The phone signs in with its own registered key. Its remote token role must allow the approved policies and the Mac’s network address.
2. On iPhone, open **Requests → Pair your Mac**. Create the SSH key if needed and copy its public key. Keep private keys on their devices.
3. On Mac, open **Settings → Integrations → Paired iPhones → Pair an iPhone**. Paste the public key, compare its fingerprint with the phone, and enter a Mac address reachable on your LAN or VPN. Creating the code enables the built-in SSH listener on every network interface. Use a trusted network and limit access with your firewall. No internet relay or Remote Login is needed.
4. In **Requests**, scan the new code within ten minutes. This code is separate from the server profile QR. Compare the Mac host fingerprint on both screens before tapping **Verify and pair**. The phone verifies a signed SSH connection before saving.
5. Keep BaoBuddy open on the phone and select the paired Mac. It checks for requests every five seconds in Requests and every fifteen seconds elsewhere while active. Pull to refresh. Optional local alerts can warn about expiry while the phone is locked. A suspended app cannot discover new requests until it runs again.

A new pairing grants task access only. Pairing an existing shared receiver key keeps its existing permissions. The same key can belong to only one profile on a given Mac. **Unpair** on the Mac removes task access for that key. **Forget this Mac** removes the phone’s saved pairing and retains its unexpired revocation records. End active grants separately.

## Ask once and resume

Run `bao-buddy agent-prompt --copy` for rules tailored to your profile. You can also use the [short rule](AGENTS.snippet.md) or the [agent skill](baobuddy/SKILL.md).

> Check staging with our trusted health check. Ask BaoBuddy for 15 minutes of app-read on My Vault. Continue when I approve, report only the health result, and end access even if the check fails.

This example asks for one policy on a profile with `local_access_scope` set to `policies`. Replace the profile and policy names with your own. You can also specify one saved local `bundle`.

```json
{"profile":"My Vault","policies":["app-read"],"why":"Check staging health","minutes":15}
```

A profile with `base_plus_keys` starts with its base read policy. Omit `policies`. Each named `keys` entry adds access. Use `write` only for a change. The reason must satisfy the profile's audit rules. Choose `minutes` of 15, 30 or 45, or use whole `hours` within the profile limit. Omit both to use one hour or the bundle's duration.

1. The agent calls `baobuddy_list_profiles`. Check that `baobuddy_request_access` and `baobuddy_end_access` are in the client's tool list.
2. The agent calls `baobuddy_request_access` once and waits for a decision.
3. Review the server, Mac destination, policies, duration and reason in the menu bar or on the paired phone. The client name and reason are self-reported. Choose **Deny** or approve with biometrics. The original call waits for the exact grant to reach its own Keychain entry. The first successful decision closes the request on both devices.
4. Only a reply with `approved: true` and `state: "ready"` lets the agent continue. It contains a `grant_id`, expiry, policies and an `exec_prefix` argument array. Append the trusted executable and arguments as separate elements, for example `[...exec_prefix, "./check-staging"]`. Run that array directly. Never join it into a shell string. The client may require its usual permission to run the command.
5. In a cleanup step, call `baobuddy_end_access` on the same connection with `{"grant_id":"<returned UUID>"}`, even if the command failed. Check the reply. `revoked` confirms server revocation, `inactive` means the issuer already rejected the token, and `cleanup_pending` means the server revoked it but local cleanup needs attention. Treat `unknown` or `unconfirmed` as unresolved.

Stop on denial, timeout or error. Never retry silently or substitute a shared grant. If a request reports `cleanup_pending`, report it and try ending the returned ID. A normal disconnect triggers a cleanup attempt. A crash or network failure can leave access active until the issuer expires it and a stale entry in Keychain.

## Recover or end access

Select **Revoke** in the menu bar or **Revoke access** on the paired phone. A connected Mac revokes its own token and clears the task from its Keychain. The phone keeps a separate revocation record for each task it approved, even after a Mac-reported revocation. **Revoke with server** works even when the Mac is unreachable. Only a successful direct revocation or the original deadline retires the phone’s record. A failed lookup or an unanswered cleanup request leaves the result unconfirmed.

If the client disappears, the Mac starts cleanup after 35 seconds without a heartbeat. After a restart, the Mac cancels pending reviews and tries to revoke interrupted grants. Check **Integrations → Task history** for cleanup problems. Keep the issuing profile available, restore connectivity and retry. Clearing finished history leaves active tasks and unresolved records in place.

## What approval covers

MCP replies contain no bearer token. The command receives one in its environment. Only run trusted programs that keep secrets out of output and logs. Approval covers the policies for the grant's lifetime. It does not restrict execution to one command or isolate jobs that share a macOS account. See the [threat model](../../docs/THREAT_MODEL.md#ai-agents-and-the-mcp-server).

For other remote hosts, credential extensions or an intentionally shared Mac grant, use the [shared grant workflow](workflows.md). Shared status, wait and revoke tools apply to those grants only.
