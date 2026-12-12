# BaoBuddy

Give a script, an agent, or an Agency workspace temporary access to secrets. Review the destination, permissions, and time limit on your iPhone or Mac. Approve with Face ID or Touch ID. Your OpenBao or HashiCorp Vault server issues the token.

You can use the token yourself, save it in your Mac’s Keychain, or deliver it to a receiver over SSH. BaoBuddy connects directly to your server.

## Start here

- **Using Agency Ops?** [Review a workspace request](docs/AGENCY.md). Try it offline, then connect your site. A grant covers the whole workspace.
- **Running an agent on your Mac?** [Connect your MCP client](examples/agent-prompts/README.md). Review a task on the Mac or a paired iPhone. The agent can resume after approval.
- **Curious what an approval looks like?** [Try the iPhone demo](docs/DEMO.md). The simulator works, and the demo runs offline.
- **Have a Mac with Touch ID and a provisioned helper?** [Make your first local grant](examples/quickstart/README.md) against a disposable OpenBao server. You’ll approve one hour of read access and revoke it.
- **Ready to use your own server?** [Set up BaoBuddy](docs/SETUP.md): [prepare the server](docs/SERVER.md), then set up the [iPhone app](docs/IPHONE.md), the [Mac app](docs/MAC.md), or [both](docs/BOTH.md).
- **Sending grants to another machine?** [Set up a remote host](receiver/README.md).

<img src="app-store/screenshots-raw/en-US/iPhone%2018%20Pro%20Max-02_Approve.png" width="245" alt="An iPhone demo approval showing the destination, database policies, reason, and approval button">

The approval above is for the demo build runner. On a real grant, check the destination and policy names before you approve.

## Which parts do I need?

The iPhone app and the Mac app are independent. You need at least one. Either one depends on a [one-time setup of your server](docs/SERVER.md). Add the receiver only to send a grant to another machine.

| Part | What it is | When you need it | Where it runs |
| --- | --- | --- | --- |
| [iPhone app](docs/IPHONE.md) | The app that approves grants with Face ID | To approve grants on your phone | Your iPhone |
| [Mac app](docs/MAC.md) (Mac helper) | A menu bar app and the `bao-buddy` CLI | To approve grants on your Mac, use them in local scripts, or connect an AI agent | Your Mac |
| [Receiver](receiver/README.md) | A small Go program that takes delivery of a grant, started by the host’s SSH service | Only to send a grant to another machine | The remote host |

## Where the token goes

![Sequence diagram showing the device signing in to Vault, checking the issued grant, and choosing local storage or delivery over SSH](docs/media/architecture.png)

Your private signing key stays on the device. The server verifies the signature and enforces the allowed policies and maximum lifetime. BaoBuddy checks that the token it received matches the request you saw. The server cannot independently verify what appeared on your screen.

For remote delivery, the receiver checks the token with the server. A standalone receiver can write credential files for the workload. Agency keeps the token at its gateway and handles requests for the approved workspace. Revoking the token stops future Vault requests. Secrets the workload has already read can still be in its memory or files. [Read the threat model](docs/THREAT_MODEL.md).

A script with access to a bearer token can use it until it expires or you revoke it. The CLI’s direct mode prints the token to the caller. For an agent, choose Mac Keychain storage or a remote target so you can keep the token out of its chat transcript.

## Look something up

- [Profile JSON, CLI commands, deep links, and the SSH protocol](docs/REFERENCE.md)
- [Workload file permissions on a remote host](receiver/README.md#share-credentials-with-a-workload)
- [Add database credentials or other secret engines to a grant](docs/EXTENSIONS.md)
- [Grant one secret, or one SSH command, at a time](docs/SCOPES.md)
- [Approve, deny, and revoke access for an Agency workspace](docs/AGENCY.md)
- [Approve a waiting agent on the Mac or a paired iPhone](examples/agent-prompts/README.md)
- [Troubleshooting](docs/support.md) · [Privacy](docs/privacy.md) · [Report a security issue](SECURITY.md)
- [Build and contribute](CONTRIBUTING.md) · [MIT license](LICENSE)
