# Set up BaoBuddy

If an operator gave you an Agency profile, [connect your workspace](AGENCY.md#connect-your-site). To set up your own server, you need administrative access to OpenBao or HashiCorp Vault.

The iPhone app and the Mac app are independent. Set up one or both. [Which parts do I need?](../README.md#which-parts-do-i-need)

If you don’t have a server yet, you can practise with the Mac app on a [disposable local OpenBao](../examples/quickstart/README.md). If you only want to see the iPhone screens, [try the offline demo](DEMO.md).

## 1. Prepare your server

[Prepare your OpenBao or Vault server](SERVER.md). Both apps depend on this one-time setup. You can do it with the Mac CLI, or by hand with the `bao` or `vault` CLI from any machine. Registering a device’s public key is part of it, so you’ll move between this page and your app’s page once.

## 2. Set up an app

- [Set up the iPhone app](IPHONE.md). A TestFlight invitation lets you install the beta directly on your phone. Building from source requires a Mac with Xcode.
- [Set up the Mac app](MAC.md). No iPhone is needed.

If you use both, read [Use the iPhone and Mac apps together](BOTH.md).

## 3. Optional: set up a remote host

[Set up a remote host (receiver)](../receiver/README.md) when you want to send a grant to another machine. Skip this step if you only use tokens on your iPhone or Mac.

If a step fails, see [Troubleshooting](support.md).
