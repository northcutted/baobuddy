# Try a grant without a server

**Applies to:** iPhone app

The iOS demo gives you a pretend OpenBao server and build runner. You can approve a request, see its time limit, and revoke it without entering an address or connecting to a host. This page is for anyone who wants to see how BaoBuddy works before setting up a server.

## Open the demo

1. Use the Xcode version named in [the project configuration](../.github/ios-release.json). From the source checkout, open `BaoBuddy.xcodeproj` in Xcode. Choose the **BaoBuddy** scheme, select an iPhone simulator, and press **⌘R**. The simulator uses a software signing key. For the hardware experience, run a signed build on your own iPhone.
2. Tap **Try Demo** on the welcome screen. If you already have a profile, open **Settings → Try Demo Mode**. Look for the **Demo Mode** banner and **Demo OpenBao** on the Grants tab.
3. Choose **Remote Host** and the demo build runner. Select a policy and a duration, then tap **Review & Approve**. Read the target and the policy names on the approval sheet. Tap the approval button at the bottom.
4. On **Grants**, check the **Active Grant** and its remaining time. Tap **Revoke Grant** and confirm. Pull down on the Grants tab to refresh and see that the grant has ended.
5. For the on-device version, choose **Direct Token** instead. After approval, the token appears on your device. You can revoke it from that screen. Tap **Settings → Exit Demo Mode** when you’re finished.

![Demo walkthrough: the Grants tab with no active grant, the approval sheet, the active remote grant with its countdown, and the recent activity list](media/ios-grant.gif)

[Still approval screenshot](../app-store/screenshots-raw/en-US/iPhone%2018%20Pro%20Max-02_Approve.png) · [Still dashboard screenshot](../app-store/screenshots-raw/en-US/iPhone%2018%20Pro%20Max-01_Dashboard.png)

## Watch the Mac CLI do a real read

![Terminal recording of a local OpenBao demo: the approved read succeeds, an unrelated read is denied, and token lookup fails after revocation](media/cli-demo.gif)

In the recording, the operator requests the `db-readonly` policy and keeps the direct token in a shell variable. The database read returns `app_ro`. The read outside that policy returns `403`. After revocation, the server rejects the token itself. The separate Touch ID dialog is outside the terminal recording.

[Play the MP4 with playback controls](media/cli-demo.mp4)

**Next:** [Set up BaoBuddy](SETUP.md) with your own server. With the Mac app, you can first [make a local grant](../examples/quickstart/README.md) against a disposable server.
