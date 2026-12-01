# Make your first local grant

**Applies to:** Mac app

You’ll put a sample greeting in a disposable OpenBao server, give your Mac read access for one hour, and revoke that access when you’re done. This walkthrough needs the Mac app: you need Docker Compose, a Mac with Touch ID, and a [provisioned Mac helper](../../docs/MAC.md#install-the-mac-helper). To try the interface without those, use the [offline iPhone demo](../../docs/DEMO.md).

Run the blocks below from the root of the checkout in the same Bash shell. Use a free loopback port 8200. This server runs in development mode with a known admin token and keeps its data in memory. Use it only for the walkthrough.

## Start OpenBao

```bash
helper=/Applications/BaoBuddyHelper.app/Contents/MacOS/BaoBuddyHelper
# For a provisioned source build, use this path instead:
# helper="$PWD/build/BaoBuddyHelper.app/Contents/MacOS/BaoBuddyHelper"
quickstart_addr=http://127.0.0.1:8200
demo() { docker compose -f examples/quickstart/compose.yaml "$@"; }
demo up -d --wait openbao
demo exec openbao bao status -address="$quickstart_addr"
```

Look for `Sealed false`. The receiver can stay off for this entire walkthrough.

## Create a sample secret and a read-only policy

```bash
demo exec -T -e BAO_ADDR="$quickstart_addr" -e BAO_TOKEN=baobuddy-quickstart-root openbao sh -ec '
  bao kv put secret/app/demo greeting="hello-from-baobuddy"
  printf "path \"secret/data/app/*\" { capabilities = [\"read\"] }\n" | bao policy write app-read -
'
```

## Register your Mac and save the profile

```bash
BAO_TOKEN=baobuddy-quickstart-root "$helper" server-setup --addr "$quickstart_addr" \
  --mount jwt-demo --subject demo --policies app-read --max-hours 1 --add-self

"$helper" export-profile --addr "$quickstart_addr" --name Quickstart \
  --mount jwt-demo --subject demo --policies app-read --max-hours 1 --save
```

Expect a saved profile named **Quickstart**. If you already use BaoBuddy, saving a profile makes it active. You can select your usual profile again afterward.

## Approve the read and use it

```bash
"$helper" grant --profile Quickstart --on local --hours 1 --policies app-read --why "Read the demo greeting"
"$helper" status --profile Quickstart --on local
```

Approve the Touch ID prompt. Status shows the time remaining and the Keychain service name. Copy the service name (the part beginning with `openbao-grant.`, without the closing parenthesis). Paste it at the next prompt. This passes the token directly to the example reader and prints only the greeting.

```bash
read -r -p "Keychain service from status: " service
security find-generic-password -s "$service" -a "$(id -un)" -w | \
  demo exec -T -e BAO_ADDR="$quickstart_addr" openbao sh -ec '
    IFS= read -r BAO_TOKEN
    export BAO_TOKEN
    bao kv get -field=greeting secret/app/demo
  '
```

You should see `hello-from-baobuddy`. If macOS asks whether to allow access to the Keychain item, check the item name before approving.

## Revoke and clean up

```bash
"$helper" revoke --profile Quickstart --on local
"$helper" status --profile Quickstart --on local
demo down
```

Status should say **No active grant.** Stopping the dev server discards the sample data. To remove the saved local profile, run `"$helper" profile remove Quickstart`.

**Next:** [Set up BaoBuddy with your own server](../../docs/SETUP.md).
