# Prepare your OpenBao or Vault server

**Applies to:** Server (needed by both apps)

This is the one-time server setup that the iPhone app and the Mac app both depend on. You need an OpenBao or HashiCorp Vault server you can administer, an admin token, and a **pre-existing read-only policy** for your first grant. The examples call that policy `app-read`.

BaoBuddy works with any OpenBao or HashiCorp Vault server reachable over HTTPS (plain `http://` is accepted only for loopback addresses). Self-signed leaf certificates and private CAs are supported through a pinned PEM. Without a PEM, the system certificate store is trusted and the app labels the server “TLS not pinned”.

## What the setup creates

- A **granter policy**, which limits what a device’s sign-in token can do.
- A **token role**, which limits the policies and lifetime of the grants you approve.
- A **JWT auth mount** (ES256) for one person, with a login role.
- A **registered public key** for each device that approves grants.

Use one mount per person. Every key on a mount can sign in as that mount’s subject. All devices registered on the mount sign in as the same person.

Each server deployment uses its own Secure Enclave signing key on the device, its own JWT audience, and its own local Keychain slot, scoped to `(server, base path, namespace, TLS CA pin, mTLS client identity, mount)`. If you change one of those on purpose (rotating a pinned leaf certificate, changing `ca_pem`, or changing `mtls_client_identity`), you start a new trust domain. Register the device’s new key (`bao-buddy device add --self` on a Mac, or iPhone **Settings → Hardware Approval Key**) and update `bound_audiences`.

Choose one of the two ways below:

- [From a Mac with `bao-buddy`](#from-a-mac-with-bao-buddy), the easy option.
- [By hand with the `bao` or `vault` CLI](#by-hand-with-the-bao-or-vault-cli), from any machine.

## From a Mac with `bao-buddy`

You need the `bao-buddy` CLI from the Mac app. [Install the Mac helper](MAC.md#install-the-mac-helper) first. To register the Mac’s own approval key you need a provisioned copy. If the Mac only does the administration for an iPhone, an ad-hoc build is enough: run `make build-mac SIGN_IDENTITY=-` from the checkout and set `helper="$PWD/build/BaoBuddyHelper.app/Contents/MacOS/BaoBuddyHelper"`.

The admin token is read from the environment (`BAO_TOKEN` or `VAULT_TOKEN`) or from stdin (`--token-stdin`), never from a command-line flag, because flags show up in `ps` and shell history. `BAO_ADDR` or `VAULT_ADDR` sets the server address.

### Set the server details

Start a Bash shell and keep using it. Replace the example address and subject. Use the same address, namespace, TLS settings, and mount whenever you export a profile or register another device.

```bash
bash
```

```bash
helper=/Applications/BaoBuddyHelper.app/Contents/MacOS/BaoBuddyHelper
export BAO_ADDR=https://vault.example.com:8200
subject=alice
mount="jwt-$subject"
policy=app-read
# For a private CA, export BAO_CACERT=/path/to/ca.pem
# If your server uses namespaces, export BAO_NAMESPACE=your/namespace
```

### Run the setup

Use a new, dedicated mount for this person. The command writes a policy, token role, and JWT configuration at the chosen names. It reads your admin token at the hidden prompt and uses it once.

To register **this Mac**:

```bash
read -rs -p "Server admin token: " setup_token; echo
printf '%s\n' "$setup_token" | "$helper" server-setup --token-stdin \
  --mount "$mount" --subject "$subject" --policies "$policy" --max-hours 1 --add-self
unset setup_token
```

To register **another device’s public key**, such as an iPhone’s, replace `--add-self` with `--pubkey-file`:

```bash
read -rs -p "Server admin token: " setup_token; echo
printf '%s\n' "$setup_token" | "$helper" server-setup --token-stdin \
  --mount "$mount" --subject "$subject" --policies "$policy" --max-hours 1 \
  --pubkey-file iphone-public.pem
unset setup_token
```

Look for the mount and token role in the output. List more than one policy as a comma-separated value, such as `--policies app-read,k8s-deploy`.

### Register another device later

Add a device to a mount that already exists. `--self` registers this Mac. `--file` registers a PEM file from another device.

```bash
read -rs -p "Server admin token: " setup_token; echo
printf '%s\n' "$setup_token" | "$helper" device add --mount "$mount" \
  --file iphone-public.pem --token-stdin
unset setup_token
```

`device add` keeps the keys that are already registered.

## By hand with the `bao` or `vault` CLI

The commands use `bao`. With HashiCorp Vault, use `vault` in its place. Sign the CLI in to your server as an administrator first. The examples are for a person called `alice`.

### 1. Create the granter policy

The device sign-in token should **only** be able to mint grants through your per-person token role, revoke grants, and revoke itself (and optionally sign SSH keys or mint GitHub tokens server-side). It needs no `sudo`, and never `root`, `admin`, or read access to your secrets. The login role below sets `token_no_default_policy`, so every path the token needs is listed here. Save this as `granter-alice.hcl`.

```hcl
# granter-alice.hcl
path "auth/token/create/grant-alice" {
  capabilities = ["create", "update"]
}

path "auth/token/revoke" {
  capabilities = ["update"]
}

path "auth/token/revoke-accessor" {
  capabilities = ["update"]
}

path "auth/token/revoke-self" {
  capabilities = ["update"]
}

# Optional: sign ephemeral SSH user certificates
# path "ssh/sign/ops" {
#   capabilities = ["create", "update"]
# }

# Optional: mint GitHub push tokens on the server (vault-plugin-secrets-github permission set)
# path "github/token/push" {
#   capabilities = ["create", "update"]
# }
```

```bash
bao policy write granter-alice granter-alice.hcl
```

### 2. Create the token role

The token role limits which policies and lifetimes BaoBuddy can mint for this person. List more than one policy as a comma-separated value.

To let grants name one stored secret at a time, add `allowed_policies_glob="item-*"` and generate the policies with `bao-buddy scopes`. See [Scoped grants](SCOPES.md).

```bash
bao write auth/token/roles/grant-alice \
  allowed_policies="app-read" \
  disallowed_policies="root" \
  orphan=true \
  renewable=false \
  token_explicit_max_ttl=1h
```

### 3. Get the device’s public key

Add the server in your app, create its approval key, and save the public key as `device.pem` on the machine where you run these commands.

- **iPhone:** follow [Set up the iPhone app](IPHONE.md#3-add-your-server).
- **Mac:** run `bao-buddy init --addr https://openbao.example.com:8200 --mount jwt-alice` (or `bao-buddy init` after importing a profile). It prints the PEM to stdout.

### 4. Create the JWT mount and register the key

Use a deployment-bound audience, in the form `baobuddy://<host[:port]>[/ns/<ns>]/auth/<mount>[?base=<path>]`. If the profile pins a certificate or uses mTLS, the audience also carries `pin` or `mtls` hashes. Don’t compute them by hand. On iPhone, copy the exact value from **Settings → Hardware Approval Key → OpenBao JWT Auth Snippet**. With the Mac CLI, `bao-buddy export-profile` writes the exact value into the profile.

Vault trusts every key on a mount equally, and the device chooses the `sub` claim, so keep one person on each mount. The login role name, `granter`, is the default **JWT Role** in both apps.

Replace the address in `bound_audiences`. Replace the network in `token_bound_cidrs` with the network your devices sign in from, or delete that line.

```bash
bao auth enable -path=jwt-alice jwt

bao write auth/jwt-alice/config \
  bound_issuer="bao-granter" \
  jwt_supported_algs="ES256" \
  jwt_validation_pubkeys=@device.pem

bao write auth/jwt-alice/role/granter \
  role_type="jwt" \
  user_claim="sub" \
  bound_subject="alice" \
  bound_audiences="baobuddy://openbao.example.com:8200/auth/jwt-alice" \
  token_policies="granter-alice" \
  token_no_default_policy=true \
  token_ttl=2m \
  token_max_ttl=2m \
  expiration_leeway=5 \
  not_before_leeway=5 \
  clock_skew_leeway=5 \
  token_bound_cidrs="10.20.0.0/16" \
  claim_mappings="device=device" \
  claim_mappings="scope=scope"
```

The leeway settings matter: Vault’s defaults add 150 seconds to `exp` and 60 seconds of clock skew, which would let a 30-second JWT be used for about 3 minutes. `device` and `scope` are copied into the sign-in token’s metadata for your audit log. Both are claims the device chose, so treat them as a record, not proof.

### Register a second device by hand

A write to `auth/jwt-alice/config` replaces what was there. Read the current configuration first with `bao read auth/jwt-alice/config`. Then write it again with every key you want to keep, repeating `jwt_validation_pubkeys` once for each PEM file, along with any other settings you had.

```bash
bao write auth/jwt-alice/config \
  bound_issuer="bao-granter" \
  jwt_supported_algs="ES256" \
  jwt_validation_pubkeys=@first-device.pem \
  jwt_validation_pubkeys=@second-device.pem
```

## List and remove devices

With the Mac CLI, using the same address, namespace, TLS settings, and admin token as above:

```bash
bao-buddy device list   --mount jwt-alice                  # SHA-256 fingerprints registered on the server
bao-buddy device remove --mount jwt-alice <sha256-prefix>  # stop a lost device from signing in
```

By hand, remove the device’s PEM from `jwt_validation_pubkeys` by writing the configuration again without it.

Removing a device key stops new sign-ins only. It doesn’t revoke grants that device already minted, and it doesn’t remove its SSH key from a remote host. Revoke those grants, then remove the SSH key from any remote host. `bao-buddy device remove` prints both follow-up steps.

**Next:** [Set up the iPhone app](IPHONE.md) or [set up the Mac app](MAC.md).
