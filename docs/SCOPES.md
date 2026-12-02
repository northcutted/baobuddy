# Scoped grants

**Applies to:** iPhone app, Mac app, Receiver, Server

A scoped grant gives an agent or script one secret, or one command on one host, instead of everything a token role allows. You define the boundary once on the server. BaoBuddy then hands out time-boxed slices of it, one per approval, and you see exactly what each slice contains before you approve with Face ID or Touch ID.

This page is for people who run their own OpenBao or Vault server. You need a working BaoBuddy setup first ([Prepare your server](SERVER.md)).

## How the pieces fit

- **The boundary** is on the server and enforced by OpenBao or Vault: the token role's allowed policies, and the SSH role. Nobody can approve something outside it, however the request is worded.
- **The slice** is chosen per approval: which policies go on the token, which SSH hosts, an optional fixed command, and the hours.
- **One policy per stored item** is generated, never written by hand. A grant that names `item-lab.unifi-iac` can read that one secret and nothing else.

Everything here is optional. A profile that uses none of it behaves as before.

## Quick path: `bao-buddy scopes`

You need a KV v2 mount, a saved profile that already works (`bao-buddy server-setup`, then import), and an admin token in `BAO_TOKEN` or `VAULT_TOKEN`. Pipe the token in with `--token-stdin` if you don't want it in the environment.

1. **See what would change.** This lists item names under `lab/` in the `kv` mount and changes nothing:

   ```bash
   bao-buddy scopes plan --kv-mount kv --path lab
   ```

2. **Apply it.** The command is safe to run again. It prints what it did:

   ```bash
   bao-buddy scopes apply --kv-mount kv --path lab
   ```

3. **Copy the updated profile to your iPhone**, if you use it there: `bao-buddy profile show NAME --copy`, then paste it into **Settings → Add Server → Import Profile JSON…**.

4. **Request one item.** On the Mac:

   ```bash
   bao-buddy grant --policies item-lab.unifi-iac --hours 1 --why "check the router config"
   ```

   Add `item-lab.unifi-iac-write` to the list for write access. The write policy doesn't include read: name both to get both.

For one item at path `P` in mount `M`, `scopes apply` writes:

| What | Name | Content |
| --- | --- | --- |
| Read policy | `item-<slug>` | `path "M/data/P"` with `read` |
| Write policy | `item-<slug>-write` | `path "M/data/P"` with `create`, `update`, `patch`, `read` |
| No-secrets policy | `item-none-granted` | No paths |
| Token role | each role in the profile | `item-*` added to `allowed_policies_glob`. Everything else on the role stays as it is |
| Profile | the saved profile | A catalog entry per item, `item-*` in `grant_policy_patterns`, and `item-none-granted` as `no_secrets_policy` |

The slug is the item path in lower case, with `/` as `.` and any character outside `a-z 0-9 . _ -` as `_`. `lab/UniFi-IaC` becomes `lab.unifi-iac`. Two items that would get the same name, or an item whose slug is `none-granted`, are an error. An item whose name has characters a policy path can't carry safely (a space, a quote) is skipped and listed.

Things the command never does:

- It never reads a secret. It lists item names only (the KV metadata `LIST` endpoint).
- It never overwrites or deletes a policy that doesn't start with the line `# Managed by BaoBuddy scopes. Do not edit.` Every policy it writes starts with that line.
- It never deletes the policy of an item that disappeared, unless you add `--prune`, and then only policies that carry the marker.
- It never removes a catalog entry, and it keeps the labels, groups, `elevated` flags and default selection you edited. Entries are matched by policy name.

Options: `--prefix` changes the `item-` prefix (at least three characters), `--token-role` names the roles to update (the profile's local and remote roles by default), `--profile NAME` picks the saved profile, `--no-profile` changes the server only, and `--init-catalog` lets a profile that has no policy catalog start one. Without it, `apply` stops rather than switch a Read / Write profile to choosing policies by name.

The admin token needs: `list` on `<kv>/metadata`, `list` and `read` on `sys/policies/acl`, `create`, `update` and (for `--prune`) `delete` on `sys/policies/acl/item-*`, and `read` and `update` on `auth/token/roles/<role>`.

If you use the [receiver](../receiver/README.md) with an `allowed_policies` list, add `"allowed_policy_globs": ["item-*"]` to its configuration, or it refuses these grants.

## Manual path

Do by hand what `bao-buddy scopes` does. If you don't use KV, or your layout isn't one item per path, this is the way.

**1. Write the policies.** One per thing you want to grant, with the read level and the write level separate:

```bash
bao policy write item-lab.unifi-iac - <<'HCL'
# Managed by BaoBuddy scopes. Do not edit.
path "kv/data/lab/unifi-iac" {
  capabilities = ["read"]
}
HCL

bao policy write item-lab.unifi-iac-write - <<'HCL'
# Managed by BaoBuddy scopes. Do not edit.
path "kv/data/lab/unifi-iac" {
  capabilities = ["create", "update", "patch", "read"]
}
HCL

bao policy write item-none-granted - <<'HCL'
# Grants nothing. Used for SSH-only grants.
HCL
```

Leave out the marker line on policies you write by hand, so `bao-buddy scopes` never touches them. Don't use `root` or `default` as a name.

**2. Let the token role mint them.** `allowed_policies_glob` takes patterns. A write that names only the glob leaves the role's other settings as they are:

```bash
bao write auth/token/roles/grant-alice allowed_policies_glob="item-*"
```

The role keeps its `allowed_policies`, `orphan=true`, `renewable=false` and `token_explicit_max_ttl`. The server enforces the glob: a request for a name outside both lists is refused.

**3. Describe them in the profile.** Add what the app should show and accept (full key list in the [reference](REFERENCE.md#scoped-grant-settings)):

```json
"grant_policies": [
  {
    "name": "item-lab.unifi-iac",
    "label": "UniFi IaC",
    "group": "Lab",
    "write": "item-lab.unifi-iac-write",
    "path": "kv/lab/unifi-iac"
  }
],
"grant_policy_patterns": ["item-*"],
"no_secrets_policy": "item-none-granted"
```

An entry's `write` names the policy that adds write access. A policy name that isn't in the catalog is still accepted when it matches a pattern, so you don't have to list every item. The app marks those as not in the catalog and treats the request as elevated.

## Request words

A request is the text after `r=` in a [deep link](REFERENCE.md#deep-links-baobuddy), or what `bao-buddy grant` builds from its flags. Three words are new:

| Word | Meaning |
| --- | --- |
| `POLICIES=none` | Selects the profile's `no_secrets_policy`. It must come with `SSH=`, `PUSH=1` or `EXT=`, because it grants nothing on its own |
| `CMD=<command>` | A fixed SSH command. It takes the rest of the line, so it goes after every other word and before `WHY=` |
| `BUNDLE=<id>` | Expands to a bundle's request. Combine it only with `HOURS=` and `WHY=` |

Nothing is added for you. `POLICIES=item-lab.unifi-iac-write` puts only the write policy on the token. In a link, BaoBuddy writes the no-secrets policy under its own name rather than `none`.

## Building a grant by hand

The Grants tab on the iPhone and **New Grant** in the Mac menu bar window show the same choices. A server that uses none of the settings on this page looks as it did before.

- **Bundles** come first, when the server has any. Tap one to fill in the choices below it: the policies, SSH hosts, command and hours. Then change what you like. The bundle's name shows a check mark only while the choices still match it, and a bundle that needs a remote host is hidden when the grant goes to this device.
- **Secrets** are listed under their `group`, with ungrouped entries first and without a heading. Each row shows the label, and the `path` when the entry has one. An entry with a `write` policy has three settings: **Off**, **Read**, and **Read & write**. **Read & write** puts both policies on the token. An entry without a `write` policy is a switch. Write entries, and entries marked `elevated`, show the orange warning triangle. Entries marked `default_selected` start as **Read**.
- **A long catalog** (more than eight entries) adds a **Filter secrets** field and folds the groups. The filter matches the label, name, description, path and group. A group that holds a chosen entry starts open, and a group shows how many of its entries are chosen.
- **No secrets.** With a `no_secrets_policy`, you can turn every secret off and still review the grant when you chose an SSH host or a credential. The composer says **No secrets**, and the request carries exactly that one policy. Without a `no_secrets_policy`, a grant needs at least one policy.
- **Run only this command** appears under the SSH hosts once you choose a host, unless `ssh.commands` is `off`. Leave it empty and the composer says **Shell**, a full login on every selected host. Type a command and it says **Only this command**. With `ssh.commands` set to `required` the field is mandatory and the composer says the server never grants a shell. The field keeps the command to one line of plain ASCII, turns a smart quote or dash the keyboard added back into a plain one, and shows the reason beside the field when the command isn't allowed (for example, it contains non-ASCII text or `WHY=`).

The review button builds the request with the same code a link or the CLI uses and checks it against the server's rules. A request that breaks one is explained instead of opening the approval screen. On the Mac, which has no separate review step, the **Approve** button does this before Touch ID, and the reason shows above the button. Switching server, profile or the grant's target puts the choices back to their defaults, and a grant for this device drops SSH hosts and the command.

## What the approval screen shows

A grant link is untrusted input, so the sheet on the iPhone and the card on the Mac always show, before the biometric prompt:

- every policy that will go on the token, with its label, group, `path` when the catalog gives one, whether it reads or writes, and its raw name;
- a warning on each policy the catalog doesn't list;
- "No secrets" when the no-secrets policy is the only policy;
- each SSH host with its login, and either **Shell** or the exact command in a monospaced block that wraps and is never cut off;
- the bundle's name, next to the full scope it expanded to.

On the Mac, the Touch ID prompt text includes the command too. Face ID on the iPhone shows no request text, so the sheet is the only place the command appears there: read it before you approve.

## Fixed SSH commands

A request with `CMD=` gets one SSH certificate whose `force-command` is that command, on every host in the grant. sshd then runs it through the account's login shell whatever the client asks for. The command is 1 to 256 bytes of printable ASCII and can't contain `WHY=` in any letter case. It needs a remote target and at least one SSH host.

Set `ssh.commands` in the profile to decide whether requests may use it:

- `allowed` (the default): a request may carry `CMD=`.
- `off`: `CMD=` is rejected.
- `required`: an SSH request without `CMD=` is rejected. This profile never grants shells.

### What the SSH role needs

BaoBuddy sends `critical_options` with `force-command` and never sends `extensions`, so the role's `default_extensions` apply and the role has to be set up for that:

```bash
echo '{
  "key_type": "ca",
  "allow_user_certificates": true,
  "allow_user_key_ids": true,
  "allowed_users": "*",
  "ttl": "1h",
  "max_ttl": "12h",
  "allowed_critical_options": "force-command",
  "default_extensions": {"permit-pty": ""}
}' | bao write ssh/roles/ops -
```

- `allowed_critical_options` should list `force-command` (and `source-address` if you use it). When it's empty, the server allows any critical option.
- `default_extensions` must not include `permit-port-forwarding`, `permit-agent-forwarding`, `permit-X11-forwarding` or `permit-user-rc`. A program that needs a terminal still works with `permit-pty`.
- `allow_user_key_ids` is needed because BaoBuddy sends a `key_id` for the audit trail. This is true for shell grants too.
- Set `allowed_users` and the host's `AuthorizedPrincipalsFile` so each principal maps to the login you intend.

### BaoBuddy checks the certificate

The server decides what it signs, so BaoBuddy checks the certificate before it delivers it. For a command grant, any of these revokes the grant and shows an error that names the cause:

- `force-command` is missing, appears twice, or differs from the approved command by even one byte;
- there is a critical option other than `force-command` and `source-address`;
- there is an extension other than `permit-pty`. The error names it and says the role's `default_extensions` must not include it for command grants.

Shell grants get no new checks.

## Bundles

A bundle is a named, pre-written scope: a label and a request string. Pick it with `BUNDLE=deploy`, or with `bao-buddy grant --bundle deploy --why "release 42"`. It isn't a policy and adds nothing the request couldn't say itself.

```json
"bundles": [
  {
    "id": "deploy",
    "label": "Deploy the web app",
    "description": "Run the deploy script on the build host",
    "request": "HOURS=1 POLICIES=item-deploy.token SSH=build CMD=/usr/local/bin/deploy"
  }
]
```

The `request` is a normal request string with no `WHY=` and no `BUNDLE=`. A given `HOURS=` replaces the bundle's hours, and the reason is always given when you ask. BaoBuddy parses every bundle against the profile when it loads or imports the profile, and refuses the profile if one doesn't parse. A bundle that uses SSH, `PUSH=1` or `CMD=` works only for a remote target. Up to 32 bundles, with unique ids.

## Limits

Read these before you rely on a scope.

- **A fixed command limits what is started, not what that program can do.** `docker exec -it web sh` is a shell. So is `vim`, `less`, `git` with a pager, or a script that takes an argument and runs it. The person approving reads the command.
- **A grant can't be narrower than one stored item.** KV policies cover a path, not a field inside a secret. Put secrets that need different access in different items.
- **Every process on the receiving account can use an active grant.** BaoBuddy limits what the token and certificate allow, not who on the host holds them. See the [threat model](THREAT_MODEL.md#the-remote-receiver).
- **Patterns are an app-side convenience.** A pattern only stops the app rejecting a name. A typo in a pattern can make the app accept a name you didn't intend, and the server's token role is what refuses it. Patterns match case-sensitively.
- **Older apps reject the new words, and one misreads `none`.** An app from before this feature rejects `BUNDLE=`, `CMD=` and unknown policy names, which is the intended failure. In a profile with a catalog, such an app reads `POLICIES=none` as "no policies given" and uses the default-selected entries. BaoBuddy's own links name the no-secrets policy instead of `none`, so they are safe. Don't write `POLICIES=none` links by hand for people on older apps.
- **An SSH certificate can't be revoked.** It lasts at most as long as the grant.

**Next:** Look up the keys and words in the [configuration reference](REFERENCE.md), or read how the checks fit together in the [threat model](THREAT_MODEL.md).
