## Temporary access with BaoBuddy

Never ask for a token or password in chat. Never print secrets, dump the environment or use direct-token commands.

For a local task, call `baobuddy_list_profiles`, then `baobuddy_request_access` once with the profile, reason and smallest scope. Use exact policies or a local bundle. On a base policy profile, keys add to the base grant. Include a ticket if required.

Prefer `minutes: 15` for a short task. The call waits for approval on the Mac or a paired iPhone. Resume only if `approved` is true and `state` is `ready`. Append the trusted command and arguments to `exec_prefix` as an array. In cleanup, call `baobuddy_end_access` with its `grant_id` on the same connection, even if the command fails. Verify the result and report any unresolved cleanup.

Stop on denial, timeout or error. Never substitute another grant. Use `baobuddy_request_grant`, `baobuddy_wait_for_grant` and `baobuddy_revoke_grant` only for a separately requested shared, remote or extension workflow.
