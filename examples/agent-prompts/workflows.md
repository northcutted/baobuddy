# Example tasks

## Read-only investigation on this Mac

> Ask BaoBuddy for the smallest read-only grant that covers the staging health check. Use `baobuddy_request_access` with a reason. When I approve, run the trusted check with the returned `exec_prefix`, report only its result, and call `baobuddy_end_access` with that grant ID even if the check fails.

## Deployment with a change ticket

> Show me the exact plan first. After I confirm the plan, request the deploy policy for one hour with `baobuddy_request_access`. Include the change ticket and purpose. Only after approval on my Mac or paired iPhone, use the returned command prefix for the trusted deployment tool. Verify health and end that grant with `baobuddy_end_access`.

## Shared grant workflow

Use this path for an explicitly shared Mac grant, shared iPhone handoff, credential extensions or a remote receiver. The shared wait tool can find a matching grant issued earlier. It cannot establish that this request was approved.

> Check `baobuddy_status` for the named remote host. Request only the needed scope with `baobuddy_request_grant` and a clear reason. Open the returned link if needed. Wait for my approval and check `baobuddy_wait_for_grant`. Run the remote task, verify the result and revoke the grant you requested with `baobuddy_revoke_grant`. Leave any pre-existing grant alone.

## Infrastructure plan and apply

> Use `baobuddy_request_access` for local read access and the returned prefix for a trusted plan command. End that grant and show me the sanitized plan. Only after I approve the plan, request a separate grant for the write, run the approved apply through its prefix, verify the result and end the write grant.
