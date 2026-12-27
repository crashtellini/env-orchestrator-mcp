# Registrar orchestration (v0.8)

One MCP interface for Porkbun and Cloudflare Registrar. The adapter uses each
provider's direct HTTPS API, not a provider CLI, browser, or an unrestricted
downstream MCP tool. Domain registration is distinct from production deployment.
Both registrar adapters support sandbox and live registration; tests are
network-free and no real account has been exercised.

## Owner setup (one time per project)

1. Start from [the example](../examples/domain-registrars.json). Add the
   `domain` section to the project's **private** manifest (or use the domain-only
   example). Replace the example account ID and domain candidates. For one
   registrar, remove the other from `registrars` and omit `cloudflare_account`
   if not using Cloudflare. Supported candidates are exact lowercase ASCII
   names ending in .com/.net/.org/.dev/.app, max five. Costs are USD cents,
   bounded to $100; premium names are excluded. Start in sandbox.
2. Set `purchase_enabled: true` when ready to test registration. Register or
   additively amend the private manifest via the existing local owner workflow.
   Existing registrar policy cannot be changed with additive amendment. Use a
   separate sandbox project/state from live, and choose live explicitly when
   issuing the actual owner policy. Restart the MCP process after amendment.
3. Enroll dedicated credentials in the local encrypted vault:
   ```bash
   env-orchestrator enroll-registrar domain-demo --provider porkbun
   env-orchestrator enroll-registrar domain-demo --provider cloudflare
   ```
   Porkbun: create API keys with only read/purchase scope and the smallest
   account-side spend limit. Use sandbox keys (`pk1_sb_`, `sk1_sb_`) for
   sandbox mode. Live purchases use existing prepaid account credit, require
   verified account email/phone and sufficient funds, and use account
   registrant/renewal defaults. Review and disable auto-renew in the owner's
   account if unwanted; this tool does not alter existing domains.
   Cloudflare: create an account-scoped Registrar token with the required
   read/write permissions. Sandbox uses the separate `registrar-sandbox`
   namespace even with the same token format. For live registration, set up
   default registrant contact, accept Registrar terms and add a valid default
   payment method in the account. We request privacy redaction and explicit
   auto-renew off. Keep both keys separate from hosting credentials.
4. Start Codex/Claude/etc using the existing MCP configuration. No registrar
   CLI commands are needed by the agent.

## Normal agent workflow

| MCP tool | Effect |
| --- | --- |
| `quote_domains()` | Compare available candidates at both enrolled registrars, including first-year and estimated renewal prices. No charge. |
| `register_domain(registrar, domain)` | One approved purchase with a fresh identical quote, a durable local claim, and provider-specific verification. |
| `domain_status()` | Poll the recorded registration; never retries a purchase. |
| `orchestrate_launch_preview(registrar, domain)` | Run the existing preview reconciliation/build workflow, verify ready build & configured health check, then attempt the approved registration. Repeat to poll; no DNS or production publication. |

For each real purchase the owner must explicitly approve the exact quote in a
local interactive terminal (not available as an MCP tool):

```bash
env-orchestrator approve-domain domain-demo porkbun example.com
# OR
env-orchestrator approve-domain domain-demo cloudflare example.com
```

The command fetches the quote, explains payment/terms, and requests an exact
typed confirmation. An approval is bound to the selected registrar, domain,
mode, price, renewal estimate, immutable policy and credential; expires in
10 minutes. The owner can then let the agent execute the registration via MCP.
Porkbun runs a no-charge dry-run first to validate duration, cost and funds,
then passes an exact cost and idempotency key. Cloudflare checks the quoted
price immediately before submitting but its registration API does not provide
a maximum-price field. **A price race is possible**: do not approve a live
Cloudflare registration unless willing to accept this risk. The policy ceiling
is a preflight ceiling, not an atomic provider-side cap. Renewal estimates are
not guarantees. Neither adapter changes the registrant or previously registered
domains, transfers, renews or attaches DNS. Sandbox API semantics may differ
from actual account permissions or availability.

A single shared local vault transaction prevents duplicate attempts for the
same project or domain in each mode, including across the two providers.
Timeout/unknown results remain claimed; poll rather than retry or switch
registrars. A definitive failure is also not retried automatically. Owners must
resolve ambiguous outcomes in the provider account. Separate state directories,
external purchases and account changes are outside this transaction boundary.

## Next step toward a public application

The preview and domain can both be ready, but the domain is **not attached**,
DNS is unchanged, and production secrets/deployment are not written by the preview tool.
In v0.9, enroll the separate [production launch policy](production-launch.md) to configure
production values, deploy, attach DNS and verify public HTTPS. This intentionally
does not declare a website live based on a successful build or registration alone.

## API references

- [Porkbun v3 domain API](https://porkbun.com/llms/domain)
- [Porkbun API setup](https://kb.porkbun.com/article/307-getting-started-porkbun-api)
- [Cloudflare Registrar API](https://developers.cloudflare.com/registrar/registrar-api/)
- [Cloudflare Registrar sandbox](https://developers.cloudflare.com/api/registrar-sandbox/)
