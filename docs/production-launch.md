# Production launch orchestration (v0.9)

The project-scoped MCP service can now execute a **specific, owner-approved**
production launch from its Git commit to an HTTPS health-checked public domain.
It does not need a provider CLI, shell script, browser, or secrets passed through
the model. The existing preview, downstream sandbox, and generic environment
tools **still cannot mutate production**.

## One-time prerequisites

- Have the application code on GitHub, with its build configuration, database
  schema/migrations, application endpoints, and optional health route ready.
  Enroll an existing Git-linked Vercel team project or Cloudflare Pages project;
  the owner must install/authorize the hosting Git integration first. Pages
  requires an initial Git-triggered production deployment attempt for the
  approved commit (success, failure or completed skipped/canceled build);
  the REST API retries that exact attempt after configuration. Vercel can
  create the initial explicit production deployment via the API. No Git
  pushes, branch switches or commits are made by this workflow.
- Create the production Supabase project and schema if needed. Enroll its exact
  ref and optionally single key IDs. Infisical production machine identity is
  supported as a separate exact project/environment/path grant. Stripe
  account activation, bank and business verification, and initial application
  API key creation remain owner tasks; the live management token used to create
  a webhook is distinct from the application's own live key.
- Initialize the existing private local vault and register/amend a manifest.
  Copy the `launch` section from the matching example and change all
  placeholder IDs, domain, branch and SHA. Existing hosted project is
  pinned by team/project ID (Vercel) or account/name/immutable UUID (Pages).
  Use the exact reviewed, tested commit on the provider's production branch.
  The branch must remain at this SHA until the workflow finishes. Do not push
  competing commits or change target settings during launch.

  Examples: [Cloudflare Pages + Cloudflare Registrar](../examples/production-launch-pages.json),
  [Vercel + Porkbun](../examples/production-launch-vercel.json).
  Use `registration: "existing"` to attach an already-owned domain; no purchase
  will be attempted. For a new registration, use the existing live `domain`
  policy and select one of the enrolled registrars after calling
  `quote_domains`. A domain purchase is always separately price-approved.
  The `launch` block is immutable after enrollment; future commits need a
  separately reviewed launch policy rather than changing the current grant.

## Select your route

| Hosting and registrar | DNS route |
| --- | --- |
| Pages + Cloudflare | Cloudflare DNS; matching Pages account for apex. Zone discovered; absent zone can be created for the new registration. |
| Vercel + Cloudflare | Cloudflare DNS; current Vercel-recommended A or CNAME. |
| Vercel + Porkbun | Porkbun DNS; current recommended A or CNAME. Explicit `replace_default_parking` permits replacing only the exact newly purchased domain's default `pixie.porkbun.com` ALIAS/CNAME at the launch hostname. |
| Pages + Porkbun | Porkbun DNS for a subdomain, or your own active Cloudflare DNS zone for apex. Explicit `delegate_new_domain` permits first-time Cloudflare zone creation and delegation from Porkbun's default nameservers for a new registered domain only. |

The optional delegation path **refuses any non-parking DNS records or existing
DNSSEC at Porkbun**; it does not migrate email, existing sites or arbitrary DNS.
Cloudflare zone activation may take time. If the zone has imported unexpected
records or the domain is already managed elsewhere, stop and review. All other
DNS conflicts are blocked; the tool never deletes records or changes
nameservers on existing domains. Only the exact hostname (apex or one-level
subdomain) and strictly scoped Vercel TXT verification challenge are managed.
No automatic redirect or wildcard certificate is created. Host-issued TLS
and public DNS propagation are polled, not assumed instantaneous.

## Owner enrollment

Existing hosting/GitHub/Supabase management tokens:
```bash
env-orchestrator enroll-token demo --provider github
env-orchestrator enroll-token demo --provider cloudflare_pages  # or vercel
env-orchestrator enroll-token demo --provider supabase          # if resolving keys
```

Separate production credentials, only if needed:
```bash
env-orchestrator enroll-launch-credential demo CLOUDFLARE_DNS_TOKEN
env-orchestrator enroll-launch-credential demo PORKBUN_DNS_KEYS
env-orchestrator enroll-launch-credential demo STRIPE_LIVE_TOKEN
env-orchestrator enroll-launch-credential demo LAUNCH_INFISICAL_CLIENT_ID
env-orchestrator enroll-launch-credential demo LAUNCH_INFISICAL_CLIENT_SECRET
env-orchestrator enroll-launch-value demo STRIPE_SECRET_KEY
```

Limit tokens to the exact required account/project/zone and read/write
permissions. Cloudflare zone creation requires zone creation permission,
Porkbun optional delegation requires domain management permission. Use low
spending limits and separate registrar credentials. No key is ever printed.
If a live launch uses Infisical, only the exact enrolled production secret is
read; reference expansion and imports are disabled. Values are stored under
a distinct encrypted production-launch namespace; no preview value is copied.
The available sources are `vault`, `generated`, `domain_url`, `supabase_url`,
`supabase_publishable`, `supabase_secret`, `infisical`, and `stripe_webhook`.
The last source creates one exact live signing endpoint and securely captures
its new signing secret before deployment; it cannot adopt an existing Stripe
endpoint's deleted/unretrievable secret. Live endpoints may receive events
before the site is reachable. Review this timing with your business; payment
transactions, live catalog creation, and refunds are not performed by launch.

After reviewing `plan_launch()`, the owner runs once:
```bash
env-orchestrator approve-launch demo
# if buying a domain, approve the domain quote separately when ready:
env-orchestrator approve-domain demo cloudflare example.com
```
The exact typed approval binds the immutable policy, Git SHA and management
credentials. Changing the credentials invalidates the launch approval.
A domain quote expires after ten minutes and the purchase API retains its
independent spending and duplicate-purchase protections. Provider hosting,
build, domain and service charges may apply. No charge is hidden by the
approval. The agent cannot generate either owner approval via MCP.

## Agent workflow

Call `plan_launch()` to inspect names-only prerequisites, branch/commit,
existing variable status, hosting build availability, and DNS state.
Once approved, call `launch_production()` (no arbitrary parameters).
Call the same tool as needed to poll outstanding domain registration, DNS
activation, build and HTTPS validation. It reconciles missing declared
variables, creates a live Stripe endpoint if enrolled, deploys the exact
production commit, attaches the hostname, creates provider-derived DNS
records and verifies TLS/public health. The local claim ledger prevents
duplicate production mutations. A timeout with uncertain ownership is never
blindly retried.

`live_verified` is returned only when the exact receipt is provider-reported
current production, the domain association and DNS are verified, and a
public-IP-pinned TLS GET to the approved health route returns a 2xx code.
No redirected or private-address request is followed. This verifies
infrastructure reachability, **not checkout, authentication, database
migrations, Stripe event delivery or application correctness**. Add your own
application integration tests/evals before offering a public app.

Existing variables are never overwritten. Their names can be explicitly
listed in `accept_existing` if the owner has verified them; those values remain
unverified to MCP. A missing-value write claim that becomes uncertain requires
owner review even if the name later exists. Pages and DNS creation endpoints
are not distributed atomic transactions, so external writers can race
the freshest read. The optional new-domain parking and nameserver changes
have the same external-writer race. Review provider errors/claims before
manual intervention. No destructive rollback, rotation, arbitrary provider
operations, automatic paid plan upgrades or recurring purchase is provided.

All tests inject mock network transports and ephemeral credentials; no real
registrar, hosting, Stripe, or database account was mutated. Provider-side
permissions, actual build behavior, and end-to-end credentials must be
validated in a real controlled pilot.

## API references

- [Cloudflare Pages custom domain routing](https://developers.cloudflare.com/pages/configuration/custom-domains/)
- [Cloudflare Pages deployment retry](https://developers.cloudflare.com/api/pages/deployments/methods/retry/)
- [Cloudflare DNS zones](https://developers.cloudflare.com/api/zones/methods/create/)
- [Vercel config/secret API](https://vercel.com/docs/environment-variables/sensitive-environment-variables)
- [Vercel domain configuration](https://vercel.com/docs/rest-api/domains/get-a-domain-s-configuration)
- [Porkbun domain API](https://porkbun.com/llms/domain)
- [Porkbun DNS API](https://porkbun.com/llms/dns)
- [Porkbun default parking records](https://kb.porkbun.com/article/239-cname-alias-record-with-that-host-already-exists)
