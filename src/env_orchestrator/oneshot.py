"""One-shot webapp architecture recommender and preflight blocker resolver.

Takes a natural-language project description (or explicit connectors/project
policy), decides the recommended stack and required OAuth connectors, and
surfaces every remaining blocker upfront so an agent can write and deploy
without getting stuck mid-flight. Never exposes credential values.
"""
import re
from .policy import PolicyError, WRITABLE
from .reconcile import effective_variables
from .vault import GLOBAL_PROJECT

VALID_CONNECTORS = frozenset({
    "cloudflare", "vercel", "supabase", "stripe", "github", "domain", "email", "workers",
})

OAUTH_PROVIDERS = ("cloudflare", "stripe", "supabase", "vercel", "github")

PRESETS = {
    "static": ["cloudflare", "github"],
    "cloudflare_pages": ["cloudflare", "github"],
    "vercel": ["vercel", "github"],
    "saas": ["cloudflare", "github", "supabase", "stripe", "domain", "email"],
    "vercel_saas": ["vercel", "github", "supabase", "stripe", "domain", "email"],
    "store": ["cloudflare", "github", "stripe", "domain", "email"],
    "full": ["cloudflare", "github", "supabase", "stripe", "domain", "email", "workers"],
}

_PATTERNS = {
    "vercel": re.compile(r"\b(vercel|next\.?js|nextjs|app router)\b", re.I),
    "cloudflare": re.compile(r"\b(cloudflare|cf pages|pages|wrangler|r2|d1|kv|edge)\b", re.I),
    "workers": re.compile(r"\b(worker|workers|cron|queue|background job|edge api|webhook handler)\b", re.I),
    "supabase": re.compile(
        r"\b(supabase|postgres|postgresql|database|db|auth|login|sign[- ]?in|sign[- ]?up|"
        r"users?|accounts?|saas|dashboard|booking|marketplace|crm|social|forum|storage|profiles?|roles?)\b",
        re.I,
    ),
    "stripe": re.compile(
        r"\b(stripe|payment|payments|checkout|billing|subscription|subscriptions|store|"
        r"ecommerce|e-commerce|shop|sell|selling|cart|pricing|paid|monetize|invoice|saas)\b",
        re.I,
    ),
    "domain": re.compile(
        r"\b(domain|custom domain|buy domain|register domain|\.com|\.io|\.ai|\.dev|\.app|"
        r"launch|production url|live site|public site|brand domain|storefront)\b",
        re.I,
    ),
    "email": re.compile(
        r"\b(email|emails|resend|gmail|transactional|receipts?|newsletter|waitlist|"
        r"support@|hello@|notifications?|magic link|welcome email|contact form|store|saas)\b",
        re.I,
    ),
    "no_github": re.compile(r"\b(no github|without github|local only)\b", re.I),
}


def recommend_architecture(description: str = "", *, connectors: list[str] | None = None,
                           preset: str | None = None) -> dict:
    """Infer webapp architecture, required OAuth connectors, and starter variables."""
    desc = (description or "").strip()[:2000]
    selected: list[str] = []
    reasons: dict[str, str] = {}

    def add(name: str, reason: str):
        if name not in selected:
            selected.append(name)
        reasons.setdefault(name, reason)

    if preset:
        key = preset.strip().lower()
        if key not in PRESETS:
            raise PolicyError(f"Unknown preset '{preset}'. Choose from: {', '.join(sorted(PRESETS))}")
        for c in PRESETS[key]:
            add(c, f"Included in '{key}' preset")

    if desc:
        wants_vercel = bool(_PATTERNS["vercel"].search(desc))
        wants_cf = bool(_PATTERNS["cloudflare"].search(desc))
        if wants_vercel and not wants_cf:
            add("vercel", "Vercel / Next.js hosting detected in project description")
        else:
            add("cloudflare", "Cloudflare Pages selected as fast default edge hosting" if not wants_cf
                else "Cloudflare hosting/platform detected in project description")
        if _PATTERNS["workers"].search(desc):
            add("cloudflare", "Cloudflare account required for Workers")
            add("workers", "Edge API / Worker / background job detected in project description")
        if not _PATTERNS["no_github"].search(desc):
            add("github", "GitHub repository used for source control and automated preview/production deploys")
        if _PATTERNS["supabase"].search(desc):
            add("supabase", "Database / user auth / persistent app state detected in project description")
        if _PATTERNS["stripe"].search(desc):
            add("stripe", "Payments, checkout, or subscriptions detected in project description")
        if _PATTERNS["domain"].search(desc):
            add("domain", "Custom domain / public launch detected in project description")
            if "cloudflare" not in selected:
                add("cloudflare", "Cloudflare Registrar & DNS used for automated domain registration and routing")
        if _PATTERNS["email"].search(desc):
            add("email", "Transactional or custom-domain email detected in project description")
            if "cloudflare" not in selected:
                add("cloudflare", "Cloudflare DNS & Email Routing used for domain email setup")

    if connectors:
        for raw in connectors:
            c = raw.strip().lower()
            if not c:
                continue
            if c not in VALID_CONNECTORS:
                raise PolicyError(f"Unknown connector '{c}'. Valid: {', '.join(sorted(VALID_CONNECTORS))}")
            add(c, "Explicitly requested")
            if c in ("domain", "workers") and "cloudflare" not in selected:
                add("cloudflare", f"Cloudflare account required for {c}")

    if not selected:
        add("cloudflare", "Default edge hosting for one-shot webapps")
        add("github", "Default Git repository for automated deployments")

    hosting = "vercel" if ("vercel" in selected and "cloudflare" not in selected) else (
        "vercel" if ("vercel" in selected and desc and _PATTERNS["vercel"].search(desc) and not _PATTERNS["cloudflare"].search(desc))
        else ("cloudflare_pages" if "cloudflare" in selected else "vercel")
    )
    architecture = {
        "hosting": hosting,
        "source_control": "github" if "github" in selected else None,
        "database_auth": "supabase" if "supabase" in selected else None,
        "payments": "stripe" if "stripe" in selected else None,
        "domain": "cloudflare" if "domain" in selected else None,
        "email": "resend" if "email" in selected else None,
        "workers": "cloudflare" if "workers" in selected else None,
    }

    oauth_providers = [p for p in OAUTH_PROVIDERS if p in selected]

    suggested_vars = ["APP_SESSION_SECRET"]
    if "supabase" in selected:
        prefix = "NEXT_PUBLIC_" if hosting == "vercel" else "VITE_"
        suggested_vars.extend([
            f"{prefix}SUPABASE_URL",
            f"{prefix}SUPABASE_PUBLISHABLE_KEY",
            "SUPABASE_SECRET_KEY",
        ])
    if "stripe" in selected:
        suggested_vars.extend(["STRIPE_SECRET_KEY", "STRIPE_WEBHOOK_SECRET"])
    if "email" in selected:
        suggested_vars.append("RESEND_API_KEY")

    return {
        "description": desc,
        "architecture": architecture,
        "connectors": selected,
        "oauth_providers": oauth_providers,
        "reasons": reasons,
        "suggested_variables": suggested_vars,
    }


def _connectors_from_project(project) -> list[str]:
    found: list[str] = []
    if project.pages_project or project.cloudflare_workers or project.cloudflare_account:
        found.append("cloudflare")
    if project.cloudflare_workers:
        found.append("workers")
    if project.project_id or project.provision_name:
        found.append("vercel")
    if project.supabase_refs:
        found.append("supabase")
    if project.github_environments or project.deploy_branch or project.launch:
        found.append("github")
    if project.domain:
        found.append("domain")
    for spec in project.downstreams:
        if spec.provider in VALID_CONNECTORS and spec.provider not in found:
            found.append(spec.provider)
    return found


def check_oneshot_readiness(vault, *, project=None, description: str | None = None,
                            connectors: list[str] | None = None,
                            preset: str | None = None) -> dict:
    """Compute a complete, names-only one-shot readiness & blocker checklist."""
    merged_connectors = list(connectors or [])
    if project is not None:
        for c in _connectors_from_project(project):
            if c not in merged_connectors:
                merged_connectors.append(c)

    plan = recommend_architecture(description or "", connectors=merged_connectors or None, preset=preset)
    needed = plan["connectors"]
    slug = project.slug if project is not None else GLOBAL_PROJECT

    def has(namespace: str, key: str) -> bool:
        if project is not None:
            return vault.exists_or_global(project.slug, namespace, key)
        return vault.exists(GLOBAL_PROJECT, namespace, key)

    blockers: list[dict] = []
    cleared: list[dict] = []
    connector_states: list[dict] = []

    def clear(item_id: str, category: str, provider: str, title: str):
        cleared.append({"id": item_id, "category": category, "provider": provider, "title": title})

    def block(item_id: str, category: str, provider: str, title: str, reason: str, action: str,
              *, oauth_provider: str | None = None, credential_slot: str | None = None):
        entry = {
            "id": item_id, "category": category, "provider": provider,
            "title": title, "reason": reason, "action": action,
        }
        if oauth_provider:
            entry["oauth_provider"] = oauth_provider
        if credential_slot:
            entry["credential_slot"] = credential_slot
        blockers.append(entry)

    # 1. Cloudflare (Browser OAuth auto-mints Pages, Registrar, DNS, Workers tokens)
    if "cloudflare" in needed:
        cf_oauth = has("downstream", "cloudflare")
        cf_pages = has("provider", "CLOUDFLARE_PAGES_TOKEN")
        cf_workers = has("provider", "CLOUDFLARE_TOKEN")
        cf_dns = has("provider", "CLOUDFLARE_DNS_TOKEN")
        cf_reg = has("registrar", "CLOUDFLARE_REGISTRAR_TOKEN")
        if cf_oauth:
            clear("oauth:cloudflare", "oauth", "cloudflare", "Cloudflare OAuth connected")
        elif cf_pages and "domain" not in needed and "workers" not in needed:
            clear("token:cloudflare_pages", "credential", "cloudflare", "Cloudflare Pages token enrolled")
        else:
            block(
                "oauth:cloudflare", "oauth", "cloudflare",
                "Connect Cloudflare (Browser OAuth)",
                "Needed to deploy Cloudflare Pages, configure DNS/Workers, and auto-mint scoped API tokens.",
                "env-orchestrator connect --global --provider cloudflare",
                oauth_provider="cloudflare",
            )
        if plan["architecture"]["hosting"] == "cloudflare_pages":
            if cf_pages:
                clear("token:cloudflare_pages", "credential", "cloudflare", "Cloudflare Pages API token ready")
            elif cf_oauth:
                block(
                    "token:cloudflare_pages", "credential", "cloudflare",
                    "Enroll Cloudflare Pages API token",
                    "Cloudflare OAuth is connected, but CLOUDFLARE_PAGES_TOKEN was not auto-minted.",
                    "env-orchestrator oneshot --connectors cloudflare",
                    credential_slot="cloudflare_pages",
                )
        if "workers" in needed:
            if cf_workers:
                clear("token:cloudflare_workers", "credential", "cloudflare", "Cloudflare Workers API token ready")
            elif cf_oauth:
                block(
                    "token:cloudflare_workers", "credential", "cloudflare",
                    "Enroll Cloudflare Workers API token",
                    "Needed to deploy Workers secrets. Reconnecting Cloudflare OAuth auto-mints it.",
                    "env-orchestrator connect --global --provider cloudflare",
                    oauth_provider="cloudflare",
                    credential_slot="cloudflare",
                )
        if "domain" in needed or "email" in needed:
            if cf_dns:
                clear("token:cloudflare_dns", "credential", "cloudflare", "Cloudflare DNS API token ready")
            elif cf_oauth:
                block(
                    "token:cloudflare_dns", "credential", "cloudflare",
                    "Enroll Cloudflare DNS API token",
                    "Needed for custom domain DNS records and email routing. Reconnecting Cloudflare OAuth auto-mints it.",
                    "env-orchestrator connect --global --provider cloudflare",
                    oauth_provider="cloudflare",
                    credential_slot="cloudflare_dns",
                )
        connector_states.append({
            "connector": "cloudflare",
            "oauth_connected": cf_oauth,
            "ready": (cf_oauth or cf_pages) and (cf_dns if ("domain" in needed or "email" in needed) else True),
            "bootstrapped": {
                "pages": cf_pages, "registrar": cf_reg, "dns": cf_dns, "workers": cf_workers,
            },
        })

    # 2. Stripe (Browser OAuth for sandbox product/price/webhook orchestration)
    if "stripe" in needed:
        stripe_ok = has("downstream", "stripe")
        if stripe_ok:
            clear("oauth:stripe", "oauth", "stripe", "Stripe OAuth connected")
        else:
            block(
                "oauth:stripe", "oauth", "stripe",
                "Connect Stripe (Browser OAuth)",
                "Needed to create products, prices, and checkout webhooks automatically.",
                "env-orchestrator connect --global --provider stripe",
                oauth_provider="stripe",
            )
        connector_states.append({"connector": "stripe", "oauth_connected": stripe_ok, "ready": stripe_ok})

    # 3. Supabase (Browser OAuth + optional Management API token for key resolution)
    if "supabase" in needed:
        sb_oauth = has("downstream", "supabase")
        sb_token = has("provider", "SUPABASE_TOKEN")
        if sb_oauth or sb_token:
            clear("oauth:supabase", "oauth", "supabase", "Supabase connected")
        else:
            block(
                "oauth:supabase", "oauth", "supabase",
                "Connect Supabase (Browser OAuth)",
                "Needed to provision/inspect Supabase projects and resolve publishable/secret keys.",
                "env-orchestrator connect --global --provider supabase",
                oauth_provider="supabase",
            )
        if project is not None and project.supabase_refs and not sb_token:
            block(
                "token:supabase", "credential", "supabase",
                "Enroll Supabase Management API token",
                "Required to auto-resolve Supabase project API keys into preview/dev environments.",
                "env-orchestrator oneshot --connectors supabase",
                credential_slot="supabase",
            )
        connector_states.append({
            "connector": "supabase", "oauth_connected": sb_oauth,
            "api_token_enrolled": sb_token, "ready": sb_oauth or sb_token,
        })

    # 4. Vercel (Browser OAuth + direct REST token if hosting on Vercel)
    if "vercel" in needed:
        vc_oauth = has("downstream", "vercel")
        vc_token = has("provider", "VERCEL_TOKEN")
        if vc_oauth:
            clear("oauth:vercel", "oauth", "vercel", "Vercel OAuth connected")
        elif vc_token:
            clear("token:vercel", "credential", "vercel", "Vercel API token enrolled")
        else:
            block(
                "oauth:vercel", "oauth", "vercel",
                "Connect Vercel (Browser OAuth)",
                "Needed to connect Vercel hosting and manage project deployments.",
                "env-orchestrator connect --global --provider vercel",
                oauth_provider="vercel",
            )
        if plan["architecture"]["hosting"] == "vercel" and not vc_token:
            block(
                "token:vercel", "credential", "vercel",
                "Enroll Vercel API token",
                "Needed for direct Vercel env sync and preview deployments.",
                "env-orchestrator oneshot --connectors vercel",
                credential_slot="vercel",
            )
        connector_states.append({
            "connector": "vercel", "oauth_connected": vc_oauth,
            "api_token_enrolled": vc_token, "ready": vc_token or vc_oauth,
        })

    # 5. GitHub (Device Flow OAuth or fine-grained PAT)
    if "github" in needed:
        gh_oauth = has("downstream", "github")
        gh_token = has("provider", "GITHUB_TOKEN")
        if gh_token or gh_oauth:
            clear("token:github", "credential", "github", "GitHub credential ready")
        else:
            block(
                "token:github", "credential", "github",
                "Connect GitHub (OAuth or fine-grained PAT)",
                "Needed to resolve branches, push environment secrets, and trigger preview deploys.",
                "env-orchestrator oneshot --connectors github",
                oauth_provider="github",
                credential_slot="github",
            )
        connector_states.append({"connector": "github", "oauth_connected": gh_oauth, "ready": gh_token or gh_oauth})

    # 6. Domain registration (Registrar credential + ICANN registrant contact)
    if "domain" in needed:
        reg_cf = has("registrar", "CLOUDFLARE_REGISTRAR_TOKEN")
        reg_pb = has("registrar", "PORKBUN_KEYS")
        contact_ok = has("registrar", "REGISTRANT_CONTACT")
        if reg_cf or reg_pb:
            clear("token:registrar", "credential", "domain", "Domain registrar credential ready")
        elif not has("downstream", "cloudflare"):
            # Will be auto-minted by Cloudflare OAuth; still surface clearly.
            block(
                "token:registrar", "credential", "domain",
                "Domain registrar credential (auto-minted on Cloudflare OAuth)",
                "Connect Cloudflare OAuth to auto-mint CLOUDFLARE_REGISTRAR_TOKEN, or enroll Porkbun keys.",
                "env-orchestrator connect --global --provider cloudflare",
                oauth_provider="cloudflare",
                credential_slot="cloudflare_registrar",
            )
        else:
            block(
                "token:registrar", "credential", "domain",
                "Enroll domain registrar credential",
                "Neither Cloudflare Registrar token nor Porkbun API keys are enrolled.",
                "env-orchestrator oneshot --connectors domain",
                credential_slot="cloudflare_registrar",
            )
        if contact_ok:
            clear("contact:registrant", "contact", "domain", "ICANN registrant contact saved")
        else:
            block(
                "contact:registrant", "contact", "domain",
                "Save ICANN registrant contact",
                "Required by ICANN / Cloudflare Registrar before a domain can be registered.",
                "env-orchestrator oneshot --connectors domain",
            )
        connector_states.append({
            "connector": "domain", "registrar_ready": reg_cf or reg_pb,
            "registrant_contact": contact_ok, "ready": (reg_cf or reg_pb) and contact_ok,
        })

    # 7. Email (Resend API key + Cloudflare DNS/Routing)
    if "email" in needed:
        resend_ok = has("provider", "RESEND_API_KEY")
        if resend_ok:
            clear("token:resend", "credential", "email", "Resend API key enrolled")
        else:
            block(
                "token:resend", "credential", "email",
                "Enroll Resend API key",
                "Needed to verify domain DKIM and send transactional emails from your custom domain.",
                "env-orchestrator oneshot --connectors email",
                credential_slot="resend",
            )
        connector_states.append({"connector": "email", "ready": resend_ok})

    # 8. Project-level policy & variable blockers (when bound to an enrolled project)
    if project is not None:
        effective = effective_variables(project, vault)
        exports = {a.export for s in project.downstreams for a in s.actions if a.export}
        if "preview" not in project.auto_create:
            block(
                "policy:auto_create_preview", "policy", project.slug,
                "Authorize preview writes in project policy",
                "auto_create does not include 'preview', so the agent cannot create missing preview variables.",
                f"env-orchestrator amend <manifest-for-{project.slug}.json>",
            )
        else:
            clear("policy:auto_create_preview", "policy", project.slug, "Preview writes authorized")

        for var in effective.for_environment("preview"):
            if var.source == "vault" and var.name not in exports and not vault.exists(project.slug, "preview", var.name):
                block(
                    f"var:{var.name}", "variable", project.slug,
                    f"Enroll preview value for {var.name}",
                    "Declared as a vault-sourced variable with no enrolled local value yet.",
                    f"env-orchestrator enroll-value {project.slug} preview {var.name}",
                )

    ready = len(blockers) == 0
    if ready:
        summary = "All required connectors and prerequisites are cleared. Ready to write and deploy."
        next_command = None
    else:
        summary = f"{len(blockers)} blocker(s) remaining before one-shot build & deploy."
        if project is not None:
            next_command = f"env-orchestrator oneshot --project {project.slug}"
        elif plan["description"]:
            quoted = plan["description"].replace('"', '\\"')
            next_command = f'env-orchestrator oneshot "{quoted}"'
        else:
            next_command = f"env-orchestrator oneshot --connectors {','.join(needed)}"

    return {
        "ready": ready,
        "scope": slug,
        "summary": summary,
        "architecture": plan["architecture"],
        "reasons": plan["reasons"],
        "connectors": connector_states,
        "oauth_providers": plan["oauth_providers"],
        "blockers": blockers,
        "cleared": cleared,
        "suggested_variables": plan["suggested_variables"],
        "next_command": next_command,
    }
