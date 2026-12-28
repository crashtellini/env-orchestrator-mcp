"""Owner-side pilot setup and safe bulk enrollment. No provider secrets in reports."""
from copy import deepcopy
from pathlib import Path

from .local_env import LocalEnv
from .policy import PolicyError, parse_manifest, WRITABLE
from .providers import ProviderError, validate_runtime_value


def prepare_pilot(draft, *, root, project_id=None, team_id=None,
                  pages_account=None, pages_project=None, supabase_ref=None,
                  branch=None, local_file=None, generated=(), infisical_project=None,
                  infisical_environment=None, infisical_names=(), allow_preview=False,
                  stripe_catalog=None, webhook_path=None, webhook_events=(),
                  generated_prefix=None, generated_limit=8):
    """Turn a names-only draft into a validated policy using owner-supplied coordinates."""
    data = deepcopy(draft)
    if data.get("auto_create") or any(
            v.get("source") != "vault" or v.get("environments") != ["preview"]
            for v in data.get("variables", [])):
        raise PolicyError("Pilot setup accepts a read-only preview draft only")
    data["repository_root"] = str(Path(root).resolve(strict=True))
    data["auto_create"] = ["preview"] if allow_preview else []
    if "vercel" in data and "cloudflare_pages" not in data:
        if not project_id or not team_id or pages_account or pages_project:
            raise PolicyError("Supply exact Vercel project and team IDs")
        data["vercel"] = {"project_id": project_id, "team_id": team_id}
        if branch:
            data["deployment"] = {"branch": branch, "allow_preview": True}
    elif "cloudflare_pages" in data and "vercel" not in data:
        if not pages_account or not pages_project or project_id or team_id:
            raise PolicyError("Supply exact existing Pages account and project name")
        # Even read-only Pages policies require explicit acknowledgment of API
        # upsert semantics. Do not enable writing absent owner opt-in.
        data["cloudflare_pages"] = {"account_id": pages_account, "project_name": pages_project,
                                    "allow_nonatomic_create": True, "allow_preview_config": True}
        if branch:
            data["deployment"] = {"branch": branch, "allow_preview": True, "provider": "cloudflare_pages"}
    else:
        raise PolicyError("Use a single supported pilot destination")
    if local_file:
        data["local_env"] = {"files": {"preview": local_file}}
    if supabase_ref:
        data["supabase"] = {"project_refs": {"preview": supabase_ref}}
    if infisical_project or infisical_environment or infisical_names:
        if not infisical_project or not infisical_environment:
            raise PolicyError("Infisical project and environment are both required")
        data["infisical"] = {"project_id": infisical_project,
                            "environments": {"preview": infisical_environment}, "secret_path": "/"}
    names = {v["name"] for v in data.get("variables", [])}
    generated, infisical_names = set(generated), set(infisical_names)
    if not (generated | infisical_names) <= names or generated & infisical_names:
        raise PolicyError("Only exact names in the draft may be assigned a source")
    # No fuzzy mapping. These are exact modern Supabase key names. Other names
    # are deliberately left as owner-enrolled vault values.
    supabase = {
        "NEXT_PUBLIC_SUPABASE_URL": "supabase_url", "VITE_SUPABASE_URL": "supabase_url",
        "SUPABASE_URL": "supabase_url",
        "NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY": "supabase_publishable",
        "VITE_SUPABASE_PUBLISHABLE_KEY": "supabase_publishable",
        "SUPABASE_PUBLISHABLE_KEY": "supabase_publishable",
        "SUPABASE_SECRET_KEY": "supabase_secret",
    } if supabase_ref else {}
    if set(supabase) & (generated | infisical_names):
        raise PolicyError("Conflicting provider and explicit source")
    for v in data["variables"]:
        n = v["name"]
        if n in generated:
            v["source"] = "generated"
        elif n in infisical_names:
            v["source"] = "infisical"
        elif n in supabase:
            v["source"] = supabase[n]
        # No guessing ordinary configuration values from the variable name.
    if generated_prefix:
        data["auto_generated"] = {"prefix": generated_prefix, "environments": ["preview"],
            "destinations": ["cloudflare_pages" if "cloudflare_pages" in data else "vercel"],
            "limit": generated_limit}
    if stripe_catalog is not None or webhook_path or webhook_events:
        if not allow_preview or data.get("downstream_mcp"):
            raise PolicyError("Stripe workflow requires preview consent and a fresh draft")
        actions, products, exports = [], {}, set()
        if stripe_catalog is not None:
            if not isinstance(stripe_catalog, list) or not 1 <= len(stripe_catalog) <= 14:
                raise PolicyError("Use a bounded list of explicitly approved test prices")
            for entry in stripe_catalog:
                if (not isinstance(entry, dict) or set(entry) != {"product", "currency", "unit_amount", "export"}
                        or not isinstance(entry["product"], str) or not isinstance(entry["export"], str)
                        or entry["export"] not in names or entry["export"] in exports
                        or entry["export"] in generated | infisical_names):
                    raise PolicyError("Use exact, unique, declared price exports and catalog properties")
                product = entry["product"]
                if product not in products:
                    products[product] = f"product-{len(products)+1}"
                    actions.append({"name": products[product], "operation": "create_product",
                                    "parameters": {"name": product}})
                exports.add(entry["export"])
                actions.append({"name": f"price-{len(exports)}", "operation": "create_price",
                    "parameters": {"product_from": products[product], "currency": entry["currency"],
                                   "unit_amount": entry["unit_amount"]}, "export": entry["export"]})
        if webhook_path or webhook_events:
            actions.append({"name": "create-webhook", "operation": "create_webhook",
                            "parameters": {"path": webhook_path, "enabled_events": list(webhook_events)},
                            "export": "STRIPE_WEBHOOK_SECRET"})
        data["downstream_mcp"] = {"stripe": {"environment": "preview", "allow_sandbox_writes": True,
                                            "actions": actions}}
    project = parse_manifest(data)
    # Verify local Git checkout, even when a dotenv file is not enrolled.
    from .discovery import git, github_repo
    local = Path(project.repository_root)
    origin = git(local, "config", "--local", "--get-all", "remote.origin.url").splitlines()
    if (Path(git(local, "rev-parse", "--show-toplevel").strip()).resolve(strict=True) != local or len(origin) != 1
            or github_repo(origin[0]) != project.repository.lower()):
        raise PolicyError("Checkout origin mismatch")
    if local_file:
        LocalEnv(project, "preview").check_checkout()
    return project.to_manifest()


def bulk_import(project, vault, environment, *, apply=False):
    """Import only owner-approved vault sources from the exact enrolled dotenv."""
    if environment not in WRITABLE:
        raise PolicyError("Only non-production dotenv imports are supported")
    if apply:
        project.assert_write(environment)
    local = LocalEnv(project, environment)
    with local.opened() as fd:
        _, values = local.contents(fd, allow_multiline=True)
    report = {"project": project.slug, "environment": environment, "items": []}
    candidates = {}
    for var in project.for_environment(environment):
        if var.source != "vault":
            continue
        if vault.exists(project.slug, environment, var.name):
            action = "already_enrolled"
        elif var.name not in values:
            action = "missing_in_file"
        else:
            value = values[var.name]
            try:
                if not value.strip() or len(value) > 65536 or "\x00" in value or "${" in value:
                    raise ProviderError("Unsupported literal")
                validate_runtime_value(var, value)
                candidates[var.name] = value
                action = "eligible"
            except ProviderError:
                action = "blocked_unsafe_or_unsupported"
        report["items"].append({"name": var.name, "action": action})
    if apply:
        for item in report["items"]:
            if item["action"] == "eligible":
                name = item["name"]
                item["action"] = ("imported" if vault._write(project.slug, environment, name, candidates[name])
                                  else "already_enrolled")
    report["status"] = "imported_missing" if apply else "dry_run"
    return report


def local_readiness(project, vault, environment):
    """Names-only local prerequisite report; never logs in or calls a provider."""
    from .policy import valid_env, SUPABASE_SOURCES
    valid_env(environment)
    from .reconcile import effective_variables
    project = effective_variables(project, vault)
    sources, destinations = {}, {}
    var_rows = []
    exports = {a.export: s.provider for s in project.downstreams for a in s.actions if a.export}
    for var in project.for_environment(environment):
        if vault.exists(project.slug, environment, var.name):
            state = "canonical_enrolled"
        elif var.source == "generated":
            state = "can_generate_if_missing"
        elif var.source == "local_env":
            try:
                LocalEnv(project, environment).resolve(var, environment)
                state = "local_source_available"
            except (ProviderError, PolicyError, OSError):
                state = "local_source_unavailable"
        elif var.source in SUPABASE_SOURCES:
            state = ("provider_candidate" if var.source == "supabase_url" or
                     vault.exists_or_global(project.slug, "provider", "SUPABASE_TOKEN") else "missing_source_credential")
        elif var.source == "infisical":
            state = ("provider_candidate" if all(vault.exists(project.slug, "provider", key)
                     for key in ("INFISICAL_CLIENT_ID", "INFISICAL_CLIENT_SECRET")) else "missing_source_credential")
        elif var.name in exports and environment == "preview":
            state = ("downstream_candidate" if vault.exists_or_global(project.slug, "downstream", exports[var.name])
                     else "missing_downstream_credential")
        else:
            state = "needs_canonical_value_or_existing_destination"
        var_rows.append({"name": var.name, "source": var.source, "state": state})
        sources[state] = sources.get(state, 0) + 1
    for dest in project.destinations_for(environment):
        if dest == "local":
            try:
                LocalEnv(project, environment).list()
                available = True
            except (PolicyError, ProviderError, OSError):
                available = False
        else:
            available = vault.exists_or_global(project.slug, "provider", f"{dest.upper()}_TOKEN")
        destinations[dest] = "enrolled_unverified" if available else "missing_or_unavailable"
    return {"project": project.slug, "environment": environment,
            "write_authorized": environment in project.auto_create and environment in WRITABLE,
            "destination_enrollment": destinations, "source_counts": sources, "variables": var_rows,
            "deployment_enrolled": bool(project.deploy_branch),
            "next": "Call plan_all for live destination metadata; present values are not verified.",
            "status": "local_prerequisites_only"}
