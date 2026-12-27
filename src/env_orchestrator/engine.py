"""Idempotent create-only reconciliation, never returning a secret value."""
from .policy import Project, valid_env, SUPABASE_SOURCES
from .vault import Vault, VaultError
from .providers import Destination, Source, ProviderError, validate_runtime_value
from .local_env import LocalEnv
from .supabase import Supabase
from .infisical import Infisical

ACTIONS = {"create", "generate_and_create", "resolve_and_create"}

def plan(project: Project, vault: Vault, provider: Destination, environment: str, *, destination: str = "vercel") -> dict:
    valid_env(environment)
    observed = provider.list()
    items = []
    for var in project.for_environment(environment, destination):
        matches = [row for row in observed if row.name == var.name]
        present = any(environment in row.targets and not row.scoped for row in matches)
        ambiguous = any(row.scoped for row in matches)
        local = vault.exists(project.slug, environment, var.name)
        previous_claim = getattr(provider, "previous_claim", lambda _: None)(var.name)
        if present:
            action = "present_unverified"
        elif ambiguous:
            action = "blocked_scope"
        elif environment not in project.auto_create or environment == "production":
            action = "blocked_policy"
        elif previous_claim:
            action = "blocked_previous_write_claim"
        elif local:
            action = "create"
        elif var.source == "generated":
            action = "generate_and_create"
        elif var.source == "local_env":
            try:
                local_source = LocalEnv(project, environment)
                local_source.resolve(var, environment)
                action = "resolve_and_create"
            except (ProviderError, ValueError):
                action = "needs_local_source"
        elif var.source == "infisical":
            action = "resolve_and_create" if all(
                vault.exists(project.slug, "provider", key)
                for key in ("INFISICAL_CLIENT_ID", "INFISICAL_CLIENT_SECRET")
            ) else "needs_source_enrollment"
        elif var.source in SUPABASE_SOURCES:
            action = "resolve_and_create" if (
                var.source == "supabase_url" or vault.exists(project.slug, "provider", "SUPABASE_TOKEN")
            ) else "needs_source_enrollment"
        else:
            action = "needs_enrollment"
        items.append({"name": var.name, "source": var.source, "local_present": local, "action": action})
    return {"project": project.slug, "environment": environment, "destination": destination, "items": items,
            **({"write_semantics": "non_atomic_create_intent; external writer race possible"}
               if destination in {"github", "cloudflare", "cloudflare_pages", "supabase_edge"} else {})}

def sync(project: Project, vault: Vault, provider: Destination, environment: str, *, source: Source | None = None, destination: str = "vercel") -> dict:
    project.assert_write(environment)
    current = plan(project, vault, provider, environment, destination=destination)
    changes = []
    blocked = []
    for item in current["items"]:
        if item["action"] not in ACTIONS:
            continue
        name = item["name"]
        var = next(v for v in project.for_environment(environment, destination) if v.name == name)
        # Refresh immediately before creation. Non-atomic adapters additionally
        # use a persistent write claim and require owner opt-in.
        fresh = next(i for i in plan(project, vault, provider, environment, destination=destination)["items"] if i["name"] == name)
        if fresh["action"] not in ACTIONS:
            continue
        if fresh["action"] == "generate_and_create":
            vault.generate_once(project.slug, environment, name)
        elif fresh["action"] == "resolve_and_create":
            owned_source = None
            try:
                resolver = LocalEnv(project, environment) if var.source == "local_env" else source
                if resolver is None and var.source == "infisical":
                    owned_source = resolver = Infisical(project,
                        vault._read(project.slug, "provider", "INFISICAL_CLIENT_ID"),
                        vault._read(project.slug, "provider", "INFISICAL_CLIENT_SECRET"))
                if resolver is None:
                    token = vault._read(project.slug, "provider", "SUPABASE_TOKEN") if var.source != "supabase_url" else None
                    owned_source = resolver = Supabase(project, token)
                value = resolver.resolve(var, environment)
                validate_runtime_value(var, value)
                vault._write(project.slug, environment, name, value)
                vault.audit(project.slug, environment, name, "source_resolved")
            except (ProviderError, VaultError):
                blocked.append({"name": name, "reason": "source_unavailable_or_ambiguous"})
                vault.audit(project.slug, environment, name, "source_blocked")
                continue
            finally:
                if owned_source is not None:
                    owned_source.close()
        try:
            value = vault._read(project.slug, environment, name)
            validate_runtime_value(var, value)
        except (ProviderError, VaultError):
            blocked.append({"name": name, "reason": "invalid_runtime_value"})
            vault.audit(project.slug, environment, name, "value_blocked")
            continue
        try:
            provider.create(var, environment, value)
        except ProviderError:
            vault.audit(project.slug, environment, name, "create_outcome_uncertain")
            return {"project": project.slug, "environment": environment, "destination": destination, "changes": changes, "blocked": blocked,
                    "status": "recheck_required", "next_action": "Call plan_environment before retrying"}
        vault.audit(project.slug, environment, name, "create_requested")
        changes.append(name)
    verified = plan(project, vault, provider, environment, destination=destination)
    status = "partial" if any(i["action"] != "present_unverified" for i in verified["items"]) else "present_unverified"
    return {"project": project.slug, "environment": environment, "destination": destination, "changes": changes, "blocked": blocked,
            "status": status, "verification": verified["items"]}
