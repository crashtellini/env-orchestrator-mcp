"""Local owner tools: safe draft generation, additive policy amendment, MCP config."""
import json
import fcntl
import os
from pathlib import Path
import tempfile
import sys
from .discovery import git, github_repo, discover
from .policy import Project, PUBLIC_PREFIXES, PROJECT, parse_manifest, PolicyError, load_manifest
from .vault import check_private_file


def draft(root: Path, slug: str, project_id: str | None = None, team_id: str | None = None, *, destination="vercel", pages_account=None, pages_project=None):
    if destination not in {"vercel", "cloudflare_pages"}:
        raise PolicyError("Unsupported draft destination")
    root = root.resolve(strict=True)
    origins = git(root, "config", "--local", "--get-all", "remote.origin.url").splitlines()
    repo = github_repo(origins[0]) if len(origins) == 1 else None
    if not repo or not PROJECT.fullmatch(slug):
        raise PolicyError("Use a canonical GitHub checkout and valid slug")
    # The draft deliberately cannot register until an actual Vercel ID is
    # supplied. All writes are disabled and no credential sources are guessed.
    model = Project(slug, repo, None, None, frozenset(), (), repository_root=str(root))
    names = discover(model)["names"]
    result = {
        "slug": slug, "repository": repo, "repository_root": str(root),
        "vercel": {"project_id": project_id or "REPLACE_WITH_PROJECT_ID", "team_id": team_id},
        "auto_create": [],
        "variables": [{"name": n, "environments": ["preview"], "source": "vault",
                       "classification": "public" if n.startswith(PUBLIC_PREFIXES) else "secret"}
                      for n in names],
    }
    if destination == "cloudflare_pages":
        result.pop("vercel")
        result["cloudflare_pages"] = {"account_id": pages_account or "REPLACE_WITH_ACCOUNT_ID",
            "project_name": pages_project or "REPLACE_WITH_PAGES_PROJECT_NAME",
            "allow_nonatomic_create": False, "allow_preview_config": False}
        for variable in result["variables"]:
            variable["destinations"] = ["cloudflare_pages"]
    return result


def additive_amend(old, new):
    # Scope/credential coordinates already enrolled cannot be redirected.
    for name in ("slug", "repository", "project_id", "team_id", "provision_name", "repository_root",
                 "cloudflare_account", "deploy_branch", "health_path", "pages_account", "pages_project"):
        a, b = getattr(old, name), getattr(new, name)
        if a != b and not (name in {"repository_root", "cloudflare_account", "deploy_branch", "health_path", "pages_account", "pages_project"} and a is None):
            raise PolicyError("Existing identity or scope cannot change")
    for field in ("supabase_refs", "github_environments", "cloudflare_workers", "local_files"):
        if not set(getattr(old, field)) <= set(getattr(new, field)):
            raise PolicyError("Existing provider scope cannot change")
    if old.deploy_branch and old.pages_deploy != new.pages_deploy:
        raise PolicyError("Existing deployment provider cannot change")
    if old.infisical_project and (old.infisical_project != new.infisical_project
            or old.infisical_path != new.infisical_path
            or not set(old.infisical_environments) <= set(new.infisical_environments)):
        raise PolicyError("Existing Infisical source coordinates cannot change")
    if not old.auto_create <= new.auto_create:
        raise PolicyError("Amendment must be additive; stop server before revoking policy")
    if old.supabase_edge_write and not new.supabase_edge_write:
        raise PolicyError("Existing Supabase secret grant cannot change")
    if old.launch and old.launch != new.launch:
        raise PolicyError("Existing production launch grant cannot be changed")
    if old.domain and old.domain != new.domain:
        raise PolicyError("Existing registrar policy cannot change once enrolled")
    if old.generated_rule and old.generated_rule != new.generated_rule:
        raise PolicyError("Generated application-secret rule cannot change once enrolled")
    new_vars = {v.name: v for v in new.variables}
    for v in old.variables:
        nv = new_vars.get(v.name)
        if (nv is None or (nv.source, nv.classification, nv.environments, nv.source_key_ids) !=
                (v.source, v.classification, v.environments, v.source_key_ids) or not v.destinations <= nv.destinations):
            raise PolicyError("Existing variable coordinates or source cannot change")
    for spec in old.downstreams:
        candidate = next((s for s in new.downstreams if s.provider == spec.provider), None)
        if (candidate is None or candidate.environment != spec.environment
                or (spec.sandbox_writes and not candidate.sandbox_writes)
                or candidate.actions[:len(spec.actions)] != spec.actions):
            raise PolicyError("Downstream workflow changes must be additive")
    return new


def write_amendment(target, candidate):
    lock = target.parent / ".amend.lock"
    lock_fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        check_private_file(lock)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        check_private_file(target)
        old = load_manifest(target)
        approved = additive_amend(old, candidate)
        fd, temp = tempfile.mkstemp(prefix=".amend-", dir=target.parent)
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(approved.to_manifest(), f, indent=2)
                f.flush()
                os.fsync(f.fileno())
            # Existing policy must be unchanged after approval.
            check_private_file(target)
            if load_manifest(target) != old:
                raise PolicyError("Registered policy changed during amendment")
            os.replace(temp, target)
        finally:
            if os.path.exists(temp):
                os.unlink(temp)
    finally:
        os.close(lock_fd)

def codex_config(project, state):
    # TOML-compatible JSON string literals; no credentials in the config.
    name = "env-" + project.slug
    args = ["-m", "env_orchestrator", "--state", str(state.resolve()), "serve", project.slug]
    return f"[mcp_servers.{name}]\ncommand = {json.dumps(sys.executable)}\nargs = {json.dumps(args)}\n"


def global_mcp_config(state):
    """One permanent MCP server config block covering all one-shot webapps."""
    args = ["-m", "env_orchestrator", "--state", str(state.resolve()), "serve", "--global"]
    return f"[mcp_servers.env-orchestrator]\ncommand = {json.dumps(sys.executable)}\nargs = {json.dumps(args)}\n"
