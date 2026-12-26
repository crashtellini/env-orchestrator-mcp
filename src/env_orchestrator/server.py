"""MCP surface bound to one owner-approved project at startup."""
from mcp.server.fastmcp import FastMCP
from .engine import plan, sync
from .policy import Project, PolicyError
from .vault import Vault, VaultError
from .vercel import Vercel
from .providers import ProviderError
from .provision import VercelProjects, effective_project, plan_provision as project_plan, provision, provisioning_status
from .discovery import discover

def build_server(project: Project, vault: Vault, provider_factory=None, source_factory=None, provision_factory=None) -> FastMCP:
    mcp = FastMCP("env-orchestrator", instructions=(
        "Use project_status, discover_environment, and plan_environment. For opted-in new projects use plan_provision then provision_project. sync_environment can create missing "
        "pre-authorized non-production variables; it never exposes values or changes production. "
        "Existing remote values are not compared or overwritten."))
    def provider(target):
        if provider_factory is not None:
            return provider_factory()
        return Vercel(target, vault._read(project.slug, "provider", "VERCEL_TOKEN"))
    def execute(fn, environment: str):
        instance = None
        resolver = None
        try:
            target = effective_project(project, vault)
            instance = provider(target)
            if fn is sync and source_factory is not None:
                resolver = source_factory()
                return fn(target, vault, instance, environment, source=resolver)
            return fn(target, vault, instance, environment)
        except (PolicyError, VaultError, ProviderError):
            # No exception strings from credentials, provider payloads, or crypto leave the server.
            return {"status": "blocked_or_unavailable", "message": "Check project policy, enrollment, or provider status."}
        finally:
            if instance is not None:
                instance.close()
            if resolver is not None:
                resolver.close()
    def execute_provision(fn):
        instance = None
        try:
            if not project.provision_name:
                return provisioning_status(project, vault)
            instance = provision_factory() if provision_factory else VercelProjects(
                project, vault._read(project.slug, "provider", "VERCEL_TOKEN"))
            return fn(project, vault, instance)
        except (PolicyError, VaultError, ProviderError):
            return {"state": "blocked_or_unavailable"}
        finally:
            if instance is not None:
                instance.close()
    @mcp.tool()
    def discover_environment() -> dict:
        """Find static environment variable names in the enrolled local repository, never values."""
        try:
            return discover(project)
        except (PolicyError, OSError):
            return {"status": "blocked_or_unavailable", "message": "Check repository enrollment and checkout."}
    @mcp.tool()
    def plan_provision() -> dict:
        """Inspect the exact preapproved Vercel project name before creating anything."""
        return execute_provision(project_plan)
    @mcp.tool()
    def provision_project() -> dict:
        """Create a bare preapproved Vercel project once, verify identity, and persist its binding."""
        return execute_provision(provision)
    @mcp.tool()
    def project_status() -> dict:
        """Show the bound project, allowlisted environments and credential availability."""
        return {"project": project.slug, "repository": project.repository, "auto_create": sorted(project.auto_create),
            "provisioning": provisioning_status(project, vault),
            "discovery_enrolled": bool(project.repository_root),
            "provider_enrolled": vault.exists(project.slug, "provider", "VERCEL_TOKEN"),
            "supabase_enrolled": vault.exists(project.slug, "provider", "SUPABASE_TOKEN"),
            "supabase_environments": sorted(dict(project.supabase_refs)),
            "variables": [{"name": v.name, "source": v.source, "environments": sorted(v.environments),
                           "classification": v.classification} for v in project.variables]}
    @mcp.tool()
    def plan_environment(environment: str) -> dict:
        """Inspect Vercel metadata and produce a safe, read-only reconciliation plan."""
        return execute(plan, environment)
    @mcp.tool()
    def sync_environment(environment: str) -> dict:
        """Resolve provider-sourced credentials and autonomously create approved missing variables."""
        return execute(sync, environment)
    return mcp
