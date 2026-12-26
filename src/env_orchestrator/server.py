"""MCP surface bound to one owner-approved project at startup."""
from mcp.server.fastmcp import FastMCP
from .engine import plan, sync
from .policy import Project, PolicyError
from .vault import Vault, VaultError
from .vercel import Vercel
from .providers import ProviderError

def build_server(project: Project, vault: Vault, provider_factory=None, source_factory=None) -> FastMCP:
    mcp = FastMCP("env-orchestrator", instructions=(
        "Use project_status then plan_environment. sync_environment can create missing "
        "pre-authorized non-production variables; it never exposes values or changes production. "
        "Existing remote values are not compared or overwritten."))
    def provider():
        if provider_factory is not None:
            return provider_factory()
        return Vercel(project, vault._read(project.slug, "provider", "VERCEL_TOKEN"))
    def execute(fn, environment: str):
        instance = None
        resolver = None
        try:
            instance = provider()
            if fn is sync and source_factory is not None:
                resolver = source_factory()
                return fn(project, vault, instance, environment, source=resolver)
            return fn(project, vault, instance, environment)
        except (PolicyError, VaultError, ProviderError):
            # No exception strings from credentials, provider payloads, or crypto leave the server.
            return {"status": "blocked_or_unavailable", "message": "Check project policy, enrollment, or provider status."}
        finally:
            if instance is not None:
                instance.close()
            if resolver is not None:
                resolver.close()
    @mcp.tool()
    def project_status() -> dict:
        """Show the bound project, allowlisted environments and credential availability."""
        return {"project": project.slug, "repository": project.repository, "auto_create": sorted(project.auto_create),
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
