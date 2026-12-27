"""MCP surface bound to one owner-approved project at startup."""
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from .downstream import Gateway
from .engine import plan, sync
from .policy import Project, PolicyError, DESTINATIONS, valid_env
from .vault import Vault, VaultError
from .vercel import Vercel
from .providers import ProviderError
from .provision import VercelProjects, effective_project, plan_provision as project_plan, provision, provisioning_status
from .discovery import discover
from .destinations import GitHubSecrets, CloudflareWorkers, CloudflarePages
from .deploy import PreviewDeployment

def build_server(project: Project, vault: Vault, provider_factory=None, source_factory=None, provision_factory=None, destination_factory=None, deployment_factory=None, downstream_factory=None, http_port=None) -> FastMCP:
    options = {}
    if http_port is not None:
        options = {"stateless_http": True, "json_response": True, "streamable_http_path": "/",
                   "max_request_body_size": 65536,
                   "transport_security": TransportSecuritySettings(
                       enable_dns_rebinding_protection=True,
                       allowed_hosts=[f"127.0.0.1:{http_port}"], allowed_origins=[])}
    downstream = Gateway(project, vault, downstream_factory)
    mcp = FastMCP("env-orchestrator", **options, instructions=(
        "Use project_status, discover_environment, and plan_environment. For opted-in new projects use plan_provision then provision_project. sync_environment can create missing "
        "pre-authorized non-production variables; it never exposes values or changes production. "
        "Existing values are not compared or intentionally overwritten. GitHub/Cloudflare require opt-in to non-atomic creates; use orchestrate_preview for pre-enrolled deployments."))
    def provider(target, environment, destination):
        if destination_factory is not None:
            return destination_factory(target, environment, destination)
        if destination == "vercel":
            if provider_factory is not None:
                return provider_factory()
            return Vercel(target, vault._read(project.slug, "provider", "VERCEL_TOKEN"))
        if destination == "github":
            return GitHubSecrets(target, vault, environment, vault._read(project.slug, "provider", "GITHUB_TOKEN"))
        if destination == "cloudflare":
            return CloudflareWorkers(target, vault, environment, vault._read(project.slug, "provider", "CLOUDFLARE_TOKEN"))
        if destination == "cloudflare_pages":
            return CloudflarePages(target, vault, environment, vault._read(project.slug, "provider", "CLOUDFLARE_PAGES_TOKEN"))
        raise PolicyError("Unknown destination")
    def execute(fn, environment: str, destination: str = "vercel"):
        instance = None
        resolver = None
        try:
            valid_env(environment)
            if destination not in DESTINATIONS:
                raise PolicyError("Unknown destination")
            if destination != "vercel":
                project.scope(destination, environment)
            if fn is sync:
                project.assert_write(environment)
            target = effective_project(project, vault) if destination == "vercel" else project
            instance = provider(target, environment, destination)
            if fn is sync and source_factory is not None:
                resolver = source_factory()
                return fn(target, vault, instance, environment, source=resolver, destination=destination)
            return fn(target, vault, instance, environment, destination=destination)
        except (PolicyError, VaultError, ProviderError):
            return {"status": "blocked_or_unavailable", "message": "Check project policy, enrollment, or provider status."}
        finally:
            if instance is not None:
                instance.close()
            if resolver is not None:
                resolver.close()
    def all_destinations(fn, environment):
        try:
            valid_env(environment)
            if fn is sync:
                project.assert_write(environment)
            return {"project": project.slug, "environment": environment,
                    "destinations": {d: execute(fn, environment, d) for d in project.destinations_for(environment)}}
        except PolicyError:
            return {"status": "blocked_or_unavailable"}
    def deployment_adapter():
        if not project.deploy_branch:
            raise PolicyError("Deployment is not enrolled")
        if deployment_factory:
            return deployment_factory()
        return PreviewDeployment(project, vault, vault._read(project.slug, "provider", "VERCEL_TOKEN"),
                                 vault._read(project.slug, "provider", "GITHUB_TOKEN"))
    def deployment_action(action):
        adapter = None
        try:
            adapter = deployment_adapter()
            return getattr(adapter, action)()
        except (PolicyError, VaultError, ProviderError):
            return {"state": "blocked_or_unavailable"}
        finally:
            if adapter is not None:
                adapter.close()
    def gate():
        inventory = all_destinations(plan, "preview")
        if "destinations" not in inventory or any(
                "items" not in entry or any(i["action"] != "present_unverified" for i in entry["items"])
                for entry in inventory["destinations"].values()):
            return inventory
        return None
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
            "github_environments": dict(project.github_environments),
            "github_enrolled": vault.exists(project.slug, "provider", "GITHUB_TOKEN"),
            "cloudflare_workers": dict(project.cloudflare_workers),
            "cloudflare_enrolled": vault.exists(project.slug, "provider", "CLOUDFLARE_TOKEN"),
            "deployment_branch": project.deploy_branch,
            "cloudflare_pages_project": project.pages_project,
            "cloudflare_pages_enrolled": vault.exists(project.slug, "provider", "CLOUDFLARE_PAGES_TOKEN"),
            "variables": [{"name": v.name, "source": v.source, "environments": sorted(v.environments),
                           "classification": v.classification, "destinations": sorted(v.destinations)} for v in project.variables]}
    @mcp.tool()
    def plan_environment(environment: str, destination: str = "vercel") -> dict:
        """Inspect Vercel metadata and produce a safe, read-only reconciliation plan."""
        return execute(plan, environment, destination)
    @mcp.tool()
    def sync_environment(environment: str, destination: str = "vercel") -> dict:
        """Resolve provider-sourced credentials and autonomously create approved missing variables."""
        return execute(sync, environment, destination)
    @mcp.tool()
    def plan_all(environment: str) -> dict:
        """Plan all enrolled destinations for the chosen environment without writes."""
        return all_destinations(plan, environment)
    @mcp.tool()
    def sync_all(environment: str) -> dict:
        """Synchronize missing declared variables across all enrolled destinations."""
        return all_destinations(sync, environment)
    @mcp.tool()
    def plan_deployment() -> dict:
        """Verify the linked existing Vercel project and pinned preview branch before deployment."""
        return deployment_action("plan")
    @mcp.tool()
    def deploy_preview() -> dict:
        """Deploy the approved preview branch once per commit, only if every required variable is present."""
        if not project.deploy_branch:
            return {"state": "blocked_or_unavailable"}
        blocked = gate()
        return {"state": "environment_not_ready", "inventory": blocked} if blocked is not None else deployment_action("create")
    @mcp.tool()
    def verify_deployment() -> dict:
        """Poll the most recent recorded deployment; check build readiness and optional safe HTTP health path."""
        return deployment_action("verify_latest")
    @mcp.tool()
    def orchestrate_preview() -> dict:
        """Preflight deployment, reconcile all preview destinations, then deploy if ready. Poll separately."""
        preflight = deployment_action("plan")
        if preflight.get("state") == "requested":
            return {"deployment": deployment_action("verify_latest")}
        if preflight.get("state") != "ready_to_deploy":
            return {"deployment": preflight}
        reconciliation = all_destinations(sync, "preview")
        if "destinations" not in reconciliation or any(
                result.get("status") != "present_unverified" for result in reconciliation["destinations"].values()):
            return {"state": "environment_not_ready", "reconciliation": reconciliation}
        return {"reconciliation": reconciliation, "deployment": deploy_preview()}
    @mcp.tool()
    def downstream_status() -> dict:
        """Show enrolled providers and fixed workflow actions; never return credentials or receipts."""
        return downstream.status()
    @mcp.tool()
    async def discover_downstream(provider: str) -> dict:
        """Connect to an enrolled official MCP endpoint and check recognized tool availability."""
        return await downstream.discover(provider)
    @mcp.tool()
    async def run_downstream_action(provider: str, action: str) -> dict:
        """Run exactly one owner-approved action; no arbitrary tool arguments or provider URL."""
        return await downstream.run(provider, action)
    @mcp.tool()
    async def run_downstream_workflow(provider: str, sync_preview: bool = False) -> dict:
        """Execute predefined actions in order, then optionally reconcile approved preview variables."""
        result = await downstream.workflow(provider)
        if result["state"] == "complete" and sync_preview:
            reconciled = all_destinations(sync, "preview")
            result["reconciliation"] = reconciled
            if "destinations" not in reconciled or any(
                    entry.get("status") != "present_unverified" for entry in reconciled["destinations"].values()):
                result["state"] = "environment_not_ready"
        return result
    return mcp
