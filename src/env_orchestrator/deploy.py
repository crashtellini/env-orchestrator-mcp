"""Preview-only Vercel deployment from an enrolled GitHub branch.

Never create the first deployment (Vercel treats it as production). Poll by
recorded receipt only. No arbitrary refs, target, URL or environment overrides.
"""
import re
from urllib.parse import quote
import httpx
from .policy import Project, PolicyError
from .providers import ProviderError

SHA = re.compile(r"^[0-9a-f]{40}$")
DEPLOY_ID = re.compile(r"^dpl_[A-Za-z0-9]+$")
HOST = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.vercel\.app$")
STATES = {"QUEUED", "INITIALIZING", "BUILDING", "READY", "ERROR", "CANCELED"}


class PreviewDeployment:
    def __init__(self, project: Project, vault, vercel_token, github_token, *,
                 vercel_transport=None, github_transport=None, health_transport=None):
        if not project.deploy_branch or not project.project_id or not project.team_id:
            raise PolicyError("Preview deployment not enrolled")
        self.project, self.vault = project, vault
        self.scope = f"vercel:{project.team_id}:{project.project_id}:preview:{project.deploy_branch}"
        self.vercel = httpx.Client(base_url="https://api.vercel.com", timeout=20,
            headers={"Authorization": f"Bearer {vercel_token}"}, follow_redirects=False,
            trust_env=False, transport=vercel_transport)
        self.github = httpx.Client(base_url="https://api.github.com", timeout=20,
            headers={"Authorization": f"Bearer {github_token}", "Accept": "application/vnd.github+json",
                     "X-GitHub-Api-Version": "2022-11-28"}, follow_redirects=False,
            trust_env=False, transport=github_transport)
        self.health_transport = health_transport

    def close(self):
        self.vercel.close()
        self.github.close()

    def _json(self, client, method, path, *, params=None, payload=None):
        try:
            response = client.request(method, path, params=params, json=payload)
            if not 200 <= response.status_code < 300:
                raise ProviderError("Deployment request unsuccessful; body withheld")
            data = response.json()
            if not isinstance(data, dict):
                raise ProviderError("Invalid deployment metadata")
            return data
        except (httpx.HTTPError, ValueError):
            raise ProviderError("Deployment request failed; body withheld") from None

    def _v(self, method, path, *, params=None, payload=None):
        return self._json(self.vercel, method, path,
                          params={"teamId": self.project.team_id, **(params or {})}, payload=payload)

    def _preflight(self):
        self.project.assert_write("preview")
        p = self._v("GET", f"/v9/projects/{self.project.project_id}")
        if p.get("id") != self.project.project_id or p.get("accountId") != self.project.team_id:
            raise ProviderError("Project identity mismatch")
        link = p.get("link")
        if not isinstance(link, dict) or link.get("type") != "github":
            raise ProviderError("Project must already be linked to GitHub")
        owner, repo = link.get("org"), link.get("repo")
        if (not isinstance(owner, str) or not isinstance(repo, str) or
                f"{owner}/{repo}".lower() != self.project.repository.lower()):
            raise ProviderError("Linked repository mismatch")
        branch = link.get("productionBranch")
        if not isinstance(branch, str) or not branch or branch == self.project.deploy_branch:
            raise ProviderError("Cannot verify non-production branch")
        # Vercel creates a production deployment the first time regardless of
        # requested preview target. Require a known existing production deployment.
        targets = p.get("targets")
        prod = targets.get("production") if isinstance(targets, dict) else None
        prod_id = prod.get("id") if isinstance(prod, dict) else None
        if not isinstance(prod_id, str) or not DEPLOY_ID.fullmatch(prod_id):
            raise ProviderError("Owner must bootstrap the first production deployment")
        previous = self._v("GET", f"/v13/deployments/{prod_id}")
        if (previous.get("id"), previous.get("projectId"), previous.get("ownerId"), previous.get("target")) != (
                prod_id, self.project.project_id, self.project.team_id, "production"):
            raise ProviderError("Existing production deployment identity could not be verified")
        project_name = p.get("name")
        if not isinstance(project_name, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,99}", project_name):
            raise ProviderError("Invalid project name")
        ref = "refs/heads/" + self.project.deploy_branch
        git = self._json(self.github, "GET", f"/repos/{self.project.repository}/git/ref/heads/" +
                         quote(self.project.deploy_branch, safe="/"))
        obj = git.get("object")
        if git.get("ref") != ref or not isinstance(obj, dict) or obj.get("type") != "commit":
            raise ProviderError("GitHub branch could not be resolved")
        sha = obj.get("sha")
        if not isinstance(sha, str) or not SHA.fullmatch(sha):
            raise ProviderError("Invalid commit SHA")
        return project_name, sha

    def plan(self):
        _, sha = self._preflight()
        record = self.vault.operation(self.scope, "deploy:" + sha)
        return {"branch": self.project.deploy_branch, "commit": sha,
                "state": record[0] if record else "ready_to_deploy",
                "deployment_id": record[1] if record else None}

    def create(self):
        project_name, sha = self._preflight()
        op = "deploy:" + sha
        record = self.vault.operation(self.scope, op)
        if record:
            return {"state": record[0], "commit": sha, "deployment_id": record[1]}
        if not self.vault.claim(self.scope, op, self.project.slug):
            return {"state": "already_claimed", "commit": sha}
        owner, repo = self.project.repository.split("/")
        try:
            data = self._v("POST", "/v13/deployments", payload={
                "name": project_name, "project": self.project.project_id,
                "gitSource": {"type": "github", "org": owner, "repo": repo,
                              "ref": self.project.deploy_branch, "sha": sha}})
            did = data.get("id")
            if not isinstance(did, str) or not DEPLOY_ID.fullmatch(did):
                raise ProviderError("Deployment receipt missing")
            # Store receipt before subsequent reads, even if verification fails.
            self.vault.finish(self.scope, op, "requested", did)
        except ProviderError:
            self.vault.finish(self.scope, op, "uncertain")
            return {"state": "owner_review_required", "commit": sha}
        return self._verify(did, sha)

    def _verify(self, did, sha):
        if not DEPLOY_ID.fullmatch(did) or not SHA.fullmatch(sha):
            raise ProviderError("Invalid deployment receipt")
        data = self._v("GET", f"/v13/deployments/{did}", params={"withGitRepoInfo": "true"})
        if ((data.get("id"), data.get("projectId"), data.get("ownerId")) !=
                (did, self.project.project_id, self.project.team_id) or
                "target" not in data or data["target"] is not None):
            return {"state": "identity_or_target_mismatch", "deployment_id": did, "commit": sha}
        source = data.get("gitSource")
        if not isinstance(source, dict) or source.get("sha") != sha:
            return {"state": "commit_unverified", "deployment_id": did, "commit": sha}
        state = data.get("readyState")
        if state not in STATES:
            state = "UNKNOWN"
        result = {"state": state.lower(), "deployment_id": did, "commit": sha,
                  "provider_build_ready": state == "READY"}
        host = data.get("url")
        if isinstance(host, str) and HOST.fullmatch(host):
            result["url"] = f"https://{host}"
        if state == "READY" and self.project.health_path:
            if not isinstance(host, str) or not HOST.fullmatch(host):
                result["health"] = "unverified_host"
                return result
            try:
                with httpx.Client(timeout=10, follow_redirects=False, trust_env=False,
                                  transport=self.health_transport) as client:
                    with client.stream("GET", f"https://{host}{self.project.health_path}") as response:
                        result["health"] = "passed" if 200 <= response.status_code < 300 else "not_passed"
                        result["health_status"] = response.status_code
            except httpx.HTTPError:
                result["health"] = "unavailable"
        return result

    def verify_latest(self):
        for scope, operation, state, receipt, _ in self.vault.recent_operations(self.project.slug, limit=500):
            if scope == self.scope and operation.startswith("deploy:"):
                if state != "requested" or not receipt:
                    return {"state": "owner_review_required"}
                return self._verify(receipt, operation.removeprefix("deploy:"))
        return {"state": "no_deployment_receipt"}
