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
            if self.vault.operation_project(self.scope, op) != self.project.slug:
                raise ProviderError("Deployment target claimed by another project")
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
            if self.health_transport is not None:
                try:
                    with httpx.Client(timeout=10, follow_redirects=False, trust_env=False,
                                      transport=self.health_transport) as client:
                        with client.stream("GET", f"https://{host}{self.project.health_path}") as response:
                            result["health"] = "passed" if 200 <= response.status_code < 300 else "not_passed"
                            result["health_status"] = response.status_code
                except httpx.HTTPError:
                    result["health"] = "unavailable"
            else:
                from .launch_adapters import public_https_status
                status_code = public_https_status(host, self.project.health_path)
                if status_code is None:
                    result["health"] = "unavailable"
                else:
                    result["health"] = "passed" if 200 <= status_code < 300 else "not_passed"
                    result["health_status"] = status_code
        return result

    def verify_latest(self):
        _, sha = self._preflight()
        op = "deploy:" + sha
        record = self.vault.operation(self.scope, op)
        if not record:
            return {"state": "no_deployment_receipt", "commit": sha}
        if self.vault.operation_project(self.scope, op) != self.project.slug:
            raise ProviderError("Deployment target claimed by another project")
        if record[0] != "requested" or not record[1]:
            return {"state": "owner_review_required", "commit": sha}
        return self._verify(record[1], sha)


class PagesPreviewDeployment:
    """Rebuild an existing Git-integrated preview for the exact current commit.

    A new commit needs an initial preview through Pages' existing Git integration.
    Retry is permitted only for a verified preview deployment, never production.
    """
    def __init__(self, project, vault, pages_token, github_token, *,
                 pages_transport=None, github_transport=None, health_transport=None):
        from .policy import UUID
        if not project.pages_deploy or not project.pages_project or not project.pages_account or not project.deploy_branch:
            raise PolicyError("Pages preview deployment not enrolled")
        self.project, self.vault = project, vault
        self.uuid = UUID
        self.scope = f"pages:{project.pages_account}:{project.pages_project}:preview:{project.deploy_branch}"
        self.prefix = f"/client/v4/accounts/{project.pages_account}/pages/projects/{project.pages_project}"
        self.cf = httpx.Client(base_url="https://api.cloudflare.com", timeout=20,
            headers={"Authorization": f"Bearer {pages_token}"}, follow_redirects=False,
            trust_env=False, transport=pages_transport)
        self.github = httpx.Client(base_url="https://api.github.com", timeout=20,
            headers={"Authorization": f"Bearer {github_token}", "Accept": "application/vnd.github+json",
                     "X-GitHub-Api-Version": "2022-11-28"}, follow_redirects=False,
            trust_env=False, transport=github_transport)
        self.health_transport = health_transport

    def close(self):
        self.cf.close()
        self.github.close()

    _json = PreviewDeployment._json

    def _cf(self, method, path="", *, params=None):
        data = self._json(self.cf, method, self.prefix + path, params=params)
        if data.get("success") is not True or data.get("errors"):
            raise ProviderError("Pages request failed; body withheld")
        return data.get("result")

    def _preflight(self):
        self.project.assert_write("preview")
        project = self._cf("GET")
        if not isinstance(project, dict) or project.get("name") != self.project.pages_project:
            raise ProviderError("Pages project identity mismatch")
        pid = project.get("id")
        if not isinstance(pid, str) or not self.uuid.fullmatch(pid):
            raise ProviderError("Pages project immutable ID unavailable")
        source = project.get("source")
        config = source.get("config") if isinstance(source, dict) and source.get("type") == "github" else None
        owner, repo = self.project.repository.split("/")
        if (not isinstance(config, dict) or str(config.get("owner", "")).lower() != owner.lower()
                or str(config.get("repo_name", "")).lower() != repo.lower()):
            raise ProviderError("Pages GitHub linkage mismatch")
        branch = self.project.deploy_branch
        production = project.get("production_branch")
        if (not isinstance(production, str) or not production or production == branch
                or config.get("production_branch") != production):
            raise ProviderError("Cannot verify Pages non-production branch")
        git = self._json(self.github, "GET", f"/repos/{self.project.repository}/git/ref/heads/" +
                         quote(branch, safe="/"))
        obj = git.get("object")
        if git.get("ref") != "refs/heads/" + branch or not isinstance(obj, dict) or obj.get("type") != "commit":
            raise ProviderError("GitHub branch could not be resolved")
        sha = obj.get("sha")
        if not isinstance(sha, str) or not SHA.fullmatch(sha):
            raise ProviderError("Invalid commit SHA")
        return pid, sha

    def _matches(self, row, pid, sha):
        if not isinstance(row, dict) or (row.get("project_id"), row.get("project_name"), row.get("environment")) != (
                pid, self.project.pages_project, "preview"):
            return False
        did = row.get("id")
        trigger = row.get("deployment_trigger")
        meta = trigger.get("metadata") if isinstance(trigger, dict) else None
        return (isinstance(did, str) and self.uuid.fullmatch(did) is not None and isinstance(meta, dict)
                and meta.get("branch") == self.project.deploy_branch and meta.get("commit_hash") == sha)

    def _candidate(self, pid, sha):
        # Bound search; absence never implies that a deployment doesn't exist.
        values = self._cf("GET", "/deployments", params={"env": "preview", "per_page": 25})
        if not isinstance(values, list) or any(not isinstance(row, dict) for row in values):
            raise ProviderError("Incomplete Pages deployment inventory")
        matches = [row for row in values if self._matches(row, pid, sha)]
        if not matches:
            return None
        first = matches[0]  # API ordered newest first; any exact candidate is safe to inspect.
        if any(row.get("id") == first.get("id") for row in matches[1:]):
            raise ProviderError("Ambiguous Pages deployment inventory")
        # Refresh identity immediately before a retry.
        detail = self._cf("GET", "/deployments/" + first["id"])
        if not self._matches(detail, pid, sha) or detail["id"] != first["id"]:
            raise ProviderError("Pages deployment identity changed")
        return detail

    def plan(self):
        pid, sha = self._preflight()
        record = self.vault.operation(self.scope, "deploy:" + sha)
        if record:
            return {"state": record[0], "commit": sha, "deployment_id": record[1]}
        candidate = self._candidate(pid, sha)
        if candidate is None:
            return {"state": "awaiting_git_preview", "commit": sha}
        stage = candidate.get("latest_stage")
        if not isinstance(stage, dict) or stage.get("status") not in {"success", "failure", "canceled", "skipped"}:
            return {"state": "awaiting_git_preview", "commit": sha}
        return {"state": "ready_to_deploy", "commit": sha, "branch": self.project.deploy_branch}

    def create(self):
        pid, sha = self._preflight()
        op = "deploy:" + sha
        record = self.vault.operation(self.scope, op)
        if record:
            if self.vault.operation_project(self.scope, op) != self.project.slug:
                raise ProviderError("Deployment target claimed by another project")
            return {"state": record[0], "commit": sha, "deployment_id": record[1]}
        candidate = self._candidate(pid, sha)
        stage = candidate.get("latest_stage") if candidate else None
        if not isinstance(stage, dict) or stage.get("status") not in {"success", "failure", "canceled", "skipped"}:
            return {"state": "awaiting_git_preview", "commit": sha}
        if not self.vault.claim(self.scope, op, self.project.slug):
            return {"state": "already_claimed", "commit": sha}
        try:
            result = self._cf("POST", "/deployments/" + candidate["id"] + "/retry")
            if not self._matches(result, pid, sha):
                raise ProviderError("Unverified Pages retry response")
            did = result["id"]
            self.vault.finish(self.scope, op, "requested", did)
        except ProviderError:
            self.vault.finish(self.scope, op, "uncertain")
            return {"state": "owner_review_required", "commit": sha}
        return self._verify(did, pid, sha)

    def _verify(self, did, pid, sha):
        if not self.uuid.fullmatch(did) or not SHA.fullmatch(sha):
            raise ProviderError("Invalid Pages receipt")
        data = self._cf("GET", "/deployments/" + did)
        if not self._matches(data, pid, sha) or data["id"] != did:
            return {"state": "identity_or_target_mismatch", "commit": sha}
        stage = data.get("latest_stage")
        name = stage.get("name") if isinstance(stage, dict) else None
        status = stage.get("status") if isinstance(stage, dict) else None
        ready = name == "deploy" and status == "success" and data.get("is_skipped") is not True
        state = "ready" if ready else {"failure": "error", "canceled": "canceled", "skipped": "skipped",
                                      "active": "building", "idle": "queued", "success": "building"}.get(status, "unknown")
        result = {"state": state, "commit": sha, "deployment_id": did, "provider_build_ready": ready}
        # Only trust the provider-owned immutable preview URL, never arbitrary aliases.
        url = data.get("url")
        safe_url = isinstance(url, str) and re.fullmatch(
            r"https://[a-z0-9]{6,32}\." + re.escape(self.project.pages_project) + r"\.pages\.dev", url)
        if safe_url:
            result["url"] = url
        if ready and self.project.health_path:
            if not safe_url:
                result["health"] = "unverified_host"
            elif self.health_transport is not None:
                try:
                    with httpx.Client(timeout=10, follow_redirects=False, trust_env=False, transport=self.health_transport) as c:
                        with c.stream("GET", url + self.project.health_path) as response:
                            result["health"] = "passed" if 200 <= response.status_code < 300 else "not_passed"
                            result["health_status"] = response.status_code
                except httpx.HTTPError:
                    result["health"] = "unavailable"
            else:
                from .launch_adapters import public_https_status
                host = url.removeprefix("https://")
                status_code = public_https_status(host, self.project.health_path)
                if status_code is None:
                    result["health"] = "unavailable"
                else:
                    result["health"] = "passed" if 200 <= status_code < 300 else "not_passed"
                    result["health_status"] = status_code
        return result

    def verify_latest(self):
        pid, sha = self._preflight()
        op = "deploy:" + sha
        record = self.vault.operation(self.scope, op)
        if not record:
            return {"state": "no_deployment_receipt", "commit": sha}
        if self.vault.operation_project(self.scope, op) != self.project.slug:
            raise ProviderError("Deployment target claimed by another project")
        if record[0] != "requested" or not record[1]:
            return {"state": "owner_review_required", "commit": sha}
        return self._verify(record[1], pid, sha)
