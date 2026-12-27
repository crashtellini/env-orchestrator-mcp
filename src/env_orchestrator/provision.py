"""One-shot, explicitly scoped Vercel provisioning with a durable write ledger."""
from contextlib import closing
from dataclasses import replace
import httpx
from .policy import Project, PROJECT_ID, PolicyError
from .providers import ProviderError, validate_bearer_token
from .vault import Vault


class VercelProjects:
    def __init__(self, project: Project, token: str, *, transport=None):
        if not project.provision_name or not project.team_id or project.project_id:
            raise PolicyError("Project creation is not enrolled")
        validate_bearer_token(token)
        self.project = project
        self.client = httpx.Client(base_url="https://api.vercel.com",
            headers={"Authorization": f"Bearer {token}"}, timeout=20,
            follow_redirects=False, trust_env=False, transport=transport)

    def close(self):
        self.client.close()

    def _request(self, method, path, *, payload=None, missing_ok=False):
        try:
            r = self.client.request(method, path, params={"teamId": self.project.team_id}, json=payload)
            if missing_ok and r.status_code == 404:
                return None
            if not 200 <= r.status_code < 300:
                raise ProviderError("Project request unsuccessful; body withheld")
            data = r.json()
            if not isinstance(data, dict):
                raise ProviderError("Unexpected project response")
            return data
        except (httpx.HTTPError, ValueError):
            raise ProviderError("Project request failed; body withheld") from None

    def name_exists(self):
        return self._request("GET", f"/v9/projects/{self.project.provision_name}", missing_ok=True) is not None

    def create(self):
        data = self._request("POST", "/v11/projects", payload={"name": self.project.provision_name})
        pid = data.get("id")
        if not isinstance(pid, str) or not PROJECT_ID.fullmatch(pid):
            raise ProviderError("Project ID missing or invalid")
        return pid

    def verify(self, pid):
        if not PROJECT_ID.fullmatch(pid):
            raise ProviderError("Invalid recorded project ID")
        data = self._request("GET", f"/v9/projects/{pid}")
        if (data.get("id"), data.get("name"), data.get("accountId")) != (
                pid, self.project.provision_name, self.project.team_id):
            raise ProviderError("Created project identity does not match enrolled policy")


def binding(project, vault):
    with closing(vault._connect()) as db:
        row = db.execute("SELECT team,name,state,provider_id FROM provisions WHERE project=?",
                         (project.slug,)).fetchone()
    if row is None:
        return "not_started", None
    if row[:2] != (project.team_id, project.provision_name):
        raise PolicyError("Provisioning ledger does not match policy")
    return row[2], row[3]


def effective_project(project, vault):
    if project.project_id:
        return project
    state, pid = binding(project, vault)
    if state != "bound" or not pid or not PROJECT_ID.fullmatch(pid):
        raise PolicyError("Project has not been verified and bound")
    return replace(project, project_id=pid)


def provisioning_status(project, vault):
    if not project.provision_name:
        return {"state": "existing_project" if project.project_id else "not_enrolled", "project_id": project.project_id}
    state, pid = binding(project, vault)
    return {"state": state, "name": project.provision_name,
            "team_id": project.team_id, "project_id": pid}


def plan_provision(project, vault, adapter):
    status = provisioning_status(project, vault)
    if status["state"] == "not_started":
        status["state"] = "name_conflict" if adapter.name_exists() else "ready_to_create"
    return status


def provision(project, vault, adapter):
    state, pid = binding(project, vault)
    if state == "bound":
        return provisioning_status(project, vault)
    if state in ("claimed", "uncertain"):
        return {"state": "owner_review_required", "reason": "Previous create outcome may be ambiguous"}
    if state == "not_started":
        if adapter.name_exists():
            return {"state": "name_conflict"}
        # A persistent claim prevents two concurrent MCP requests from issuing POST.
        with closing(vault._connect()) as db, db:
            cursor = db.execute("""INSERT INTO provisions VALUES (?,?,?,'claimed',NULL)
                       ON CONFLICT DO NOTHING""",
                       (project.slug, project.team_id, project.provision_name))
            claimed = bool(cursor.rowcount)
        if not claimed:
            return {"state": "in_progress_or_already_claimed"}
        try:
            pid = adapter.create()
        except ProviderError:
            with closing(vault._connect()) as db, db:
                db.execute("UPDATE provisions SET state='uncertain' WHERE project=? AND state='claimed'",
                           (project.slug,))
            return {"state": "owner_review_required", "reason": "Create outcome uncertain; no automatic retry"}
        with closing(vault._connect()) as db, db:
            db.execute("""UPDATE provisions SET state='created_unverified',provider_id=?
                          WHERE project=? AND state='claimed'""", (pid, project.slug))
    if not pid:
        raise PolicyError("Missing recorded project ID")
    try:
        adapter.verify(pid)
    except ProviderError:
        return {"state": "created_unverified", "reason": "Verification failed; retry verification only"}
    with closing(vault._connect()) as db, db:
        db.execute("""UPDATE provisions SET state='bound' WHERE project=?
                      AND state='created_unverified' AND provider_id=?""", (project.slug, pid))
    return provisioning_status(project, vault)
