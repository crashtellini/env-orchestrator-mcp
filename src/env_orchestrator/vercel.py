"""Direct Vercel REST adapter. Never decrypt remotely, overwrite, or delete."""
import httpx
from .policy import Project, Variable

from .providers import ObservedVariable, ProviderError, validate_runtime_value, validate_bearer_token

class Vercel:
    def __init__(self, project: Project, token: str, *, transport=None):
        if not project.project_id:
            raise ProviderError("Vercel project ID must be bound before environment access")
        validate_bearer_token(token)
        self.project = project
        self.client = httpx.Client(
            base_url="https://api.vercel.com", headers={"Authorization": f"Bearer {token}"},
            timeout=20, follow_redirects=False, trust_env=False, transport=transport,
        )
    def close(self):
        self.client.close()
    def _request(self, method: str, *, params=None, payload=None) -> dict:
        query = dict(params or {})
        if self.project.team_id:
            query["teamId"] = self.project.team_id
        try:
            result = self.client.request(method, f"/v10/projects/{self.project.project_id}/env",
                                         params=query, json=payload)
            if not 200 <= result.status_code < 300:
                raise ProviderError(f"Vercel returned HTTP {result.status_code}; response withheld")
            data = result.json()
            if not isinstance(data, dict):
                raise ProviderError("Unexpected Vercel response")
            return data
        except (httpx.HTTPError, ValueError):
            raise ProviderError("Vercel request failed; response withheld") from None
    def list(self) -> tuple[ObservedVariable, ...]:
        data = self._request("GET", params={"decrypt": "false"})
        rows = data.get("envs")
        pagination = data.get("pagination")
        if pagination is not None and not isinstance(pagination, dict):
            raise ProviderError("Malformed environment inventory")
        if not isinstance(rows, list) or (pagination or {}).get("next"):
            raise ProviderError("Incomplete or unexpected environment inventory; refusing to write")
        result = []
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get("key"), str):
                raise ProviderError("Malformed environment inventory")
            raw = row.get("target")
            values = raw if isinstance(raw, list) else [raw] if isinstance(raw, str) else []
            if any(not isinstance(value, str) for value in values):
                raise ProviderError("Malformed environment target")
            targets = frozenset(values)
            scoped = bool(row.get("gitBranch") or row.get("customEnvironmentIds")) or not targets
            result.append(ObservedVariable(row["key"], targets, scoped))
        return tuple(result)
    def create(self, variable: Variable, environment: str, value: str) -> None:
        # Defense in depth: never let a caller bypass project policy.
        self.project.assert_write(environment)
        if variable not in self.project.for_environment(environment, "vercel"):
            raise ProviderError("Variable outside approved manifest")
        validate_runtime_value(variable, value)
        private_preview = variable.classification == "secret" and environment == "preview"
        kind = "sensitive" if private_preview else "encrypted"
        visibility = "secret" if private_preview else "config"
        data = self._request("POST", payload=[{"key": variable.name, "value": value,
            "type": kind, "visibility": visibility, "target": [environment]}])
        if data.get("failed") or data.get("error"):
            raise ProviderError("Vercel reported a failed creation; response withheld")
        created = data.get("created")
        if created is not None:
            entries = created if isinstance(created, list) else [created] if isinstance(created, dict) else None
            if not entries or not any(isinstance(e, dict) and e.get("key") == variable.name for e in entries):
                raise ProviderError("Vercel creation receipt did not confirm variable")
