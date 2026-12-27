"""Supabase credential source. Discover metadata, reveal only one selected key."""
import httpx
from .policy import Project, Variable, SUPABASE_SOURCES, KEY_ID
from .providers import ProviderError, validate_bearer_token

class Supabase:
    def __init__(self, project: Project, token: str | None, *, transport=None):
        if token:
            validate_bearer_token(token)
        self.project = project
        self.client = httpx.Client(
            base_url="https://api.supabase.com",
            headers={"Authorization": f"Bearer {token}"} if token else {},
            timeout=20, follow_redirects=False, trust_env=False, transport=transport,
        )
        self.has_token = bool(token)

    def close(self) -> None:
        self.client.close()

    def _get(self, path: str, reveal: bool):
        if not self.has_token:
            raise ProviderError("Supabase management credential not enrolled")
        try:
            response = self.client.get(path, params={"reveal": str(reveal).lower()})
            if response.status_code != 200:
                raise ProviderError("Supabase request failed; response withheld")
            return response.json()
        except (httpx.HTTPError, ValueError):
            raise ProviderError("Supabase request failed; response withheld") from None

    def resolve(self, variable: Variable, environment: str) -> str:
        self.project.assert_write(environment)
        if variable not in self.project.for_environment(environment) or variable.source not in SUPABASE_SOURCES:
            raise ProviderError("Credential source outside approved policy")
        return self._resolve_at(variable, environment)

    def resolve_launch(self, variable):
        if (not self.project.launch or variable not in self.project.launch.variables
                or variable.source not in SUPABASE_SOURCES):
            raise ProviderError("Production source outside launch policy")
        return self._resolve_at(variable, "production")

    def _resolve_at(self, variable, environment):
        ref = self.project.supabase_ref(environment)
        if variable.source == "supabase_url":
            return f"https://{ref}.supabase.co"
        kind = "publishable" if variable.source == "supabase_publishable" else "secret"
        expected_prefix = "sb_publishable_" if kind == "publishable" else "sb_secret_"
        path = f"/v1/projects/{ref}/api-keys"
        key_id = variable.key_id(environment)
        if key_id is None:
            metadata = self._get(path, reveal=False)
            if not isinstance(metadata, list) or any(not isinstance(row, dict) for row in metadata):
                raise ProviderError("Unexpected Supabase key metadata")
            matching = [row for row in metadata if row.get("type") == kind]
            if len(matching) != 1:
                raise ProviderError("Missing or ambiguous key; enroll a specific key ID")
            key_id = matching[0].get("id")
        if not isinstance(key_id, str) or not KEY_ID.fullmatch(key_id):
            raise ProviderError("Unexpected Supabase key identifier")
        # Never request reveal=true on the collection endpoint.
        credential = self._get(f"{path}/{key_id}", reveal=True)
        if not isinstance(credential, dict) or credential.get("id") != key_id or credential.get("type") != kind:
            raise ProviderError("Supabase key identity or type did not match")
        value = credential.get("api_key")
        if not isinstance(value, str) or not value.startswith(expected_prefix) or len(value) <= len(expected_prefix):
            raise ProviderError("Unexpected Supabase key format")
        return value
