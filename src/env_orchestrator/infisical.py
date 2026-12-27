"""Read one exact Infisical US Cloud secret using machine identity Universal Auth."""
import httpx

from .providers import ProviderError, validate_runtime_value

BASE_URL = "https://us.infisical.com"


class Infisical:
    def __init__(self, project, client_id, client_secret, *, transport=None):
        self.project = project
        self.client_id = client_id
        self.client_secret = client_secret
        self.client = httpx.Client(base_url=BASE_URL, timeout=20, follow_redirects=False,
                                   trust_env=False, transport=transport)

    def close(self):
        self.client.close()

    def _json(self, method, path, **kwargs):
        try:
            response = self.client.request(method, path, **kwargs)
            if response.status_code != 200:
                raise ProviderError("Infisical request unsuccessful; body withheld")
            obj = response.json()
            if not isinstance(obj, dict):
                raise ProviderError("Unexpected Infisical response")
            return obj
        except (httpx.HTTPError, ValueError):
            raise ProviderError("Infisical request failed; body withheld") from None

    def resolve(self, variable, environment):
        self.project.assert_write(environment)
        scope = dict(self.project.infisical_environments).get(environment)
        if (not scope or not self.project.infisical_project or variable.source != "infisical"
                or variable not in self.project.for_environment(environment)):
            raise ProviderError("Infisical source outside approved policy")
        # Authenticate separately for each resolution. Never persist the short-lived
        # access token or accept agent-supplied paths, URLs, project IDs or values.
        login = self._json("POST", "/api/v1/auth/universal-auth/login",
                           json={"clientId": self.client_id, "clientSecret": self.client_secret})
        token = login.get("accessToken")
        if not isinstance(token, str) or not token or len(token) > 16384 or not token.isascii() or any(c.isspace() for c in token):
            raise ProviderError("Invalid Infisical access token")
        data = self._json("GET", f"/api/v4/secrets/{variable.name}",
                          headers={"Authorization": "Bearer " + token},
                          params={"projectId": self.project.infisical_project,
                                  "environment": scope, "secretPath": self.project.infisical_path,
                                  "type": "shared", "viewSecretValue": "true",
                                  "expandSecretReferences": "false", "includeImports": "false"})
        row = data.get("secret")
        if not isinstance(row, dict) or (
                row.get("workspace"), row.get("environment"), row.get("secretPath"),
                row.get("secretKey"), row.get("type"), row.get("secretValueHidden")) != (
                self.project.infisical_project, scope, self.project.infisical_path,
                variable.name, "shared", False):
            raise ProviderError("Infisical secret identity or visibility mismatch")
        value = row.get("secretValue")
        if not isinstance(value, str) or not value or len(value) > 65536 or "${" in value or value == "<hidden-by-infisical>":
            raise ProviderError("Infisical value missing or unresolved reference")
        validate_runtime_value(variable, value)
        return value
