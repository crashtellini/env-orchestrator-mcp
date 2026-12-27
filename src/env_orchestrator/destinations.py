"""Direct scoped GitHub/Cloudflare adapters.

Both providers expose non-atomic create-or-update APIs. Never intentionally
overwrite, and require owner opt-in to the residual external-writer race.
"""
import base64
import httpx
from .policy import NAME, Project, PolicyError
from .providers import ObservedVariable, ProviderError, validate_runtime_value, validate_bearer_token


def sealed_box(public_key, value):
    """GitHub requires a libsodium sealed box, not symmetric encryption."""
    try:
        from nacl.public import PublicKey, SealedBox
        key = base64.b64decode(public_key, validate=True)
        encrypted = SealedBox(PublicKey(key)).encrypt(value.encode("utf-8"))
        return base64.b64encode(encrypted).decode("ascii")
    except Exception:
        raise ProviderError("Unable to seal GitHub secret") from None


class ScopedDestination:
    destination = ""

    def __init__(self, project, vault, environment, token, *, base_url, transport=None, headers=None):
        validate_bearer_token(token)
        self.project, self.vault, self.environment = project, vault, environment
        self.scope_name = project.scope(self.destination, environment)
        self.client = httpx.Client(base_url=base_url, timeout=20, trust_env=False,
            follow_redirects=False, headers={"Authorization": f"Bearer {token}", **(headers or {})}, transport=transport)

    def close(self):
        self.client.close()

    def request(self, method, path, *, expected=(200,), params=None, payload=None):
        try:
            response = self.client.request(method, path, params=params, json=payload)
            if response.status_code not in expected:
                raise ProviderError(f"{self.destination} request unsuccessful; body withheld")
            return response
        except httpx.HTTPError:
            raise ProviderError(f"{self.destination} request failed; body withheld") from None

    def data(self, response):
        try:
            obj = response.json()
            if not isinstance(obj, dict):
                raise ValueError()
            return obj
        except (ValueError, TypeError):
            raise ProviderError("Invalid provider metadata") from None

    def previous_claim(self, name):
        return self.vault.operation(self.ledger_scope, "create:" + name)

    def create(self, variable, environment, value):
        self.project.assert_write(environment)
        if (environment != self.environment or variable not in
                self.project.for_environment(environment, self.destination)):
            raise ProviderError("Variable outside approved destination")
        validate_runtime_value(variable, value)
        if any(r.name == variable.name for r in self.list()):
            raise ProviderError("Existing binding must not be overwritten")
        op = "create:" + variable.name
        if not self.vault.claim(self.ledger_scope, op, self.project.slug):
            raise ProviderError("Previous write claim; owner review required")
        try:
            if any(r.name == variable.name for r in self.list()):
                raise ProviderError("Existing binding detected after claim")
            self.write(variable, value)
        except BaseException:
            self.vault.finish(self.ledger_scope, op, "uncertain", project=self.project.slug)
            raise
        self.vault.finish(self.ledger_scope, op, "created", project=self.project.slug)


class GitHubSecrets(ScopedDestination):
    destination = "github"

    def __init__(self, project, vault, environment, token, *, transport=None, sealer=sealed_box):
        super().__init__(project, vault, environment, token, base_url="https://api.github.com",
                         transport=transport, headers={"Accept": "application/vnd.github+json",
                         "X-GitHub-Api-Version": "2022-11-28"})
        self.sealer = sealer
        self.ledger_scope = f"github:{project.repository.lower()}:{self.scope_name.lower()}"
        self.prefix = f"/repos/{project.repository}/environments/{self.scope_name}"

    def list(self):
        meta = self.data(self.request("GET", self.prefix))
        if not isinstance(meta.get("name"), str) or meta["name"].lower() != self.scope_name.lower():
            raise ProviderError("GitHub environment identity mismatch")
        response = self.request("GET", self.prefix + "/secrets", params={"per_page": 100})
        data = self.data(response)
        rows = data.get("secrets")
        # GitHub environment secrets are limited, but reject incomplete pagination.
        if (not isinstance(rows, list) or data.get("total_count") != len(rows)
                or 'rel="next"' in response.headers.get("link", "")):
            raise ProviderError("Incomplete GitHub inventory")
        result = []
        for row in rows:
            name = row.get("name") if isinstance(row, dict) else None
            if not isinstance(name, str) or not NAME.fullmatch(name):
                raise ProviderError("Invalid GitHub inventory")
            result.append(ObservedVariable(name.upper(), frozenset({self.environment}), False))
        return tuple(result)

    def write(self, variable, value):
        data = self.data(self.request("GET", self.prefix + "/secrets/public-key"))
        if not isinstance(data.get("key"), str) or not isinstance(data.get("key_id"), str):
            raise ProviderError("Invalid GitHub signing key metadata")
        # 204 indicates an external-writer race (existing secret updated).
        # Never treat it as a successful create; record the uncertain outcome.
        self.request("PUT", self.prefix + "/secrets/" + variable.name, expected=(201,),
                     payload={"encrypted_value": self.sealer(data["key"], value), "key_id": data["key_id"]})


class CloudflareWorkers(ScopedDestination):
    destination = "cloudflare"

    def __init__(self, project, vault, environment, token, *, transport=None):
        if not project.cloudflare_account:
            raise PolicyError("Cloudflare account not enrolled")
        super().__init__(project, vault, environment, token,
                         base_url="https://api.cloudflare.com/client/v4/", transport=transport)
        self.prefix = f"accounts/{project.cloudflare_account}/workers/scripts/{self.scope_name}"
        self.ledger_scope = f"cloudflare:{project.cloudflare_account}:{self.scope_name}"

    def cf_result(self, response):
        data = self.data(response)
        if data.get("success") is not True or data.get("errors"):
            raise ProviderError("Cloudflare request unsuccessful")
        pagination = data.get("result_info")
        if pagination is not None and (not isinstance(pagination, dict) or
                pagination.get("total_pages", 1) != 1 or pagination.get("cursor")):
            raise ProviderError("Incomplete Cloudflare inventory")
        return data.get("result")

    def list(self):
        # Legacy settings endpoint is used solely to detect collisions with all
        # binding types, not just secrets. Fail closed if removed/unavailable.
        settings = self.cf_result(self.request("GET", self.prefix + "/settings"))
        bindings = settings.get("bindings") if isinstance(settings, dict) else None
        secrets = self.cf_result(self.request("GET", self.prefix + "/secrets"))
        if not isinstance(bindings, list) or not isinstance(secrets, list):
            raise ProviderError("Invalid Cloudflare binding inventory")
        result = {}
        for row in bindings + secrets:
            if not isinstance(row, dict) or not isinstance(row.get("name"), str) or not isinstance(row.get("type"), str):
                raise ProviderError("Malformed Cloudflare binding metadata")
            name = row["name"]
            scoped = row["type"] != "secret_text"
            # A nonsecret collision takes precedence over a secret row.
            result[name] = result.get(name, False) or scoped
        return tuple(ObservedVariable(name, frozenset({self.environment}), scoped)
                     for name, scoped in result.items())

    def write(self, variable, value):
        # This operation can create and release a Worker version; owner must
        # opt in with a dedicated non-production Worker.
        self.cf_result(self.request("PUT", self.prefix + "/secrets",
                                    payload={"name": variable.name, "text": value, "type": "secret_text"}))


class CloudflarePages(ScopedDestination):
    """Configure only the Pages preview environment through a narrow PATCH."""
    destination = "cloudflare_pages"

    def __init__(self, project, vault, environment, token, *, transport=None):
        if not project.pages_account or environment != "preview":
            raise PolicyError("Cloudflare Pages preview scope not enrolled")
        super().__init__(project, vault, environment, token,
                         base_url="https://api.cloudflare.com/client/v4/", transport=transport)
        self.prefix = f"accounts/{project.pages_account}/pages/projects/{self.scope_name}"
        self.ledger_scope = f"cloudflare-pages:{project.pages_account}:{self.scope_name}:preview"

    def _result(self, response):
        data = self.data(response)
        result = data.get("result")
        if data.get("success") is not True or data.get("errors") or not isinstance(result, dict):
            raise ProviderError("Pages request unsuccessful")
        if result.get("name") != self.scope_name:
            raise ProviderError("Pages project identity mismatch")
        return result

    def list(self):
        data = self._result(self.request("GET", self.prefix))
        configs = data.get("deployment_configs")
        preview = configs.get("preview") if isinstance(configs, dict) else None
        if not isinstance(preview, dict) or "env_vars" not in preview:
            raise ProviderError("Incomplete Pages preview configuration")
        variables = preview["env_vars"]
        if variables is None:
            variables = {}
        if not isinstance(variables, dict):
            raise ProviderError("Malformed Pages variable inventory")
        result = {}
        for name, entry in variables.items():
            if not NAME.fullmatch(name) or not isinstance(entry, dict):
                raise ProviderError("Malformed Pages environment variable")
            # An unknown binding type is considered ambiguous rather than absent.
            result[name] = entry.get("type") not in {"plain_text", "secret_text"}
        for binding in ("kv_namespaces", "d1_databases", "r2_buckets", "durable_object_namespaces",
                        "services", "analytics_engine_datasets", "ai_bindings", "browser",
                        "hyperdrive_bindings", "vectorize_bindings", "queue_producers",
                        "mtls_certificates", "dispatch_namespaces"):
            other = preview.get(binding)
            if other is None:
                continue
            if not isinstance(other, dict):
                raise ProviderError("Unrecognized Pages binding inventory")
            for name in other:
                result[name] = True
        return tuple(ObservedVariable(name, frozenset({"preview"}), scoped) for name, scoped in result.items())

    def write(self, variable, value):
        # Reject obvious Stripe live-mode credentials in preview. Other
        # provider credentials still require correct owner classification.
        if variable.name == "STRIPE_SECRET_KEY" and value.startswith(("sk_live_", "rk_live_")):
            raise ProviderError("Live-mode Stripe key denied in preview")
        kind = "secret_text" if variable.classification == "secret" else "plain_text"
        self._result(self.request("PATCH", self.prefix,
            payload={"deployment_configs": {"preview": {"env_vars": {
                variable.name: {"type": kind, "value": value}}}}}))


class SupabaseEdgeSecrets(ScopedDestination):
    """Missing-only custom Edge Function secrets on an isolated hosted project."""
    destination = "supabase_edge"

    def __init__(self, project, vault, environment, token, *, transport=None):
        super().__init__(project, vault, environment, token, base_url="https://api.supabase.com",
                         transport=transport)
        self.prefix = f"/v1/projects/{self.scope_name}/secrets"
        self.ledger_scope = f"supabase-edge:{self.scope_name}"

    def list(self):
        response = self.request("GET", self.prefix)
        try:
            rows = response.json()
        except ValueError:
            raise ProviderError("Invalid Supabase secret inventory") from None
        if not isinstance(rows, list) or 'rel="next"' in response.headers.get("link", ""):
            raise ProviderError("Incomplete Supabase secret inventory")
        result = {}
        for row in rows:
            name = row.get("name") if isinstance(row, dict) else None
            if not isinstance(name, str) or not NAME.fullmatch(name) or name in result:
                raise ProviderError("Invalid Supabase secret metadata")
            # The API may include a value or digest. Discard it unconditionally.
            result[name] = ObservedVariable(name, frozenset({self.environment}), False)
        return tuple(result.values())

    def write(self, variable, value):
        if variable.name.upper().startswith("SUPABASE_") or variable.classification != "secret":
            raise ProviderError("Reserved or nonsecret Supabase variable")
        self.request("POST", self.prefix, expected=(201,), payload=[{"name": variable.name, "value": value}])
