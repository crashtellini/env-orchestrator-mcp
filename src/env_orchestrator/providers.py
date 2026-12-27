"""Interfaces shared by credential sources and destination providers."""
from dataclasses import dataclass
from typing import Protocol
from .policy import Variable

class ProviderError(RuntimeError):
    """Sanitized provider failure; never include raw responses or credential values."""

def reject_live_stripe(value):
    # A narrow defense against accidentally routing an obvious live-mode
    # Stripe credential to a non-production target. No provider secrets in errors.
    if value.startswith(("sk_live_", "rk_live_", "pk_live_")):
        raise ProviderError("Live Stripe credentials are not permitted in non-production")


def validate_runtime_value(variable, value, *, production_launch=False):
    if production_launch:
        if value.startswith(("sk_test_", "rk_test_", "pk_test_")):
            raise ProviderError("Test Stripe credentials are not permitted in production")
    else:
        reject_live_stripe(value)
    if (variable.classification == "public" and value.startswith(
            ("sk_test_", "rk_test_", "sk_live_", "rk_live_", "whsec_", "sb_secret_", "ghp_", "github_pat_", "gho_", "ghu_", "ghs_", "ghr_"))):
        raise ProviderError("Recognized private credential cannot be routed as public configuration")


@dataclass(frozen=True)
class ObservedVariable:
    name: str
    targets: frozenset[str]
    scoped: bool

class Destination(Protocol):
    def list(self) -> tuple[ObservedVariable, ...]: ...
    def create(self, variable: Variable, environment: str, value: str) -> None: ...
    def close(self) -> None: ...

class Source(Protocol):
    def resolve(self, variable: Variable, environment: str) -> str: ...
    def close(self) -> None: ...
