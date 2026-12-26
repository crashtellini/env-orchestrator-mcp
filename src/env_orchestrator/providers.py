"""Interfaces shared by credential sources and destination providers."""
from dataclasses import dataclass
from typing import Protocol
from .policy import Variable

class ProviderError(RuntimeError):
    """Sanitized provider failure; never include raw responses or credential values."""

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
