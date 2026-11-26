"""Shared data models for cred-spray."""

from dataclasses import dataclass
from enum import Enum


class ResultStatus(str, Enum):
    SUCCESS = "SUCCESS"
    FAILURE = "FAILURE"
    ERROR = "ERROR"
    TIMEOUT = "TIMEOUT"
    SKIPPED = "SKIPPED"
    LOCKED = "LOCKED"
    OPEN = "OPEN"


@dataclass(frozen=True, slots=True)
class Target:
    host: str
    port: int | None = None
    service: str | None = None
    nmap_service: str | None = None
    nmap_product: str | None = None
    nmap_version: str | None = None

    def __str__(self) -> str:
        host = f"[{self.host}]" if ":" in self.host and not self.host.startswith("[") else self.host
        return f"{host}:{self.port}" if self.port is not None else host

    @property
    def version_string(self) -> str:
        return " ".join(part for part in (self.nmap_product, self.nmap_version) if part)


@dataclass(frozen=True, slots=True)
class Credential:
    username: str
    password: str
    nthash: str = ""

    def __post_init__(self) -> None:
        if self.password and self.nthash:
            raise ValueError("a credential cannot contain both a password and an NT hash")

    def __str__(self) -> str:
        return f"{self.username}::{self.nthash}" if self.nthash else f"{self.username}:{self.password}"

    @property
    def is_hash(self) -> bool:
        return bool(self.nthash)

    @property
    def secret(self) -> str:
        return self.nthash or self.password

    @property
    def kind(self) -> str:
        return "nthash" if self.nthash else "password"


@dataclass(slots=True)
class SprayResult:
    target: Target
    credential: Credential
    service: str
    status: ResultStatus = ResultStatus.FAILURE
    message: str = ""
    proof: str = ""
    verification_error: str = ""
    attempted: bool = True
