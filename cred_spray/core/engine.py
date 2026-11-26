"""Bounded credential spraying with explicit authentication outcomes."""

import sys
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from urllib.parse import quote_plus

from rich.console import Console
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.text import Text

from cred_spray.core.errors import (
    AccountLockedError,
    AuthenticationNotRequiredError,
    UnsupportedCredentialError,
    looks_like_lockout,
)
from cred_spray.core.models import Credential, ResultStatus, SprayResult, Target
from cred_spray.core.planner import PlannedEndpoint, build_endpoints
from cred_spray.core.theme import RFS, create_console
from cred_spray.modules.base import ServiceModule

SERVICE_TIMEOUT_MULTIPLIERS = {
    "rdp": 3,
    "nxc_rdp": 3,
    "evil-winrm": 2,
    "winrm": 2,
    "nxc_winrm": 2,
    "kerberos": 2,
}


def mask_secret(secret: str) -> str:
    """Redact a complete secret; partial masking still leaks information."""
    return "***" if secret else ""


def redact_text(text: str, credential: Credential) -> str:
    """Remove both raw and URL-encoded forms of a credential from diagnostics."""
    redacted = text
    for secret in (credential.password, credential.nthash):
        if secret:
            redacted = redacted.replace(secret, "***").replace(quote_plus(secret), "***")
    return redacted


class SprayEngine:
    """Run credentials sequentially per endpoint with bounded endpoint workers."""

    def __init__(
        self,
        threads: int = 10,
        timeout: float = 5.0,
        delay: float = 0.0,
        extra_kwargs: dict | None = None,
        port_overrides: dict[str, int] | None = None,
        host_domains: dict[str, str] | None = None,
        verify: bool = False,
        debug: bool = False,
        mask_creds: bool = False,
        fail_limit: int = 0,
        stop_on_success: bool = False,
        endpoint_skip_after: int = 3,
        console: Console | None = None,
    ):
        if threads < 1:
            raise ValueError("threads must be at least 1")
        if timeout <= 0 or delay < 0 or fail_limit < 0:
            raise ValueError("timeout must be positive; delay and fail limit cannot be negative")
        self.threads = threads
        self.timeout = timeout
        self.delay = delay
        self.extra_kwargs = extra_kwargs or {}
        self.port_overrides = port_overrides or {}
        self.host_domains = host_domains or {}
        self.verify = verify
        self.debug = debug
        self.mask_creds = mask_creds
        self.fail_limit = fail_limit
        self.stop_on_success = stop_on_success
        self.endpoint_skip_after = endpoint_skip_after
        self.console = console or create_console()
        self.elapsed = 0.0
        self.auth_failures = 0
        self._endpoint_timeouts: dict[tuple[str, int, str | None], int] = {}
        self._endpoint_skipped: set[tuple[str, int, str | None]] = set()
        self._locked_accounts: set[tuple[str, str]] = set()
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._stop_reason = ""

    def _skip_reason(self, target: Target, credential: Credential) -> str:
        with self._lock:
            if self._stop_reason:
                return self._stop_reason
            if (target.host, target.port, target.service) in self._endpoint_skipped:
                return "endpoint exceeded its consecutive timeout limit"
            if (target.host, credential.username.casefold()) in self._locked_accounts:
                return "account lockout or revocation was already reported on this host"
        return ""

    @staticmethod
    def _skipped(target: Target, credential: Credential, service: str, reason: str) -> SprayResult:
        return SprayResult(
            target=target,
            credential=credential,
            service=service,
            status=ResultStatus.SKIPPED,
            message=reason,
            attempted=False,
        )

    def _attempt(self, module: ServiceModule, target: Target, credential: Credential) -> SprayResult:
        result = SprayResult(target=target, credential=credential, service=module.name)
        effective_timeout = self.timeout * SERVICE_TIMEOUT_MULTIPLIERS.get(module.name, 1)
        kwargs = dict(self.extra_kwargs)
        if target.host in self.host_domains and "domain" not in kwargs:
            kwargs["domain"] = self.host_domains[target.host]
        try:
            if module.test_credential(target, credential, timeout=effective_timeout, **kwargs):
                result.status = ResultStatus.SUCCESS
                result.message = "authentication succeeded"
                if self.verify:
                    try:
                        proof = module.verify_access(target, credential, timeout=effective_timeout, **kwargs)
                        if proof:
                            result.proof = redact_text(proof.strip(), credential)
                    except Exception as exc:
                        result.verification_error = redact_text(str(exc), credential)
            else:
                result.status = ResultStatus.FAILURE
                result.message = "authentication rejected"
        except AuthenticationNotRequiredError as exc:
            result.status = ResultStatus.OPEN
            result.message = redact_text(str(exc) or "service does not require authentication", credential)
        except AccountLockedError as exc:
            result.status = ResultStatus.LOCKED
            result.message = redact_text(str(exc) or "account lockout or revocation reported", credential)
        except UnsupportedCredentialError as exc:
            result.status = ResultStatus.ERROR
            result.message = redact_text(str(exc), credential)
        except TimeoutError:
            result.status = ResultStatus.TIMEOUT
            result.message = "connection timed out"
        except ConnectionRefusedError:
            result.status = ResultStatus.ERROR
            result.message = "connection refused"
        except OSError as exc:
            detail = redact_text(str(exc), credential)
            if "timed out" in detail.lower() or "timeout" in detail.lower():
                result.status = ResultStatus.TIMEOUT
                result.message = "connection timed out"
            else:
                result.status = ResultStatus.ERROR
                result.message = detail
        except Exception as exc:
            detail = redact_text(str(exc), credential)
            if looks_like_lockout(exc):
                result.status = ResultStatus.LOCKED
                result.message = detail
            elif "timed out" in detail.lower() or "timeout" in detail.lower():
                result.status = ResultStatus.TIMEOUT
                result.message = "connection timed out"
            else:
                result.status = ResultStatus.ERROR
                result.message = detail or exc.__class__.__name__
        if self.debug:
            self._print_debug(result)
        return result

    def _record_state(self, result: SprayResult) -> None:
        endpoint = (result.target.host, result.target.port, result.target.service)
        with self._lock:
            if result.status == ResultStatus.TIMEOUT:
                self._endpoint_timeouts[endpoint] = self._endpoint_timeouts.get(endpoint, 0) + 1
                if self._endpoint_timeouts[endpoint] >= self.endpoint_skip_after:
                    self._endpoint_skipped.add(endpoint)
            elif result.status in {
                ResultStatus.SUCCESS,
                ResultStatus.FAILURE,
                ResultStatus.LOCKED,
                ResultStatus.OPEN,
            }:
                self._endpoint_timeouts[endpoint] = 0
            if result.status == ResultStatus.FAILURE:
                self.auth_failures += 1
                if self.fail_limit and self.auth_failures >= self.fail_limit and not self._stop_reason:
                    self._stop_reason = f"authentication failure budget reached ({self.fail_limit})"
                    self._stop_event.set()
            elif result.status == ResultStatus.LOCKED:
                self._locked_accounts.add((result.target.host, result.credential.username.casefold()))

    def _run_endpoint(
        self,
        planned: PlannedEndpoint,
        credentials: list[Credential],
    ) -> list[SprayResult]:
        module = planned.module()
        target = planned.target
        results: list[SprayResult] = []
        for index, credential in enumerate(credentials):
            reason = self._skip_reason(target, credential)
            if reason:
                results.append(self._skipped(target, credential, module.name, reason))
                continue
            if index and self.delay and self._stop_event.wait(self.delay):
                reason = self._skip_reason(target, credential) or "execution stopped"
                results.append(self._skipped(target, credential, module.name, reason))
                continue
            reason = self._skip_reason(target, credential)
            if reason:
                results.append(self._skipped(target, credential, module.name, reason))
                continue
            result = self._attempt(module, target, credential)
            self._record_state(result)
            results.append(result)
            if result.status == ResultStatus.SUCCESS and self.stop_on_success:
                results.extend(
                    self._skipped(
                        target, remaining, module.name, "valid credential already found for this endpoint"
                    )
                    for remaining in credentials[index + 1 :]
                )
                break
        return results

    def _print_debug(self, result: SprayResult) -> None:
        credential = result.credential
        parts = [
            f"[DEBUG] {result.status.value}",
            f"svc={result.service}",
            f"target={result.target}",
            f"user={credential.username}",
            f"{credential.kind}={mask_secret(credential.secret)}",
            f"msg={result.message}",
        ]
        if result.verification_error:
            parts.append(f"verify={result.verification_error}")
        with self._lock:
            sys.stderr.write(" | ".join(parts) + "\n")
            sys.stderr.flush()

    def _print_hit(self, result: SprayResult) -> None:
        credential = result.credential
        secret = mask_secret(credential.secret) if self.mask_creds else credential.secret
        suffix = f" | {result.proof}" if result.proof else ""
        text = Text(
            f"[ok] {result.service}://{result.target} {credential.username}:{secret}{suffix}", style="success"
        )
        self.console.print(text)

    def spray(
        self,
        targets: list[Target],
        credentials: list[Credential],
        modules: dict[str, type[ServiceModule]],
    ) -> list[SprayResult]:
        endpoints = build_endpoints(targets, modules, self.port_overrides)
        total = len(endpoints) * len(credentials)
        if not total:
            self.console.print(Text("[i] No authentication attempts to process", style="info"))
            return []

        self.console.print(
            Text(
                f"[i] {len(endpoints)} endpoint(s), {len(credentials)} credential(s), "
                f"{total} planned attempt(s), {self.threads} worker(s)",
                style="info",
            )
        )
        results: list[SprayResult] = []
        processed: set[Future] = set()
        start = time.monotonic()
        progress = Progress(
            SpinnerColumn(style=RFS["beacon_ink"]),
            TextColumn("{task.description}", style=RFS["steel_ink"]),
            BarColumn(complete_style=RFS["signal"], finished_style=RFS["signal"]),
            TextColumn("{task.percentage:>3.0f}%"),
            TextColumn("({task.completed}/{task.total})"),
            TimeElapsedColumn(),
            console=self.console,
            disable=not self.console.is_terminal or self.debug,
        )
        executor = ThreadPoolExecutor(max_workers=self.threads)
        futures: dict[Future, PlannedEndpoint] = {}
        with progress:
            task = progress.add_task("Testing credentials", total=total)
            try:
                futures = {
                    executor.submit(self._run_endpoint, endpoint, credentials): endpoint
                    for endpoint in endpoints
                }
                for future in as_completed(futures):
                    batch = future.result()
                    processed.add(future)
                    results.extend(batch)
                    for result in batch:
                        if result.status == ResultStatus.SUCCESS:
                            self._print_hit(result)
                    progress.advance(task, len(credentials))
            except KeyboardInterrupt:
                with self._lock:
                    self._stop_reason = "interrupted by user"
                    self._stop_event.set()
            finally:
                executor.shutdown(wait=True, cancel_futures=True)

            for future, endpoint in futures.items():
                if future in processed:
                    continue
                if future.cancelled():
                    batch = [
                        self._skipped(endpoint.target, credential, endpoint.service, "interrupted by user")
                        for credential in credentials
                    ]
                else:
                    batch = future.result()
                results.extend(batch)
                progress.advance(task, len(credentials))

        self.elapsed = time.monotonic() - start
        for host, port, service in sorted(self._endpoint_skipped):
            self.console.print(
                Text(
                    f"[!] {service}://{host}:{port} exceeded {self.endpoint_skip_after} consecutive timeouts; "
                    "remaining attempts were skipped",
                    style="warn",
                )
            )
        if self._stop_reason:
            self.console.print(Text(f"[!] {self._stop_reason}", style="warn"))
        return results
