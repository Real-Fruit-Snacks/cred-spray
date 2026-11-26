"""RFS-styled terminal output and secret-aware JSON exports."""

import ipaddress
import json
import os
import tempfile
from collections import Counter
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.text import Text

from cred_spray import __version__
from cred_spray.core.connect_commands import format_connect_commands
from cred_spray.core.engine import mask_secret
from cred_spray.core.models import Credential, ResultStatus, SprayResult, Target
from cred_spray.core.planner import PlannedEndpoint
from cred_spray.core.theme import RFS, create_console

console = create_console()
STATUS_STYLES = {
    ResultStatus.SUCCESS: "success",
    ResultStatus.FAILURE: "failure",
    ResultStatus.ERROR: "error",
    ResultStatus.TIMEOUT: "timeout",
    ResultStatus.SKIPPED: "skipped",
    ResultStatus.LOCKED: "locked",
    ResultStatus.OPEN: "open",
}
STATUS_PREFIX = {
    ResultStatus.SUCCESS: "[ok]",
    ResultStatus.FAILURE: "[x]",
    ResultStatus.ERROR: "[x]",
    ResultStatus.TIMEOUT: "[!]",
    ResultStatus.SKIPPED: "[i]",
    ResultStatus.LOCKED: "[x]",
    ResultStatus.OPEN: "[i]",
}


def _secret(credential: Credential, masked: bool) -> str:
    return mask_secret(credential.secret) if masked else credential.secret


def _credential_json(credential: Credential, masked: bool) -> dict:
    secret = _secret(credential, masked)
    return {
        "username": credential.username,
        "secret_type": credential.kind,
        "password": secret if credential.kind == "password" else None,
        "nthash": secret if credential.kind == "nthash" else None,
    }


def _write_json(filepath: str, payload: dict) -> None:
    path = Path(filepath)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            delete=False,
        ) as handle:
            temporary = Path(handle.name)
            json.dump(payload, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
        try:
            temporary.chmod(0o600)
        except OSError:
            pass
        os.replace(temporary, path)
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()


def print_banner(out: Console = console) -> None:
    out.print(Text(f"[i] cred-spray {__version__} — authorized credential testing only", style="info"))


def print_scan_results(targets: list[Target], out: Console = console) -> None:
    if not targets:
        out.print(Text("[!] No supported open services discovered", style="warn"))
        return
    table = Table(title="Discovered services", header_style="table.header", border_style=RFS["line"])
    for column in ("Host", "Port", "Service", "Version"):
        table.add_column(column)

    def sort_key(target: Target):
        try:
            return (0, int(ipaddress.ip_address(target.host)), target.port or 0)
        except ValueError:
            return (1, target.host, target.port or 0)

    for target in sorted(targets, key=sort_key):
        table.add_row(
            Text(target.host),
            str(target.port),
            Text(target.service or "unknown"),
            Text(target.version_string),
            style="table.target",
        )
    out.print(table)
    out.print(
        Text(
            f"[i] {len(targets)} service endpoint(s) on {len({target.host for target in targets})} host(s)",
            style="info",
        )
    )


def print_dry_run(
    endpoints: list[PlannedEndpoint],
    credentials: list[Credential],
    mask_creds: bool = False,
    show_all: bool = False,
    out: Console = console,
) -> None:
    total = len(endpoints) * len(credentials)
    out.print(Text("[i] DRY RUN — no network connections will be made", style="info"))
    table = Table(title="Planned attempts", header_style="table.header", border_style=RFS["line"])
    for column in ("#", "Service", "Target", "Username", "Type", "Secret"):
        table.add_column(column)
    limit = total if show_all else min(total, 50)
    index = 0
    for endpoint in endpoints:
        for credential in credentials:
            if index >= limit:
                break
            index += 1
            table.add_row(
                str(index),
                endpoint.service,
                str(endpoint.target),
                Text(credential.username),
                credential.kind,
                Text(_secret(credential, mask_creds)),
            )
        if index >= limit:
            break
    if total:
        out.print(table)
    if limit < total:
        out.print(
            Text(
                f"[i] Showing {limit} of {total} planned attempts; use --show-all to print every row",
                style="info",
            )
        )
    out.print(
        Text(
            f"[i] {len(endpoints)} endpoint(s), {len(credentials)} credential(s), {total} attempt(s)",
            style="info",
        )
    )


def write_plan_json(
    filepath: str,
    endpoints: list[PlannedEndpoint],
    credentials: list[Credential],
    mask_creds: bool = False,
) -> None:
    payload = {
        "schema_version": 1,
        "tool": {"name": "cred-spray", "version": __version__},
        "dry_run": True,
        "planned_attempts": len(endpoints) * len(credentials),
        "endpoints": [
            {"service": endpoint.service, "host": endpoint.target.host, "port": endpoint.target.port}
            for endpoint in endpoints
        ],
        "credentials": [_credential_json(credential, mask_creds) for credential in credentials],
    }
    _write_json(filepath, payload)
    console.print(Text(f"[ok] Dry-run plan written to {filepath}", style="success"))


def print_summary(results: list[SprayResult], elapsed: float | None = None, out: Console = console) -> None:
    counts = Counter(result.status for result in results)
    out.print(Text("Summary", style="heading"))
    for status in ResultStatus:
        out.print(
            Text(
                f"{STATUS_PREFIX[status]} {status.value}: {counts.get(status, 0)}",
                style=STATUS_STYLES[status],
            )
        )
    attempted = sum(result.attempted for result in results)
    out.print(
        Text(
            f"[i] Total: {len(results)} planned; {attempted} attempted; {len(results) - attempted} skipped",
            style="info",
        )
    )
    if elapsed is not None:
        minutes, seconds = divmod(elapsed, 60)
        duration = f"{int(minutes)}m {seconds:.1f}s" if minutes else f"{seconds:.1f}s"
        out.print(Text(f"[i] Elapsed: {duration}", style="info"))
    seen = set()
    for result in results:
        if result.status not in (ResultStatus.ERROR, ResultStatus.LOCKED) or not result.message:
            continue
        key = (result.service, result.target, result.message)
        if key in seen:
            continue
        seen.add(key)
        out.print(Text(f"[x] {result.service}://{result.target} — {result.message}", style="error"))


def print_valid_creds(
    results: list[SprayResult],
    mask_creds: bool = False,
    show_commands: bool = False,
    host_domains: dict[str, str] | None = None,
    out: Console = console,
) -> None:
    hits = sorted(
        (result for result in results if result.status == ResultStatus.SUCCESS),
        key=lambda result: (
            result.target.host,
            result.credential.username,
            result.credential.secret,
            result.service,
        ),
    )
    if not hits:
        return
    has_proof = any(result.proof or result.verification_error for result in hits)
    table = Table(title="Valid credentials", header_style="table.header", border_style=RFS["line"])
    for column in ("Service", "Target", "Username", "Type", "Secret"):
        table.add_column(column)
    if has_proof:
        table.add_column("Proof / verification")
    for result in hits:
        row = [
            result.service,
            str(result.target),
            Text(result.credential.username),
            result.credential.kind,
            Text(_secret(result.credential, mask_creds)),
        ]
        if has_proof:
            detail = result.proof or f"verification failed: {result.verification_error}"
            row.append(Text(detail))
        table.add_row(*row)
    out.print(table)
    unique = {(result.target.host, result.credential) for result in hits}
    out.print(
        Text(
            f"[ok] {len(unique)} unique host/credential pair(s) across {len(hits)} service result(s)",
            style="success",
        )
    )
    if show_commands:
        if mask_creds:
            out.print(Text("[i] Connect commands are suppressed while credentials are masked", style="info"))
        else:
            _print_connect_commands(hits, host_domains or {}, out)


def _print_connect_commands(hits: list[SprayResult], host_domains: dict[str, str], out: Console) -> None:
    out.print(Text("Connect commands", style="heading"))
    groups: dict[tuple[str, Credential], list[SprayResult]] = {}
    for result in hits:
        groups.setdefault((result.target.host, result.credential), []).append(result)
    for (host, credential), group in groups.items():
        commands = []
        for result in group:
            for command in format_connect_commands(result, domain=host_domains.get(host, "")):
                if command not in commands:
                    commands.append(command)
        if commands:
            out.print(Text(f"{credential.username}@{host}", style="dim"))
            for command in commands:
                out.print(Text(command, style="cmd"))


def print_results_table(
    results: list[SprayResult],
    show_all: bool = False,
    elapsed: float | None = None,
    mask_creds: bool = False,
    show_commands: bool = False,
    host_domains: dict[str, str] | None = None,
    out: Console = console,
) -> None:
    if show_all and results:
        table = Table(title="All results", header_style="table.header", border_style=RFS["line"])
        for column in ("Service", "Target", "Username", "Type", "Secret", "Status", "Message"):
            table.add_column(column)
        ordered = sorted(
            results, key=lambda result: (result.target.host, result.service, result.credential.username)
        )
        for result in ordered:
            table.add_row(
                result.service,
                str(result.target),
                Text(result.credential.username),
                result.credential.kind,
                Text(_secret(result.credential, mask_creds)),
                Text(result.status.value, style=STATUS_STYLES[result.status]),
                Text(result.message),
            )
        out.print(table)
    print_summary(results, elapsed, out)
    print_valid_creds(results, mask_creds, show_commands, host_domains, out)


def write_json_output(
    filepath: str,
    results: list[SprayResult],
    elapsed: float | None = None,
    mask_creds: bool = False,
    show_commands: bool = False,
    host_domains: dict[str, str] | None = None,
) -> None:
    counts = Counter(result.status.value for result in results)

    def record(result: SprayResult) -> dict:
        entry = {
            "service": result.service,
            "host": result.target.host,
            "port": result.target.port,
            **_credential_json(result.credential, mask_creds),
            "status": result.status.value,
            "message": result.message,
            "attempted": result.attempted,
            "proof": result.proof or None,
            "verification_error": result.verification_error or None,
        }
        if show_commands and not mask_creds and result.status == ResultStatus.SUCCESS:
            entry["connect_commands"] = format_connect_commands(
                result,
                domain=(host_domains or {}).get(result.target.host, ""),
            )
        return entry

    payload = {
        "schema_version": 1,
        "tool": {"name": "cred-spray", "version": __version__},
        "dry_run": False,
        "summary": {
            "total": len(results),
            "attempted": sum(result.attempted for result in results),
            "skipped": sum(not result.attempted for result in results),
            "counts": {status.value: counts.get(status.value, 0) for status in ResultStatus},
            "elapsed_seconds": round(elapsed, 2) if elapsed is not None else None,
        },
        "valid_credentials": [record(result) for result in results if result.status == ResultStatus.SUCCESS],
        "all_results": [record(result) for result in results],
    }
    _write_json(filepath, payload)
    console.print(Text(f"[ok] Results written to {filepath}", style="success"))
