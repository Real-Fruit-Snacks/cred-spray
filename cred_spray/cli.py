"""Command-line interface for cred-spray."""

from dataclasses import replace

import click

from cred_spray import __version__
from cred_spray.core.engine import SprayEngine
from cred_spray.core.input_parser import (
    format_cache_age,
    load_scan_cache,
    parse_credentials,
    parse_nmap_xml,
    parse_target,
    parse_targets_file,
    run_nmap_scan,
    save_scan_cache,
)
from cred_spray.core.models import ResultStatus, Target
from cred_spray.core.output import (
    print_banner,
    print_dry_run,
    print_results_table,
    print_scan_results,
    write_json_output,
    write_plan_json,
)
from cred_spray.core.planner import build_endpoints, deduplicate_targets
from cred_spray.core.theme import create_console
from cred_spray.modules import ModuleRegistry

console = create_console()
NXC_MAP = {
    "smb": "nxc_smb",
    "winrm": "nxc_winrm",
    "evil-winrm": "nxc_winrm",
    "ssh": "nxc_ssh",
    "ldap": "nxc_ldap",
    "mssql": "nxc_mssql",
    "ftp": "nxc_ftp",
    "rdp": "nxc_rdp",
    "wmi": "nxc_wmi",
    "vnc": "nxc_vnc",
}


def _list_modules(ctx: click.Context, _param: click.Parameter, value: bool) -> None:
    if not value or ctx.resilient_parsing:
        return
    modules = ModuleRegistry.get_all()
    for name, module in sorted(modules.items()):
        click.echo(f"{name}\t{module.default_port}")
    skipped = ModuleRegistry.skipped_modules()
    if skipped:
        click.echo(f"unavailable: {', '.join(skipped)}", err=True)
    ctx.exit()


def _parse_ports(overrides: tuple[str, ...], modules: dict) -> dict[str, int]:
    parsed: dict[str, int] = {}
    for override in overrides:
        service, separator, raw_port = override.partition("=")
        service = service.strip().lower()
        if not separator or service not in modules:
            raise click.BadParameter(f"unknown service in --port {override!r}", param_hint="--port")
        try:
            port = int(raw_port)
        except ValueError as exc:
            raise click.BadParameter(f"invalid port in {override!r}", param_hint="--port") from exc
        if not 1 <= port <= 65535:
            raise click.BadParameter("port must be between 1 and 65535", param_hint="--port")
        parsed[service] = port
    return parsed


def _select_modules(
    targets: list[Target],
    all_modules: dict,
    services: str | None,
    use_nxc: bool,
) -> tuple[list[Target], dict]:
    if services:
        requested = [item.strip().lower() for item in services.split(",") if item.strip()]
        if requested == ["all"]:
            requested = [name for name in all_modules if not name.startswith("nxc_") and name != "evil-winrm"]
        unknown = sorted(set(requested) - set(all_modules))
        if unknown:
            raise click.BadParameter(f"unknown service(s): {', '.join(unknown)}", param_hint="--services")
        selected = {name: all_modules[name] for name in requested}
    else:
        detected = {target.service for target in targets if target.service}
        if detected:
            selected = {name: all_modules[name] for name in detected if name in all_modules}
        else:
            selected = {
                name: module
                for name, module in all_modules.items()
                if not name.startswith("nxc_") and name != "evil-winrm"
            }
    if use_nxc:
        nxc_selected = {}
        for name, module in selected.items():
            backend_name = NXC_MAP.get(name)
            if backend_name:
                backend = all_modules.get(backend_name)
                if backend is None:
                    raise click.ClickException(f"NetExec backend for {name} is unavailable")
                nxc_selected[backend_name] = backend
            else:
                nxc_selected[name] = module
        selected = nxc_selected
        targets = [
            replace(target, service=NXC_MAP.get(target.service, target.service))
            if target.service in NXC_MAP and NXC_MAP[target.service] in selected
            else target
            for target in targets
        ]
    return targets, selected


def _discover_domains(targets: list[Target], timeout: float) -> dict[str, str]:
    from cred_spray.modules.nxc_base import discover_domain

    domains: dict[str, str] = {}
    smb_services = {"smb", "ldap", "nxc_smb", "nxc_ldap"}
    hosts = list(dict.fromkeys(target.host for target in targets if target.service in smb_services))
    for host in hosts:
        try:
            discovered = discover_domain(host, timeout=timeout)
        except Exception as exc:
            console.print(f"[!] Domain discovery failed for {host}: {exc}", style="warn")
            continue
        if discovered:
            domains[host] = discovered
            console.print(f"[i] {host} domain: {discovered}", style="info")
    return domains


@click.command(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__, prog_name="cred-spray")
@click.option(
    "--list-modules",
    is_flag=True,
    is_eager=True,
    expose_value=False,
    callback=_list_modules,
    help="List available service modules and exit.",
)
@click.option(
    "-t",
    "--target",
    "target_str",
    multiple=True,
    help="Target host, host:port[:service], or [IPv6]:port[:service]. CIDR requires live scanning.",
)
@click.option("-T", "--targets-file", help="UTF-8 file with one target per line.")
@click.option("-n", "--nmap", "nmap_xml", help="Read Nmap XML locally; no replacement scan is run.")
@click.option("--no-scan", is_flag=True, help="Disable live Nmap discovery.")
@click.option("--rescan", is_flag=True, help="Ignore cached Nmap results.")
@click.option(
    "--cache-ttl",
    type=click.FloatRange(min=0),
    default=0,
    show_default=True,
    help="Maximum Nmap cache age in seconds; 0 keeps cache until --rescan.",
)
@click.option(
    "--scan-timeout",
    type=click.FloatRange(min=1),
    default=300,
    show_default=True,
    help="Whole Nmap scan timeout in seconds.",
)
@click.option("-u", "--user", help="Single username.")
@click.option("-p", "--pass", "password", help="Single password, or NT hash prefixed with ':'.")
@click.option("-U", "--userfile", help="Username wordlist.")
@click.option("-P", "--passfile", help="Password/NT-hash wordlist; whitespace is preserved.")
@click.option("-C", "--creds", "credsfile", help="Credential pairs: user:pass or user::nthash per line.")
@click.option("-s", "--services", help="Comma-separated services, or 'all'.")
@click.option("--nxc", is_flag=True, help="Use NetExec backends for supported protocols.")
@click.option(
    "-w",
    "--threads",
    type=click.IntRange(1, 256),
    default=10,
    show_default=True,
    help="Concurrent endpoints; credentials stay sequential per endpoint.",
)
@click.option(
    "--timeout",
    type=click.FloatRange(min=0.1),
    default=5,
    show_default=True,
    help="Per-operation timeout in seconds; library behavior varies.",
)
@click.option(
    "--delay",
    type=click.FloatRange(min=0),
    default=0,
    show_default=True,
    help="Delay between attempts on the same endpoint.",
)
@click.option(
    "--fail-limit",
    type=click.IntRange(min=0),
    default=0,
    show_default=True,
    help="Stop after N rejected credentials; 0 disables. In-flight attempts may finish.",
)
@click.option(
    "--max-attempts",
    type=click.IntRange(min=1),
    default=None,
    help="Refuse a plan larger than this many authentication attempts.",
)
@click.option(
    "--stop-on-success", is_flag=True, help="Skip remaining credentials on an endpoint after a hit."
)
@click.option(
    "--endpoint-skip-after",
    type=click.IntRange(1, 100),
    default=3,
    show_default=True,
    help="Skip an endpoint after this many consecutive timeouts.",
)
@click.option("-d", "--domain", help="Domain for SMB, LDAP, Kerberos, WinRM, and related modules.")
@click.option("--no-auto-domain", is_flag=True, help="Disable NetExec SMB domain discovery.")
@click.option("--port", "port_overrides", multiple=True, help="Service port override, for example ssh=2222.")
@click.option("--url-path", default="/", show_default=True, help="HTTP request path.")
@click.option(
    "--http-scheme", type=click.Choice(["auto", "http", "https"]), default="auto", show_default=True
)
@click.option("--http-form-data", help="POST template with ^USER^ and ^PASS^ placeholders.")
@click.option("--success-string", help="Required response text indicating form-login success.")
@click.option("--failure-string", help="Optional response text indicating form-login failure.")
@click.option("--oracle-sid", default="ORCL", show_default=True, help="Oracle SID or service name.")
@click.option("--snmpv3", is_flag=True, help="Use SNMPv3 authNoPriv instead of v2c community strings.")
@click.option("--ssh-known-hosts", help="OpenSSH known_hosts file; otherwise SSH host keys are not verified.")
@click.option("--insecure", is_flag=True, help="Disable supported TLS certificate checks for lab targets.")
@click.option("--ca-bundle", help="CA bundle for supported HTTPS modules.")
@click.option("--verify", is_flag=True, help="Run read-only proof checks after successful authentication.")
@click.option("--commands", is_flag=True, help="Show connect commands for valid credentials.")
@click.option("--show-all", is_flag=True, help="Show every result, or every dry-run row.")
@click.option(
    "--mask-creds", is_flag=True, help="Redact passwords and NT hashes in terminal and JSON output."
)
@click.option("--debug", is_flag=True, help="Print per-attempt diagnostics with secrets always redacted.")
@click.option(
    "--dry-run", is_flag=True, help="Print the plan without scanning, discovery, or network connections."
)
@click.option("-o", "--output", "output_file", help="Write schema-versioned JSON atomically.")
@click.option("--fail-on-error", is_flag=True, help="Exit 1 if results contain ERROR, TIMEOUT, or LOCKED.")
@click.option("--no-banner", is_flag=True, help="Suppress the one-line startup banner.")
def main(
    target_str,
    targets_file,
    nmap_xml,
    no_scan,
    rescan,
    cache_ttl,
    scan_timeout,
    user,
    password,
    userfile,
    passfile,
    credsfile,
    services,
    nxc,
    threads,
    timeout,
    delay,
    fail_limit,
    max_attempts,
    stop_on_success,
    endpoint_skip_after,
    domain,
    no_auto_domain,
    port_overrides,
    url_path,
    http_scheme,
    http_form_data,
    success_string,
    failure_string,
    oracle_sid,
    snmpv3,
    ssh_known_hosts,
    insecure,
    ca_bundle,
    verify,
    commands,
    show_all,
    mask_creds,
    debug,
    dry_run,
    output_file,
    fail_on_error,
    no_banner,
):
    """Spray credentials across discovered services on authorized targets.

    Distinct endpoints run concurrently. Credentials are sequential per endpoint.
    This tool does not calculate domain lockout thresholds or guarantee account safety.
    """
    try:
        if not no_banner:
            print_banner(console)
        if nmap_xml and rescan:
            raise click.UsageError("--nmap reads local XML and cannot be combined with --rescan")
        if insecure and ca_bundle:
            raise click.UsageError("--insecure and --ca-bundle are mutually exclusive")
        if http_form_data and not success_string and not failure_string:
            raise click.UsageError("form login requires --success-string or --failure-string")
        if dry_run and rescan:
            raise click.UsageError("--dry-run never rescans; remove --rescan")

        targets = [parse_target(value) for value in target_str]
        if targets_file:
            targets.extend(parse_targets_file(targets_file))
        if nmap_xml:
            targets.extend(parse_nmap_xml(nmap_xml))
        if not targets:
            raise click.UsageError("no targets supplied; use -t, -T, or -n")
        credentials = parse_credentials(user, password, userfile, passfile, credsfile)
        if not credentials:
            raise click.UsageError("no credentials supplied; use -u/-p, -U/-P, or -C")

        all_modules = ModuleRegistry.get_all()
        ModuleRegistry.print_skipped(console)
        if not all_modules:
            raise click.ClickException("no service modules are available")
        ports = _parse_ports(port_overrides, all_modules)

        # Dry-run deliberately shares no code with live discovery or domain enumeration.
        if not dry_run and not no_scan and not nmap_xml:
            hosts = list(dict.fromkeys(target.host for target in targets))
            scanned = None
            if not rescan:
                cached = load_scan_cache(hosts, max_age=cache_ttl)
                if cached is not None:
                    scanned, modified, _path = cached
                    console.print(
                        f"[i] Using cached Nmap scan from {format_cache_age(modified)}", style="info"
                    )
            if scanned is None:
                console.print(f"[i] Scanning {len(hosts)} host(s) with Nmap", style="info")
                scanned, xml_data = run_nmap_scan(hosts, timeout=scan_timeout)
                save_scan_cache(hosts, xml_data)
            print_scan_results(scanned, console)
            if not scanned:
                raise click.ClickException(
                    "no supported services discovered; use --no-scan with explicit targets"
                )
            targets = scanned

        targets = deduplicate_targets(targets)
        targets, modules = _select_modules(targets, all_modules, services, nxc)
        unsupported = sorted(
            {target.service for target in targets if target.service and target.service not in modules}
        )
        if unsupported:
            console.print(f"[!] No selected module for: {', '.join(unsupported)}", style="warn")
        endpoints = build_endpoints(targets, modules, ports)
        total = len(endpoints) * len(credentials)
        if not endpoints:
            raise click.ClickException("no supported endpoints match the selected targets and services")
        if max_attempts is not None and total > max_attempts:
            raise click.ClickException(
                f"plan contains {total} attempts, above --max-attempts {max_attempts}; "
                "narrow the scope or inspect it with --dry-run"
            )

        if dry_run:
            print_dry_run(endpoints, credentials, mask_creds, show_all, console)
            if output_file:
                write_plan_json(output_file, endpoints, credentials, mask_creds)
            return

        if domain:
            host_domains = {target.host: domain for target in targets}
        elif no_auto_domain:
            host_domains = {}
        else:
            host_domains = _discover_domains(targets, timeout)

        extra_kwargs = {
            "url_path": url_path,
            "http_scheme": http_scheme,
            "http_form_data": http_form_data,
            "success_string": success_string,
            "failure_string": failure_string,
            "oracle_sid": oracle_sid,
            "snmpv3": snmpv3,
            "ssh_known_hosts": ssh_known_hosts,
            "insecure": insecure,
            "ca_bundle": ca_bundle,
        }
        engine = SprayEngine(
            threads=threads,
            timeout=timeout,
            delay=delay,
            extra_kwargs=extra_kwargs,
            port_overrides=ports,
            host_domains=host_domains,
            verify=verify,
            debug=debug,
            mask_creds=mask_creds,
            fail_limit=fail_limit,
            stop_on_success=stop_on_success,
            endpoint_skip_after=endpoint_skip_after,
            console=console,
        )
        results = engine.spray(targets, credentials, modules)
        print_results_table(
            results,
            show_all=show_all,
            elapsed=engine.elapsed,
            mask_creds=mask_creds,
            show_commands=commands,
            host_domains=host_domains,
            out=console,
        )
        if output_file:
            write_json_output(
                output_file,
                results,
                elapsed=engine.elapsed,
                mask_creds=mask_creds,
                show_commands=commands,
                host_domains=host_domains,
            )
        if fail_on_error and any(
            result.status
            in {
                ResultStatus.ERROR,
                ResultStatus.TIMEOUT,
                ResultStatus.LOCKED,
            }
            for result in results
        ):
            raise click.ClickException("run completed with connection, module, or lockout errors")
    except (ValueError, FileNotFoundError) as exc:
        raise click.UsageError(str(exc)) from exc
    except (RuntimeError, TimeoutError, OSError) as exc:
        raise click.ClickException(str(exc)) from exc


if __name__ == "__main__":
    main()
