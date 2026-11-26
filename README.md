# cred-spray

Bounded, protocol-aware credential spraying for authorized security testing

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/cover-dark.svg">
  <img alt="cred-spray: targets and credentials flow through bounded execution into structured outcomes" src="docs/assets/cover-light.svg" width="100%">
</picture>

```powershell
git clone https://github.com/Real-Fruit-Snacks/cred-spray.git
cd cred-spray
pipx install .
```

`cred-spray` maps credentials to explicit service endpoints, keeps attempts sequential per endpoint, and reports authentication failures separately from connection errors, timeouts, lockouts, and unauthenticated services. Python protocol libraries provide the core implementations; selected backends use external tools.

For authorized security testing with explicit written permission only.

## What's in it

| Command | Does |
|---|---|
| `cred-spray --list-modules` | List available modules and default ports without scanning |
| `cred-spray -t dc01.lab:445:smb -u alice -p 'LabPassword123' --no-scan --dry-run` | Inspect one explicit endpoint without network activity |
| `cred-spray -n scan.xml -C credentials.txt --max-attempts 20` | Build a bounded plan from local Nmap XML |
| `cred-spray -t 10.0.0.0/24 -C credentials.txt --fail-limit 3` | Discover services with Nmap and bound rejected credentials |
| `cred-spray -t dc01.lab -C credentials.txt --nxc` | Select NetExec backends where supported |
| `cred-spray -n scan.xml -C credentials.txt -o results.json --mask-creds` | Write schema-versioned JSON with secrets redacted |

See the [operator guide](docs/USAGE.md) for target syntax, credential files, safety controls, JSON output, and exit codes. See the [protocol matrix](docs/PROTOCOLS.md) for backends and NT-hash support.

## Requirements

- Python `3.10` or newer
- Nmap for live discovery; alternatively supply explicit endpoints or local Nmap XML
- NetExec for `--nxc`, WMI, automatic domain discovery, and RDP fallback
- FreeRDP (`xfreerdp3` or `xfreerdp`) for the preferred RDP backend
- ipmitool for IPMI; evil-winrm only for the explicit `evil-winrm` module

These system tools are prerequisites, not dependencies silently installed by `pipx` or pwn-shop.

## Operator behavior

- Distinct endpoints run concurrently; credentials remain sequential on each endpoint.
- `--max-attempts` refuses oversized plans before authentication. `--dry-run` never scans, discovers domains, or opens network connections.
- `--fail-limit` counts rejected credentials, not connection errors. In-flight attempts may finish, and this is not an account-lockout prevention guarantee.
- NT hashes require an explicit `:` prefix. Native WinRM rejects NT hashes; use `--nxc` or the `evil-winrm` module where appropriate.
- `--mask-creds` redacts passwords and NT hashes in terminal and JSON output. Unmasked output intentionally contains valid credentials.
- `NO_COLOR`, `TERM=dumb`, and non-TTY stdout disable ANSI color. Bracketed status prefixes remain readable.
- Exit codes: `0` for a completed run, `1` for runtime failure or `--fail-on-error`, and `2` for invalid usage.

## Tested on

- Windows · Python `3.12` · 49 tests passed with warnings treated as errors
- Ruff lint and formatting checks passed
- Protocol tests use mocks and local fixtures; no live credential spray or domain compatibility test has been performed
- Documentation browser results are recorded after each documentation release check

## Known issues

- The Cassandra driver has no usable event-loop backend in the tested Windows Python 3.12 environment, so registry discovery reports it unavailable there. Other platforms still require integration testing.
- SSH host keys are not verified unless `--ssh-known-hosts` is supplied. RDP certificate checks are ignored by its FreeRDP authentication-only invocation.
- SNMP no-response behavior is reported as `TIMEOUT`, not as proof that a community or identity is invalid.
- Library and subprocess timeout behavior varies by backend. See [known limitations](docs/USAGE.md#known-limitations) before running against production systems.

## Development

```powershell
python -m pip install -e ".[dev]"
python -m pytest -q -W error
python -m ruff check .
python -m ruff format --check .
python -m build
python scripts/check_docs.py
```

## License

MIT
