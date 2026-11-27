# Operator guide

`cred-spray` tests supplied credentials against selected service endpoints. Use it only in a lab or on systems where you have explicit written permission. It does not read domain lockout policy, calculate a safe attempt schedule, or guarantee that accounts will remain unlocked.

## Install

Python 3.10 or newer is required. An isolated installation is recommended:

```bash
git clone https://github.com/Real-Fruit-Snacks/cred-spray.git
cd cred-spray
pipx install .
cred-spray --version
cred-spray --list-modules
```

For development, use `python -m pip install -e ".[dev]"`. Python dependencies are declared in `pyproject.toml`; `requirements.txt` mirrors the runtime set for environments that require it.

Nmap (live discovery), NetExec (`nxc`, for `--nxc`, WMI, automatic domain discovery, and RDP fallback), FreeRDP (`xfreerdp3` or `xfreerdp`, preferred RDP backend), ipmitool (IPMI), and evil-winrm (explicit `evil-winrm` module) are separate system prerequisites, not dependencies silently installed by `pipx` or pwn-shop.

## Common commands

| Command | Does |
|---|---|
| `cred-spray --list-modules` | List available modules and default ports without scanning |
| `cred-spray -t dc01.lab:445:smb -u alice -p 'LabPassword123' --no-scan --dry-run` | Inspect one explicit endpoint without network activity |
| `cred-spray -n scan.xml -C credentials.txt --max-attempts 20` | Build a bounded plan from local Nmap XML |
| `cred-spray -t 10.0.0.0/24 -C credentials.txt --fail-limit 3` | Discover services with Nmap and bound rejected credentials |
| `cred-spray -t dc01.lab -C credentials.txt --nxc` | Select NetExec backends where supported |
| `cred-spray -n scan.xml -C credentials.txt -o results.json --mask-creds` | Write schema-versioned JSON with secrets redacted |

## 1. Define targets

Target inputs can be repeated and combined:

```bash
# One explicit endpoint; no service inference or discovery is needed
cred-spray -t dc01.lab:445:smb -u alice -p 'LabPassword123' --no-scan

# A bare host:port infers only protocols associated with that port
cred-spray -t web01.lab:8080 -u admin -p 'LabPassword123' --no-scan

# Bracket IPv6 literals when adding a port or service
cred-spray -t '[2001:db8::15]:22:ssh' -u alice -p 'LabPassword123' --no-scan

# Read one target per line; blank lines and # comments are ignored
cred-spray -T targets.txt -C credentials.txt --no-scan

# Read existing Nmap XML locally; no replacement scan is run
cred-spray -n scan.xml -C credentials.txt
```

Without `--no-scan`, `--nmap`, or `--dry-run`, live discovery runs:

```bash
nmap -sT -sV --open -oX - -- TARGETS...
```

Nmap results are cached under `.cred-spray/scans/` in the current directory. Use `--rescan` to ignore cache, `--cache-ttl SECONDS` to expire old results, and `--scan-timeout SECONDS` to bound the whole Nmap process. Cache files contain target and service metadata; protect or remove them after an engagement.

A CIDR requires live scanning. For a fully offline CIDR plan, expand it into an authorized target file yourself and use explicit endpoints with `--no-scan`.

## 2. Supply credentials

```bash
# One credential
cred-spray ... -u alice -p 'LabPassword123'

# Cartesian expansion: every password against every username
cred-spray ... -U users.txt -P passwords.txt

# Explicit pairs, one per line
cred-spray ... -C credentials.txt
```

Credential-pair files use `username:password` or `username::nthash`. Only the first colon separates the username, so passwords may contain colons. Blank lines and lines whose first non-whitespace character is `#` are ignored. Username surrounding whitespace is stripped; password whitespace is preserved.

An NT hash is exactly 32 hexadecimal characters with an explicit leading colon:

```text
alice::0123456789abcdef0123456789abcdef
```

With `-p`, the same value is written as `-p ':0123456789abcdef0123456789abcdef'`. A 32-character hexadecimal password without the prefix remains a password. Protocol support varies; consult [PROTOCOLS.md](PROTOCOLS.md).

Credential options can be combined. Exact duplicate credential records are removed while preserving their first occurrence.

## 3. Inspect and bound the plan

Always inspect a new scope before authentication:

```bash
cred-spray -t dc01.lab:445:smb -t dc01.lab:389:ldap \
  -C credentials.txt --no-scan --dry-run --mask-creds --show-all
```

Dry-run does not import live discovery paths, invoke Nmap, discover domains, authenticate, or open network connections. It prints at most 50 planned rows unless `--show-all` is supplied. Add `-o plan.json` for schema-versioned JSON.

Execution controls:

| Option | Exact behavior |
|---|---|
| `-w, --threads N` | Run up to N endpoints concurrently. Credentials stay sequential within each endpoint. |
| `--timeout SECONDS` | Set the requested per-operation timeout. RDP uses 3×; WinRM, evil-winrm, and Kerberos use 2×. Backend enforcement varies. |
| `--delay SECONDS` | Wait between credentials on the same endpoint. Other endpoints continue independently. |
| `--max-attempts N` | Refuse the plan if endpoints × credentials exceeds N. |
| `--fail-limit N` | Stop new attempts after N authentication rejections. `0` disables the budget. Already running endpoints may finish their current attempt. |
| `--stop-on-success` | Skip remaining credentials on an endpoint after a successful authentication. Other endpoints continue. |
| `--endpoint-skip-after N` | Skip an endpoint after N consecutive timeouts; default `3`. |
| `-s, --services LIST` | Select a comma-separated subset or `all`. |
| `--port SERVICE=PORT` | Override a selected service port; repeat for multiple services. |

`--fail-limit` counts only results classified as `FAILURE`. Errors, timeouts, skipped attempts, `OPEN`, and `LOCKED` do not increment that counter. Recognition depends on backend responses, so the budget is not a lockout-prevention guarantee.

By default, SMB/LDAP hosts may be queried through NetExec for a domain name. Supply `-d DOMAIN` to set it explicitly or `--no-auto-domain` to disable discovery. Domain discovery is never performed during dry-run.

## 4. Select a backend

The native module set is used by default. Add `--nxc` to replace supported SMB, WinRM, SSH, LDAP, MSSQL, FTP, RDP, WMI, and VNC implementations with NetExec backends. Other selected modules remain unchanged.

```bash
cred-spray -t dc01.lab:445:smb -C credentials.txt --no-scan --nxc
```

RDP uses FreeRDP when available, then NetExec. Native WinRM uses pywinrm and rejects NT hashes with an actionable error; use `--nxc` or explicitly select `evil-winrm` for hash-based WinRM testing. These alternatives require their respective executables on `PATH`.

SSH host keys are not verified by default. Supply `--ssh-known-hosts FILE` to enforce known-host verification. `--insecure` disables supported TLS certificate checks for lab targets; `--ca-bundle FILE` supplies a CA bundle for supported HTTPS modules. The two options are mutually exclusive.

## 5. HTTP authentication

The `http` module supports Basic authentication and explicit form submission. Form mode requires `^USER^` and `^PASS^` placeholders and at least one response criterion:

```bash
cred-spray -t web01.lab:443:http -C credentials.txt --no-scan \
  --http-scheme https --url-path /login \
  --http-form-data 'username=^USER^&password=^PASS^' \
  --success-string 'Sign out' --failure-string 'Invalid credentials'
```

A success string is required in the response when supplied. A failure string can explicitly reject a response. Do not treat an arbitrary 200 response as proof of authentication. Unauthenticated resource access is reported as `OPEN`, not `SUCCESS`.

## 6. Read results

Statuses are deliberately distinct:

| Status | Meaning |
|---|---|
| `SUCCESS` | The backend accepted the credential. |
| `FAILURE` | The backend classified the credential as rejected. |
| `ERROR` | A connection, dependency, protocol, or module error occurred. |
| `TIMEOUT` | The operation exceeded a backend-recognized timeout. |
| `SKIPPED` | The attempt was not made because of a budget, previous hit, lockout classification, interruption, or endpoint timeout limit. |
| `LOCKED` | The backend reported an account lockout, disablement, or revocation pattern. |
| `OPEN` | The service or resource was accessible without authentication; this is not a valid-credential hit. |

`--show-all` prints every result rather than only summaries and hits. `--verify` requests a read-only proof check after success; unsupported modules may return no additional proof. `--commands` emits shell-quoted connect commands for successful protocols where implemented.

`--mask-creds` replaces complete passwords and NT hashes with `***` in terminal and JSON output. Debug diagnostics always mask secrets. Connect commands are suppressed when masking is enabled because they would otherwise disclose the secret.

### JSON

`-o results.json` writes JSON atomically with `schema_version: 1`. Live reports include tool metadata, summary counts, elapsed seconds, `valid_credentials`, and `all_results`. Each result records service, host, port, username, secret type, status, message, attempted state, proof, and verification error. Dry-run reports instead contain planned attempts, endpoints, and credentials.

By default, report secrets are not masked. Use `--mask-creds` for screensharing or safer handling, and protect reports containing usernames, hosts, service metadata, or valid credentials. On Unix, new temporary output and scan-cache files are set to owner-only permissions before atomic replacement; Windows files inherit destination ACLs. Existing output paths are replaced atomically.

## Exit codes and color

- `0`: the run completed, including runs with rejected credentials unless another failure condition applies
- `1`: runtime failure, or `--fail-on-error` found `ERROR`, `TIMEOUT`, or `LOCKED`
- `2`: invalid command usage or input

`NO_COLOR` (when non-empty), `TERM=dumb`, and non-TTY stdout disable ANSI color. `[i]`, `[ok]`, `[x]`, and `[!]` preserve meaning without color.

## Known limitations

- No live credential spray, live domain, proxied execution, or broad service-version compatibility test was performed for this release. Unit tests, mocks, and local fixtures cannot prove third-party protocol behavior.
- Cassandra is reported unavailable in the tested Windows Python 3.12 environment because neither libev nor the removed `asyncore` module supplies a usable driver event loop. Do not assume that installing the driver fixes platform compatibility.
- SNMP no-response behavior becomes `TIMEOUT`; it is not classified as a rejected community or USM identity.
- SSH host keys are not verified without `--ssh-known-hosts`. FreeRDP authentication-only checks use `/cert:ignore`.
- Timeouts are best-effort across libraries and subprocesses. Endpoint concurrency means a global failure budget cannot retract attempts already in flight.
- Lockout text classification is backend-dependent and may be incomplete or inaccurate. Validate behavior in a dedicated lab and follow the target domain's policy.
- Automatic domain discovery and external tools have their own network behavior and output semantics. Dry-run is the only mode that guarantees no network connections.

## Tested on

- Windows · Python `3.12` · 49 tests passed with warnings treated as errors
- Ruff lint and formatting checks passed
- Protocol tests use mocks and local fixtures; no live credential spray or domain compatibility test has been performed
- Documentation browser results are recorded after each documentation release check

## Development

```bash
python -m pip install -e ".[dev]"
python -m pytest -q -W error
python -m ruff check .
python -m ruff format --check .
python -m build
python scripts/check_docs.py
```

See [CONTRIBUTING.md](../CONTRIBUTING.md) for test fixtures, artwork verification, and pull request requirements.
