# Security policy

## Supported versions

Only the latest cred-spray release receives security fixes.

## Reporting a vulnerability

Do not open a public issue for an undisclosed vulnerability. Use a [private GitHub Security Advisory](https://github.com/Real-Fruit-Snacks/cred-spray/security/advisories/new) and include:

- Affected version and operating system
- Reproduction steps using a lab or non-sensitive fixtures
- Impact and any suggested remediation
- A safe way to contact you

Remove real credentials, NT hashes, session tokens, customer hostnames, and sensitive report data from every report. Do not run a proof of concept against systems without explicit written permission.

## Security-sensitive behavior

cred-spray intentionally performs authentication attempts and can invoke Nmap, NetExec, FreeRDP, ipmitool, and evil-winrm. That behavior is not itself a vulnerability. Reports should instead focus on defects such as scope bypass, credential disclosure beyond documented output, unsafe file handling, or a mismatch between documented and actual network isolation.

Dry-run is designed not to scan, discover domains, authenticate, or open network connections. Findings that demonstrate network activity in this mode are security-relevant.

By default, valid credentials and supplied secrets can appear in terminal and JSON output. Use `--mask-creds` to redact passwords and NT hashes. Reports and Nmap cache files can still contain sensitive usernames, hosts, service metadata, and engagement details even when credentials are masked. Protect them appropriately.

SSH host keys are not verified without `--ssh-known-hosts`. FreeRDP authentication-only checks ignore certificate validation. `--insecure` deliberately disables supported TLS certificate checks and should be limited to lab targets.

## Responsible use

This project is for authorized penetration testing, security research, and education. Users are responsible for authorization, scope, attempt frequency, account-lockout risk, and handling of obtained credentials. Failure budgets and timeout controls are not safety guarantees.
