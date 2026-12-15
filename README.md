# cred-spray

Bounded, protocol-aware credential spraying

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/cover-dark.svg">
  <img src="docs/assets/cover-light.svg" alt="Cred Spray. A glassy drop holds a mountain sunrise above rings of blue and amber water." width="100%">
</picture>

```bash
git clone https://github.com/Real-Fruit-Snacks/cred-spray.git
cd cred-spray
pipx install .

# Inspect a bounded plan without network connections
cred-spray -t dc01.lab:445:smb -u alice -p 'LabPassword123' --no-scan --dry-run --mask-creds
```

- **Targets & credentials -> structured outcomes:** Accepts explicit `host:port:service` endpoints, target files, or local Nmap XML with passwords or `:nthash` records; writes terminal tables and schema-versioned atomic JSON.
- **Bounded execution:** Runs distinct endpoints concurrently while keeping attempts sequential per endpoint, with `--dry-run` (no network), `--max-attempts`, `--delay`, `--stop-on-success`, `--endpoint-skip-after`, and `--fail-limit` (rejected-credential budget, not a lockout guarantee).
- **Explicit statuses & masking:** Keeps `SUCCESS`, `FAILURE`, `ERROR`, `TIMEOUT`, `SKIPPED`, `LOCKED`, and `OPEN` distinct; `--mask-creds` redacts passwords and NT hashes everywhere and suppresses connect commands.
- **Local-first backends:** Python 3.10+ protocol libraries provide core modules; Nmap, NetExec (`--nxc`), FreeRDP, `ipmitool`, and `evil-winrm` remain explicit system prerequisites.

## Documentation

- [Project Page](https://real-fruit-snacks.github.io/cred-spray/)
- [Usage & CLI Reference](docs/USAGE.md)
- [Protocol & Backend Matrix](docs/PROTOCOLS.md)
- [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)
- [Issues](https://github.com/Real-Fruit-Snacks/cred-spray/issues): questions and bug reports

## Reporting an issue

Keep personal details and private system names out of public reports.
Check screenshots for account details before sharing them.
Use the [security policy](SECURITY.md) for sensitive reports.

## License

[MIT](LICENSE). For authorized security testing with explicit written permission only.
