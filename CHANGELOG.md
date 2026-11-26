# Changelog

All notable changes to cred-spray are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-11-26

### Added

- Ground-up `cred-spray` package and CLI replacing the legacy implementation
- Explicit endpoint planning for hosts, ports, services, bracketed IPv6, target files, and local Nmap XML
- Network-isolated dry-run, maximum-attempt validation, per-endpoint sequential credentials, delays, endpoint timeout skipping, and stop-on-success
- Scan-wide rejected-credential budget with in-flight behavior documented
- Distinct `SUCCESS`, `FAILURE`, `ERROR`, `TIMEOUT`, `SKIPPED`, `LOCKED`, and `OPEN` outcomes
- Schema-versioned, atomic JSON plans and result reports with complete password/NT-hash masking
- Explicit NT-hash syntax and preservation in structured output
- Python protocol modules plus clearly identified NetExec, FreeRDP, ipmitool, and evil-winrm backends
- RFS Cyclorama Dawn terminal colors with accessible bracketed statuses
- Branded README covers, self-hosted project documentation, issue templates, and CI

### Changed

- Connection and dependency failures no longer appear as rejected credentials
- Bare `host:port` targets infer only protocols associated with that port
- A 32-character hexadecimal password is not reinterpreted as an NT hash without the `:` prefix
- Unauthenticated services report `OPEN` rather than false credential hits
- Native WinRM rejects NT hashes with instructions to select NetExec or evil-winrm
- HTTP form authentication requires explicit success or failure criteria
- Connect commands are shell-quoted and suppressed when credential masking is enabled

### Known limitations

- No live credential spray, live domain, or broad service-version compatibility test was performed
- Cassandra is unavailable in the tested Windows Python 3.12 environment because the installed driver has no usable event-loop backend
