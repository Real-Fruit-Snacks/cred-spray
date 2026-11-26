# Protocols and backends

Run `cred-spray --list-modules` for the modules available in the current environment. Missing optional imports and unusable driver backends are reported rather than hidden. Default ports below do not prevent explicit target ports or `--port SERVICE=PORT` overrides.

“Password” and “NT hash” describe implemented input handling, not a guarantee of compatibility with every service configuration or version.

## Python-library modules

| Service | Default port | Implementation | Password | NT hash | Notes |
|---|---:|---|:---:|:---:|---|
| SMB | 445 | Impacket | Yes | Yes | Alternate port 139 |
| MSSQL | 1433 | Impacket TDS | Yes | Yes | Windows/domain authentication behavior depends on server configuration |
| LDAP | 389 | ldap3 | Yes | Yes | Supports TLS options and common global-catalog ports |
| Kerberos | 88 | Impacket | Yes | Yes | Domain/realm behavior depends on target configuration |
| SSH | 22 | Paramiko | Yes | No | Host keys require `--ssh-known-hosts` for verification |
| WinRM | 5985 | pywinrm NTLM | Yes | No | Hash attempts return an actionable error; use NetExec or evil-winrm |
| FTP | 21 | `ftplib` | Yes | No | Explicit service/port selection supported |
| Telnet | 23 | `telnetlib` on supported Python versions | Yes | No | Prompt handling is heuristic |
| SMTP | 587 | `smtplib` | Yes | No | Supports ports 25, 465, and 2525 |
| IMAP | 143 | `imaplib` | Yes | No | Supports implicit TLS on port 993 |
| POP3 | 110 | `poplib` | Yes | No | Supports implicit TLS on port 995 |
| HTTP | 80 | Requests | Yes | No | Basic authentication and explicit form criteria; alternate HTTP(S) ports supported |
| MySQL | 3306 | PyMySQL | Yes | No | |
| PostgreSQL | 5432 | psycopg2 | Yes | No | |
| Oracle | 1521 | python-oracledb | Yes | No | `--oracle-sid` selects the SID/service name |
| Redis | 6379 | redis-py | Yes | No | Unauthenticated command access returns `OPEN` |
| MongoDB | 27017 | PyMongo | Yes | No | Unauthenticated command access returns `OPEN` |
| CouchDB | 5984 | Requests | Yes | No | Unauthenticated database listing returns `OPEN` |
| Elasticsearch | 9200 | Requests | Yes | No | Unauthenticated cluster access returns `OPEN` |
| Memcached | 11211 | Binary SASL PLAIN exchange | Yes | No | Does not depend on unavailable pymemcache SASL helpers; open stats return `OPEN` |
| MQTT | 1883 | paho-mqtt | Yes | No | Anonymous broker access returns `OPEN`; port 8883 supported |
| SNMP | 161 | pysnmp | Yes | No | v2c community strings; `--snmpv3` selects authNoPriv |
| VNC | 5900 | RFB handshake with PyCryptodome DES | Yes | No | Exact handshake reads; no-authentication offers return `OPEN` |
| Cassandra | 9042 | cassandra-driver | Platform-dependent | No | Unavailable in the tested Windows Python 3.12 environment; see below |

Python's standard-library Telnet API is removed in Python 3.13. The project metadata allows newer Python versions, but protocol availability still depends on the runtime and imported dependencies; check `--list-modules` rather than assuming uniform support.

## External-tool modules

| Service | Default port | Backend | Password | NT hash | Prerequisite |
|---|---:|---|:---:|:---:|---|
| RDP | 3389 | FreeRDP `+auth-only`, with NetExec fallback | Yes | Yes | `xfreerdp3`, `xfreerdp`, or `nxc` on `PATH` |
| IPMI | 623 | `ipmitool -I lanplus` | Yes | No | `ipmitool` on `PATH` |
| WMI | 135 | NetExec | Yes | Yes | `nxc` on `PATH` |
| evil-winrm | 5985 | evil-winrm | Yes | Yes | `evil-winrm` on `PATH`; selected explicitly |

FreeRDP authentication checks use `/cert:ignore`. RDP returns the backend name as proof when `--verify` is requested; it does not claim an interactive desktop was opened.

## NetExec selection

`--nxc` swaps supported implementations to NetExec while leaving other selected modules on their existing backends:

- FTP
- LDAP
- MSSQL
- RDP
- SMB
- SSH
- VNC
- WinRM
- WMI

NetExec must be installed separately and available as `nxc`. Module records use internal names such as `nxc_smb` in output so the selected backend remains visible. NetExec stdout classification is not a substitute for live compatibility testing.

Automatic domain discovery also uses NetExec SMB unless `-d DOMAIN` or `--no-auto-domain` is supplied. Dry-run never invokes it.

## Unauthenticated services

CouchDB, Elasticsearch, HTTP, Memcached, MongoDB, MQTT, Redis, VNC, and Cassandra can distinguish resource access without credentials where implemented. This returns `OPEN`, not `SUCCESS`. `OPEN` does not prove that the supplied credential is valid and does not increment the authentication-failure budget.

## Cassandra platform limitation

The tested Windows Python 3.12 environment can install `cassandra-driver`, but neither libev nor Python's removed `asyncore` module provides a usable event loop. Registry discovery reports `cassandra_mod` unavailable instead of crashing. This is a platform/backend limitation, not a claim that Cassandra is unsupported everywhere. A different platform requires its own runtime and service integration tests.

## Verification boundary

The suite uses mocked backends and local fixtures, including local HTTP behavior. No live credential spray, domain controller, or representative service fleet was tested. Protocol presence in this matrix means an implementation and regression tests exist; it is not a version-wide interoperability claim.
