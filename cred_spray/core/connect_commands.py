"""Shell-quoted connect commands for successful authentications."""

import shlex
from urllib.parse import quote_plus

from cred_spray.core.models import SprayResult

NXC_SERVICE_MAP = {
    "nxc_smb": "smb",
    "nxc_ssh": "ssh",
    "nxc_winrm": "evil-winrm",
    "nxc_ldap": "ldap",
    "nxc_mssql": "mssql",
    "nxc_ftp": "ftp",
    "nxc_rdp": "rdp",
    "nxc_wmi": "wmi",
    "nxc_vnc": "vnc",
}

# Values supplied to these templates are individually shell-quoted. Password
# and NT-hash variants are separate so unsupported hash commands are omitted.
CONNECT_COMMANDS = {
    "ssh": [{"cmd": "ssh {user}@{host} -p {port}"}],
    "smb": [
        {"cmd": "smbclient -L //{host} -U {domain_slash_user}%{password}"},
        {
            "cmd": "impacket-smbexec {domain_user}:{password}@{host}",
            "hash_cmd": "impacket-smbexec -hashes :{nthash} {domain_user}@{host}",
            "note": "requires local admin",
        },
        {
            "cmd": "impacket-psexec {domain_user}:{password}@{host}",
            "hash_cmd": "impacket-psexec -hashes :{nthash} {domain_user}@{host}",
            "note": "requires local admin",
        },
        {
            "cmd": "smbclient //{host}/C$ -U {domain_slash_user}%{password}",
            "note": "requires local admin",
        },
    ],
    "evil-winrm": [
        {
            "cmd": "evil-winrm -i {host} -u {user} -p {password}",
            "hash_cmd": "evil-winrm -i {host} -u {user} -H {nthash}",
        }
    ],
    "winrm": [
        {
            "cmd": "evil-winrm -i {host} -u {user} -p {password}",
            "hash_cmd": "evil-winrm -i {host} -u {user} -H {nthash}",
        }
    ],
    "rdp": [
        {
            "cmd": "xfreerdp /v:{url_host}:{port} /u:{user} /p:{password} /cert:ignore",
            "hash_cmd": "xfreerdp /v:{url_host}:{port} /u:{user} /pth:{nthash} /cert:ignore",
        }
    ],
    "mssql": [
        {
            "cmd": "impacket-mssqlclient {domain_user}:{password}@{host}",
            "hash_cmd": "impacket-mssqlclient -hashes :{nthash} {domain_user}@{host}",
        }
    ],
    "mysql": [{"cmd": "mysql -h {host} -P {port} -u {user} -p{password}"}],
    "postgres": [{"cmd": "PGPASSWORD={password} psql -h {host} -p {port} -U {user}"}],
    "ldap": [
        {
            "cmd": "ldapsearch -x -H ldap://{url_host}:{port} -D {user_upn} -w {password} -b '' -s base namingContexts"
        },
        {
            "cmd": (
                "ldapsearch -x -H ldap://{url_host}:{port} -D {user_upn} -w {password} "
                "-b {base_dn} '(objectClass=user)' sAMAccountName"
            ),
            "note": "requires domain (base DN)",
            "requires_base_dn": True,
        },
    ],
    "ftp": [{"cmd": "ftp {user}@{host} {port}"}],
    "kerberos": [
        {
            "cmd": "impacket-getTGT {domain_user}:{password} -dc-ip {host}",
            "hash_cmd": "impacket-getTGT -hashes :{nthash} {domain_user} -dc-ip {host}",
        }
    ],
    "wmi": [
        {
            "cmd": "impacket-wmiexec {domain_user}:{password}@{host}",
            "hash_cmd": "impacket-wmiexec -hashes :{nthash} {domain_user}@{host}",
            "note": "requires local admin",
        }
    ],
    "redis": [{"cmd": "redis-cli -h {host} -p {port} -a {password}"}],
    "mongodb": [{"cmd": "mongosh {mongo_uri}"}],
    "http": [{"cmd": "curl -u {user}:{password} http://{url_host}:{port}/"}],
    "elasticsearch": [{"cmd": "curl -u {user}:{password} https://{url_host}:{port}/"}],
    "couchdb": [{"cmd": "curl -u {user}:{password} http://{url_host}:{port}/_all_dbs"}],
    "oracle": [{"cmd": "sqlplus {user}/{password}@{host}:{port}/ORCL"}],
    "cassandra": [{"cmd": "cqlsh {host} {port} -u {user} -p {password}"}],
    "vnc": [{"cmd": "vncviewer {host}::{port}"}],
    "telnet": [{"cmd": "telnet {host} {port}"}],
    "mqtt": [{"cmd": "mosquitto_sub -h {host} -p {port} -u {user} -P {password} -t '#' -C 1"}],
    "snmp": [{"cmd": "snmpwalk -v2c -c {password} {host}:{port} system"}],
    "ipmi": [{"cmd": "ipmitool -I lanplus -H {host} -p {port} -U {user} -P {password} chassis status"}],
}


def format_connect_commands(result: SprayResult, domain: str = "") -> list[str]:
    """Generate copy-paste commands without allowing shell metacharacters to escape."""
    service = NXC_SERVICE_MAP.get(result.service, result.service)
    templates = CONNECT_COMMANDS.get(service)
    if not templates:
        return []
    credential = result.credential
    host = result.target.host
    url_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    user = credential.username
    if domain:
        domain_user = f"{domain}/{user}"
        domain_slash_user = f"{domain}\\{user}"
        user_upn = f"{user}@{domain}"
        base_dn = ",".join(f"DC={part}" for part in domain.split(".") if part)
    else:
        domain_user = user
        domain_slash_user = user
        user_upn = user
        base_dn = ""
    mongo_uri = (
        f"mongodb://{quote_plus(user)}:{quote_plus(credential.password)}@"
        f"{url_host}:{result.target.port or ''}/admin"
    )
    values = {
        "host": host,
        "url_host": url_host,
        "port": str(result.target.port or ""),
        "user": user,
        "password": credential.password,
        "nthash": credential.nthash,
        "domain": domain,
        "domain_user": domain_user,
        "domain_slash_user": domain_slash_user,
        "user_upn": user_upn,
        "base_dn": base_dn,
        "mongo_uri": mongo_uri,
    }
    quoted = {key: shlex.quote(value) for key, value in values.items()}
    commands = []
    for entry in templates:
        if entry.get("requires_base_dn") and not base_dn:
            continue
        template = entry.get("hash_cmd") if credential.is_hash else entry.get("cmd")
        if not template:
            continue
        command = template.format(**quoted)
        if entry.get("note"):
            command = f"{command}  # {entry['note']}"
        commands.append(command)
    return commands
