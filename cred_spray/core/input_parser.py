"""Local input parsing, credential expansion, and explicit network discovery."""

import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path

from cred_spray.core.models import Credential, Target

PORT_SERVICE_MAP = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    80: "http",
    88: "kerberos",
    110: "pop3",
    135: "wmi",
    139: "smb",
    143: "imap",
    161: "snmp",
    389: "ldap",
    443: "http",
    445: "smb",
    465: "smtp",
    587: "smtp",
    623: "ipmi",
    993: "imap",
    995: "pop3",
    1433: "mssql",
    1521: "oracle",
    1883: "mqtt",
    3306: "mysql",
    3389: "rdp",
    5432: "postgres",
    5900: "vnc",
    5984: "couchdb",
    5985: "winrm",
    5986: "winrm",
    6379: "redis",
    8000: "http",
    8080: "http",
    8443: "http",
    8883: "mqtt",
    8888: "http",
    9042: "cassandra",
    9200: "elasticsearch",
    11211: "memcached",
    27017: "mongodb",
}

NMAP_SERVICE_MAP = {
    "ssh": "ssh",
    "ftp": "ftp",
    "telnet": "telnet",
    "smtp": "smtp",
    "pop3": "pop3",
    "pop3s": "pop3",
    "imap": "imap",
    "imaps": "imap",
    "snmp": "snmp",
    "microsoft-ds": "smb",
    "netbios-ssn": "smb",
    "ms-sql-s": "mssql",
    "mysql": "mysql",
    "postgresql": "postgres",
    "oracle-tns": "oracle",
    "http": "http",
    "https": "http",
    "http-proxy": "http",
    "ms-wbt-server": "rdp",
    "vnc": "vnc",
    "redis": "redis",
    "mongodb": "mongodb",
    "mongod": "mongodb",
    "ldap": "ldap",
    "kerberos-sec": "kerberos",
    "kerberos": "kerberos",
    "ipmi": "ipmi",
    "winrm": "winrm",
    "wsman": "winrm",
    "msrpc": "wmi",
    "epmap": "wmi",
    "mqtt": "mqtt",
    "couchdb": "couchdb",
    "elasticsearch": "elasticsearch",
    "memcached": "memcached",
    "cassandra": "cassandra",
}

UDP_SERVICE_MAP = {"snmp": "snmp", "ipmi": "ipmi"}
_SERVICE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
_BRACKETED_RE = re.compile(r"^\[([^\]]+)\](?::([0-9]+)(?::([a-zA-Z0-9_-]+))?)?$")


def is_nthash(value: str) -> bool:
    clean = value[1:] if value.startswith(":") else value
    return bool(re.fullmatch(r"[0-9a-fA-F]{32}", clean))


def _validate_target(host: str, port: int | None, service: str | None) -> Target:
    if not host or any(char.isspace() for char in host) or host.startswith("-"):
        raise ValueError(f"invalid target host: {host!r}")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError(f"port must be between 1 and 65535: {port}")
    if service is not None:
        service = service.lower()
        if not _SERVICE_RE.fullmatch(service):
            raise ValueError(f"invalid service name: {service!r}")
    return Target(host=host, port=port, service=service)


def parse_target(target_str: str) -> Target:
    value = target_str.strip()
    bracketed = _BRACKETED_RE.fullmatch(value)
    if bracketed:
        host, raw_port, service = bracketed.groups()
        return _validate_target(host, int(raw_port) if raw_port else None, service)
    if value.startswith("[") or value.count(":") > 2:
        raise ValueError(f"invalid target {value!r}; use [IPv6]:port:service syntax")
    parts = value.split(":")
    if len(parts) == 1:
        return _validate_target(parts[0], None, None)
    if len(parts) not in (2, 3) or not parts[1].isdigit():
        raise ValueError(f"invalid target {value!r}; use host:port[:service]")
    return _validate_target(parts[0], int(parts[1]), parts[2] if len(parts) == 3 else None)


def _read_lines(filepath: str, label: str) -> list[str]:
    path = Path(filepath)
    if not path.is_file():
        raise FileNotFoundError(f"{label} not found: {filepath}")
    return path.read_text(encoding="utf-8-sig").splitlines()


def _list_values(filepath: str, label: str, strip: bool) -> list[str]:
    values = []
    for raw in _read_lines(filepath, label):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        values.append(raw.strip() if strip else raw)
    return values


def parse_targets_file(filepath: str) -> list[Target]:
    targets = []
    for line_number, raw in enumerate(_read_lines(filepath, "Targets file"), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            targets.append(parse_target(line))
        except ValueError as exc:
            raise ValueError(f"{filepath}:{line_number}: {exc}") from exc
    return targets


def _targets_from_nmap_root(root: ET.Element) -> list[Target]:
    targets: list[Target] = []
    for host in root.findall(".//host"):
        address = host.find("address[@addrtype='ipv4']")
        if address is None:
            address = host.find("address[@addrtype='ipv6']")
        if address is None:
            address = host.find("address")
        if address is None:
            continue
        host_addr = address.get("addr", "")
        for port_element in host.findall(".//port"):
            state = port_element.find("state")
            if state is None or state.get("state") != "open":
                continue
            try:
                port = int(port_element.get("portid", "0"))
            except ValueError:
                continue
            protocol = port_element.get("protocol", "tcp")
            service_element = port_element.find("service")
            nmap_name = service_element.get("name", "") if service_element is not None else ""
            if protocol == "tcp":
                service = NMAP_SERVICE_MAP.get(nmap_name) or PORT_SERVICE_MAP.get(port)
            elif protocol == "udp":
                service = UDP_SERVICE_MAP.get(nmap_name) or UDP_SERVICE_MAP.get(
                    PORT_SERVICE_MAP.get(port, ""), None
                )
            else:
                continue
            if not service:
                continue
            product = service_element.get("product", "") if service_element is not None else ""
            version = service_element.get("version", "") if service_element is not None else ""
            targets.append(
                Target(
                    host=host_addr,
                    port=port,
                    service=service,
                    nmap_service=nmap_name or None,
                    nmap_product=product or None,
                    nmap_version=version or None,
                )
            )
    return targets


def parse_nmap_xml(filepath: str) -> list[Target]:
    path = Path(filepath)
    if not path.is_file():
        raise FileNotFoundError(f"Nmap XML file not found: {filepath}")
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as exc:
        raise ValueError(f"invalid Nmap XML in {filepath}: {exc}") from exc
    return _targets_from_nmap_root(root)


def _scan_cache_key(hosts: list[str]) -> str:
    normalized = ",".join(sorted(set(hosts)))
    return hashlib.sha256(normalized.encode()).hexdigest()[:16]


def _scan_cache_dir() -> Path:
    directory = Path(".cred-spray") / "scans"
    directory.mkdir(parents=True, exist_ok=True)
    try:
        directory.chmod(0o700)
    except OSError:
        pass
    return directory


def load_scan_cache(hosts: list[str], max_age: float = 0) -> tuple[list[Target], float, Path] | None:
    cache_file = _scan_cache_dir() / f"{_scan_cache_key(hosts)}.xml"
    if not cache_file.is_file():
        return None
    try:
        modified = cache_file.stat().st_mtime
        if max_age > 0 and time.time() - modified > max_age:
            return None
        return parse_nmap_xml(str(cache_file)), modified, cache_file
    except (OSError, ValueError):
        return None


def save_scan_cache(hosts: list[str], xml_data: str) -> Path:
    cache_file = _scan_cache_dir() / f"{_scan_cache_key(hosts)}.xml"
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=cache_file.parent,
            prefix=".scan-",
            delete=False,
        ) as handle:
            temporary = Path(handle.name)
            handle.write(xml_data)
        try:
            temporary.chmod(0o600)
        except OSError:
            pass
        os.replace(temporary, cache_file)
        return cache_file
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()


def format_cache_age(mtime: float) -> str:
    delta = max(0, int(time.time() - mtime))
    if delta < 60:
        return f"{delta}s ago"
    if delta < 3600:
        return f"{delta // 60}m ago"
    if delta < 86400:
        hours, minutes = delta // 3600, (delta % 3600) // 60
        return f"{hours}h {minutes}m ago" if minutes else f"{hours}h ago"
    return f"{delta // 86400}d ago"


def run_nmap_scan(hosts: list[str], timeout: float = 300) -> tuple[list[Target], str]:
    if not shutil.which("nmap"):
        raise RuntimeError("nmap was not found on PATH; install it or use --no-scan with explicit services")
    unique_hosts = list(dict.fromkeys(hosts))
    if not unique_hosts or any(host.startswith("-") for host in unique_hosts):
        raise ValueError("invalid host list for nmap")
    command = ["nmap", "-sT", "-sV", "--open", "-oX", "-", "--", *unique_hosts]
    try:
        process = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        raise TimeoutError(f"nmap scan exceeded {timeout:g} seconds") from exc
    except OSError as exc:
        raise RuntimeError(f"could not start nmap: {exc}") from exc
    if process.returncode != 0:
        detail = process.stderr.strip() or process.stdout.strip() or f"exit status {process.returncode}"
        raise RuntimeError(f"nmap failed: {detail}")
    try:
        root = ET.fromstring(process.stdout)
    except ET.ParseError as exc:
        raise RuntimeError("nmap returned invalid XML") from exc
    return _targets_from_nmap_root(root), process.stdout


def _credential(username: str, secret: str) -> Credential:
    # Require the explicit ':' prefix so a 32-character hexadecimal password
    # is never silently reinterpreted as an NT hash.
    if secret.startswith(":") and is_nthash(secret):
        return Credential(username=username, password="", nthash=secret[1:].lower())
    return Credential(username=username, password=secret)


def parse_credentials(
    user: str | None = None,
    password: str | None = None,
    userfile: str | None = None,
    passfile: str | None = None,
    credsfile: str | None = None,
) -> list[Credential]:
    credentials: list[Credential] = []
    if user is not None and password is not None and not userfile and not passfile:
        credentials.append(_credential(user, password))

    if (
        userfile
        or passfile
        or (user is not None and password is None)
        or (password is not None and user is None)
    ):
        users = (
            _list_values(userfile, "User file", strip=True)
            if userfile
            else ([user] if user is not None else [])
        )
        passwords = (
            _list_values(passfile, "Password file", strip=False)
            if passfile
            else ([password] if password is not None else [])
        )
        if not users or not passwords:
            raise ValueError("credential options must provide both username and password sources")
        for password_value in passwords:
            for user_value in users:
                credentials.append(_credential(user_value, password_value))

    if credsfile:
        for line_number, raw in enumerate(_read_lines(credsfile, "Credentials file"), 1):
            if not raw.strip() or raw.lstrip().startswith("#"):
                continue
            if ":" not in raw:
                raise ValueError(f"{credsfile}:{line_number}: expected username:password or username::nthash")
            username, secret = raw.split(":", 1)
            credentials.append(_credential(username.strip(), secret))

    return list(dict.fromkeys(credentials))
