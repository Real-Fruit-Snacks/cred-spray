from pathlib import Path

import pytest

from cred_spray.core.input_parser import (
    parse_credentials,
    parse_nmap_xml,
    parse_target,
    parse_targets_file,
)


def test_parse_target_forms():
    assert parse_target("host.example").host == "host.example"
    assert parse_target("host.example:22:ssh").port == 22
    target = parse_target("[2001:db8::1]:2222:ssh")
    assert (target.host, target.port, target.service) == ("2001:db8::1", 2222, "ssh")
    assert str(target) == "[2001:db8::1]:2222"


def test_parse_target_rejects_bracketless_ipv6_with_port():
    with pytest.raises(ValueError, match=r"\[IPv6\]"):
        parse_target("2001:db8::1:22:ssh")


@pytest.mark.parametrize("value", ["host:0:ssh", "host:65536:ssh", "-o:22:ssh", "host:22:bad service"])
def test_parse_target_rejects_invalid_values(value):
    with pytest.raises(ValueError):
        parse_target(value)


def test_targets_file_reports_line_number(tmp_path: Path):
    source = tmp_path / "targets.txt"
    source.write_text("# comment\nhost:22:ssh\nhost:99999:ssh\n", encoding="utf-8")
    with pytest.raises(ValueError, match=r"targets.txt:3"):
        parse_targets_file(str(source))


def test_hash_requires_explicit_prefix():
    hexadecimal_password = "a" * 32
    password = parse_credentials(user="user", password=hexadecimal_password)[0]
    assert password.password == hexadecimal_password
    assert not password.is_hash
    nt_hash = parse_credentials(user="user", password=":" + hexadecimal_password.upper())[0]
    assert nt_hash.nthash == hexadecimal_password
    assert nt_hash.secret == hexadecimal_password
    assert nt_hash.kind == "nthash"


def test_password_file_preserves_whitespace(tmp_path: Path):
    users = tmp_path / "users.txt"
    passwords = tmp_path / "passwords.txt"
    users.write_text("alice\nbob\n", encoding="utf-8")
    passwords.write_text(" leading\ntrailing \n", encoding="utf-8")
    credentials = parse_credentials(userfile=str(users), passfile=str(passwords))
    assert [(item.username, item.password) for item in credentials] == [
        ("alice", " leading"),
        ("bob", " leading"),
        ("alice", "trailing "),
        ("bob", "trailing "),
    ]


def test_nmap_xml_preserves_ports_and_udp_services(tmp_path: Path):
    source = tmp_path / "scan.xml"
    source.write_text(
        """<nmaprun><host><address addr="192.0.2.10" addrtype="ipv4"/>
        <ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>
        <port protocol="tcp" portid="8443"><state state="open"/><service name="https"/></port>
        <port protocol="udp" portid="161"><state state="open"/><service name="snmp"/></port>
        <port protocol="tcp" portid="22"><state state="closed"/><service name="ssh"/></port>
        </ports></host></nmaprun>""",
        encoding="utf-8",
    )
    targets = parse_nmap_xml(str(source))
    assert [(item.port, item.service) for item in targets] == [(443, "http"), (8443, "http"), (161, "snmp")]
    assert targets[0].nmap_service == "https"
