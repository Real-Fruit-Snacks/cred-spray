import socket
import struct
import threading
from types import SimpleNamespace

import pytest

from cred_spray.core.errors import (
    AccountLockedError,
    AuthenticationNotRequiredError,
    UnsupportedCredentialError,
)
from cred_spray.core.models import Credential, Target
from cred_spray.modules.ipmi import IPMIModule
from cred_spray.modules.kerberos_mod import _classify_kerberos_error
from cred_spray.modules.ldap_mod import _bind_result
from cred_spray.modules.memcached import MemcachedModule
from cred_spray.modules.nxc_base import NxcModule
from cred_spray.modules.rdp import RDPModule
from cred_spray.modules.snmp import SNMPModule
from cred_spray.modules.vnc import VNCModule, _recv_exact
from cred_spray.modules.winrm_mod import WinRMModule


def test_kerberos_lockout_is_not_bad_password():
    with pytest.raises(AccountLockedError):
        _classify_kerberos_error("KDC_ERR_CLIENT_REVOKED")
    assert not _classify_kerberos_error("KDC_ERR_PREAUTH_FAILED")
    with pytest.raises(RuntimeError):
        _classify_kerberos_error("KDC_ERR_SKEW")


def test_ldap_lockout_and_invalid_credentials_are_distinct():
    class Connection:
        def __init__(self, result):
            self.result = result

        def bind(self):
            return False

    assert not _bind_result(Connection({"result": 49, "diagnostic_message": "invalid credentials"}))
    with pytest.raises(AccountLockedError):
        _bind_result(Connection({"result": 49, "diagnostic_message": "80090308: data 775"}))


def test_native_winrm_rejects_hash_with_actionable_error():
    with pytest.raises(UnsupportedCredentialError, match="--nxc"):
        WinRMModule().test_credential(Target("host", 5985, "winrm"), Credential("u", "", "a" * 32))


def test_rdp_requires_real_backend(monkeypatch):
    monkeypatch.setattr("cred_spray.modules.rdp.shutil.which", lambda _name: None)
    with pytest.raises(RuntimeError, match="xfreerdp3"):
        RDPModule().test_credential(Target("host", 3389, "rdp"), Credential("u", "p"))


def test_rdp_freerdp_receives_domain_and_does_not_silently_fall_back(monkeypatch):
    calls = []

    def fake_run(command, **_kwargs):
        calls.append(command)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(
        "cred_spray.modules.rdp.shutil.which", lambda name: "xfreerdp" if name == "xfreerdp" else None
    )
    monkeypatch.setattr("cred_spray.modules.rdp.subprocess.run", fake_run)
    assert RDPModule().test_credential(Target("host", 3389, "rdp"), Credential("u", "p"), domain="LAB")
    assert "/d:LAB" in calls[0]


def test_nxc_inconclusive_output_is_an_error(monkeypatch):
    class Module(NxcModule):
        name = "nxc_test"
        nxc_protocol = "smb"

    monkeypatch.setattr("cred_spray.modules.nxc_base.shutil.which", lambda _name: "nxc")
    monkeypatch.setattr(
        "cred_spray.modules.nxc_base.subprocess.run",
        lambda *_args, **_kwargs: SimpleNamespace(returncode=1, stdout="[-] connection failed", stderr=""),
    )
    with pytest.raises(RuntimeError, match="inconclusive"):
        Module().test_credential(Target("host", 445, "smb"), Credential("u", "p"))


def test_ipmi_receives_target_port(monkeypatch):
    observed = []

    def fake_run(command, **_kwargs):
        observed.append(command)
        return SimpleNamespace(returncode=0, stdout="System Power : on", stderr="")

    monkeypatch.setattr("cred_spray.modules.ipmi.shutil.which", lambda _name: "ipmitool")
    monkeypatch.setattr("cred_spray.modules.ipmi.subprocess.run", fake_run)
    assert IPMIModule().test_credential(Target("host", 1623, "ipmi"), Credential("u", "p"))
    assert observed[0][observed[0].index("-p") + 1] == "1623"


def test_vnc_security_type_none_is_open_not_a_hit(monkeypatch):
    class FakeSocket:
        def __init__(self):
            self.responses = [b"RFB 003.008\n", b"\x01", b"\x01"]

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def settimeout(self, _timeout):
            pass

        def recv(self, _length):
            return self.responses.pop(0)

        def sendall(self, _data):
            pass

    monkeypatch.setattr(
        "cred_spray.modules.vnc.socket.create_connection", lambda *_args, **_kwargs: FakeSocket()
    )
    with pytest.raises(AuthenticationNotRequiredError):
        VNCModule().test_credential(Target("host", 5900, "vnc"), Credential("u", "p"))


def test_recv_exact_rejects_truncated_protocol_message():
    class FakeSocket:
        def recv(self, _length):
            return b""

    with pytest.raises(RuntimeError, match="expected bytes"):
        _recv_exact(FakeSocket(), 16)


def test_snmp_no_response_is_timeout_not_rejection():
    with pytest.raises(TimeoutError):
        SNMPModule._handle_result("No SNMP response received", 0, "host", 161, False)


class SaslServer:
    def __init__(self, status):
        self.status = status
        self.ready = threading.Event()
        self.port = None
        self.thread = threading.Thread(target=self.run, daemon=True)

    def run(self):
        with socket.socket() as server:
            server.bind(("127.0.0.1", 0))
            server.listen()
            self.port = server.getsockname()[1]
            self.ready.set()
            connection, _address = server.accept()
            with connection:
                header = self.read_exact(connection, 24)
                body_length = struct.unpack("!I", header[8:12])[0]
                self.read_exact(connection, body_length)
                response = struct.pack("!BBHBBHIIQ", 0x81, 0x20, 0, 0, 0, self.status, 0, 0, 0)
                connection.sendall(response)

    @staticmethod
    def read_exact(connection, length):
        data = bytearray()
        while len(data) < length:
            chunk = connection.recv(length - len(data))
            if not chunk:
                raise RuntimeError("truncated test request")
            data.extend(chunk)
        return bytes(data)


@pytest.mark.parametrize(("status", "expected"), [(0, True), (0x20, False)])
def test_memcached_sasl_result(status, expected):
    server = SaslServer(status)
    server.thread.start()
    assert server.ready.wait(2)
    assert MemcachedModule._sasl_plain("127.0.0.1", server.port, Credential("u", "p"), 2) is expected
    server.thread.join(timeout=2)
