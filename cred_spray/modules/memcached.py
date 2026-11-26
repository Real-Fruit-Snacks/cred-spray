"""Memcached SASL PLAIN authentication and open-access detection."""

import socket
import struct

from pymemcache.client.base import Client

from cred_spray.core.errors import AuthenticationNotRequiredError, UnsupportedCredentialError
from cred_spray.core.models import Credential, Target
from cred_spray.modules.base import ServiceModule


def _recv_exact(sock: socket.socket, length: int) -> bytes:
    data = bytearray()
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise RuntimeError("memcached closed the connection during SASL authentication")
        data.extend(chunk)
    return bytes(data)


class MemcachedModule(ServiceModule):
    name = "memcached"
    default_port = 11211
    alternate_ports: list[int] = []

    @staticmethod
    def _sasl_plain(host: str, port: int, credential: Credential, timeout: int) -> bool:
        # Binary protocol header: magic, opcode, key length, extras length,
        # data type, status/vbucket, body length, opaque, CAS.
        key = b"PLAIN"
        value = b"\x00" + credential.username.encode("utf-8") + b"\x00" + credential.password.encode("utf-8")
        body = key + value
        header = struct.pack("!BBHBBHIIQ", 0x80, 0x20, len(key), 0, 0, 0, len(body), 0, 0)
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(header + body)
            response_header = _recv_exact(sock, 24)
            magic, opcode, key_length, extras_length, _datatype, status, body_length, _opaque, _cas = (
                struct.unpack("!BBHBBHIIQ", response_header)
            )
            if body_length > 1024 * 1024:
                raise RuntimeError("memcached returned an unreasonable SASL response length")
            response_body = _recv_exact(sock, body_length)
        if magic != 0x81 or opcode != 0x20 or key_length != 0 or extras_length != 0:
            raise RuntimeError("memcached returned a malformed SASL response")
        if status == 0x00:
            return True
        if status == 0x20:
            return False
        if status == 0x21:
            raise RuntimeError("memcached requested a multi-step SASL exchange; PLAIN cannot continue")
        detail = response_body.decode("utf-8", errors="replace")[:300]
        raise RuntimeError(f"memcached SASL returned status 0x{status:02x}: {detail}")

    def test_credential(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> bool:
        if credential.is_hash:
            raise UnsupportedCredentialError("memcached SASL requires a password, not an NT hash")
        port = target.port or self.default_port
        client = Client((target.host, port), timeout=timeout, connect_timeout=timeout)
        try:
            client.stats()
        except Exception as exc:
            error = str(exc).lower()
            if "timed out" in error or "timeout" in error:
                raise TimeoutError(f"memcached connection to {target.host}:{port} timed out") from exc
            # SASL-only servers commonly reject the text stats command. The
            # binary exchange below distinguishes bad credentials from errors.
        else:
            client.close()
            raise AuthenticationNotRequiredError("memcached statistics are accessible without credentials")
        finally:
            client.close()
        return self._sasl_plain(target.host, port, credential, timeout)

    def verify_access(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> str | None:
        return "Memcached SASL PLAIN authentication accepted"
