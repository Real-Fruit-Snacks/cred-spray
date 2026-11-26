"""VNC password authentication using the RFB 3.8 handshake."""

import socket
import struct

from cred_spray.core.errors import AuthenticationNotRequiredError, UnsupportedCredentialError
from cred_spray.core.models import Credential, Target
from cred_spray.modules.base import ServiceModule


def _recv_exact(sock: socket.socket, length: int) -> bytes:
    data = bytearray()
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise RuntimeError(f"VNC connection closed after {len(data)} of {length} expected bytes")
        data.extend(chunk)
    return bytes(data)


class VNCModule(ServiceModule):
    name = "vnc"
    default_port = 5900
    alternate_ports = [5901, 5902]

    def test_credential(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> bool:
        if credential.is_hash:
            raise UnsupportedCredentialError("VNC authentication requires a password, not an NT hash")
        port = target.port or self.default_port
        with socket.create_connection((target.host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            server_version = _recv_exact(sock, 12)
            if not server_version.startswith(b"RFB "):
                raise RuntimeError("target did not present an RFB protocol banner")
            sock.sendall(b"RFB 003.008\n")
            number_of_types = _recv_exact(sock, 1)[0]
            if number_of_types == 0:
                reason_length = struct.unpack("!I", _recv_exact(sock, 4))[0]
                if reason_length > 1024 * 1024:
                    raise RuntimeError("VNC server supplied an unreasonable failure-reason length")
                reason = _recv_exact(sock, reason_length).decode("utf-8", errors="replace")
                raise RuntimeError(f"VNC server refused the connection: {reason}")
            security_types = _recv_exact(sock, number_of_types)
            if 2 in security_types:
                sock.sendall(b"\x02")
                return self._vnc_auth(sock, credential.password)
            if 1 in security_types:
                raise AuthenticationNotRequiredError("VNC server offers access without authentication")
            raise RuntimeError(f"unsupported VNC security types: {list(security_types)}")

    def _vnc_auth(self, sock: socket.socket, password: str) -> bool:
        challenge = _recv_exact(sock, 16)
        sock.sendall(self._des_encrypt(password, challenge))
        result = struct.unpack("!I", _recv_exact(sock, 4))[0]
        if result == 0:
            return True
        if result == 1:
            return False
        if result == 2:
            raise RuntimeError("VNC server reported too many authentication attempts")
        raise RuntimeError(f"VNC server returned unknown security result {result}")

    @staticmethod
    def _des_encrypt(password: str, challenge: bytes) -> bytes:
        try:
            from Crypto.Cipher import DES
        except ImportError as exc:
            raise RuntimeError("VNC authentication requires pycryptodome") from exc
        try:
            key = password.encode("latin-1")[:8].ljust(8, b"\x00")
        except UnicodeEncodeError as exc:
            raise ValueError("VNC passwords must contain only Latin-1 characters") from exc
        reversed_key = bytes(int(f"{byte:08b}"[::-1], 2) for byte in key)
        cipher = DES.new(reversed_key, DES.MODE_ECB)
        return cipher.encrypt(challenge)

    def verify_access(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> str | None:
        return "RFB 3.8 VNC authentication accepted"
