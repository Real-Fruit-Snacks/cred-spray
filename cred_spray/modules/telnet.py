"""Telnet login validation with prompt checks and command-based proof."""

import contextlib
import socket
import time

from cred_spray.core.errors import UnsupportedCredentialError
from cred_spray.core.models import Credential, Target
from cred_spray.modules.base import ServiceModule

IAC = 0xFF
WILL = 0xFB
WONT = 0xFC
DO = 0xFD
DONT = 0xFE
_FAILURE_MARKERS = (b"login incorrect", b"login failed", b"authentication failed")
_PROMPTS = (b"$ ", b"# ", b"> ")


def _strip_iac(data: bytes) -> bytes:
    clean = bytearray()
    index = 0
    while index < len(data):
        if data[index] == IAC and index + 1 < len(data):
            command = data[index + 1]
            if command in (WILL, WONT, DO, DONT) and index + 2 < len(data):
                index += 3
                continue
            if command == IAC:
                clean.append(IAC)
                index += 2
                continue
            index += 2
            continue
        clean.append(data[index])
        index += 1
    return bytes(clean)


def _refuse_iac(data: bytes) -> bytes:
    responses = bytearray()
    index = 0
    while index + 2 < len(data):
        if data[index] == IAC:
            command = data[index + 1]
            option = data[index + 2]
            if command == WILL:
                responses.extend([IAC, DONT, option])
            elif command == DO:
                responses.extend([IAC, WONT, option])
            if command in (WILL, WONT, DO, DONT):
                index += 3
                continue
        index += 1
    return bytes(responses)


def _recv_until_any(sock: socket.socket, markers: tuple[bytes, ...], timeout: float) -> bytes:
    deadline = time.monotonic() + timeout
    buffer = bytearray()
    while not any(marker in buffer for marker in markers):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Telnet server did not return an expected prompt")
        sock.settimeout(remaining)
        chunk = sock.recv(4096)
        if not chunk:
            raise RuntimeError("Telnet server closed the connection before an expected prompt")
        refusal = _refuse_iac(chunk)
        if refusal:
            with contextlib.suppress(OSError):
                sock.sendall(refusal)
        buffer.extend(_strip_iac(chunk))
        if len(buffer) > 1024 * 1024:
            raise RuntimeError("Telnet response exceeded the 1 MiB safety limit")
    return bytes(buffer)


class TelnetModule(ServiceModule):
    name = "telnet"
    default_port = 23
    alternate_ports = [2321, 2323]

    def test_credential(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> bool:
        if credential.is_hash:
            raise UnsupportedCredentialError("Telnet authentication requires a password, not an NT hash")
        try:
            with socket.create_connection(
                (target.host, target.port or self.default_port), timeout=timeout
            ) as sock:
                _recv_until_any(sock, (b"ogin:",), timeout)
                sock.sendall(credential.username.encode("utf-8") + b"\n")
                _recv_until_any(sock, (b"assword:",), timeout)
                sock.sendall(credential.password.encode("utf-8") + b"\n")
                response = _recv_until_any(sock, _PROMPTS + _FAILURE_MARKERS, timeout)
                lowered = response.lower()
                if any(marker in lowered for marker in _FAILURE_MARKERS):
                    return False
                sock.sendall(b"id 2>/dev/null || whoami\n")
                proof = _recv_until_any(sock, _PROMPTS, timeout).decode("utf-8", errors="replace")
                self._proof = proof
                lines = [line.strip() for line in proof.splitlines() if line.strip()]
                if any(line.startswith("uid=") for line in lines):
                    return True
                if any("\\" in line and credential.username.casefold() in line.casefold() for line in lines):
                    return True
                raise RuntimeError("Telnet login reached a prompt but identity verification was inconclusive")
        except TimeoutError as exc:
            raise TimeoutError(
                f"Telnet exchange with {target.host}:{target.port or self.default_port} timed out or missed a prompt"
            ) from exc

    def verify_access(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> str | None:
        proof = getattr(self, "_proof", "")
        lines = [
            line.strip()
            for line in proof.splitlines()
            if line.strip() and "id 2>/dev/null" not in line and line.strip() not in {"$", "#", ">"}
        ]
        return lines[0] if lines else "Telnet identity check succeeded"
