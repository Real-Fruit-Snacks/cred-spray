"""RDP authentication through FreeRDP or NetExec."""

import shutil
import subprocess

from cred_spray.core.errors import AccountLockedError
from cred_spray.core.models import Credential, Target
from cred_spray.modules.base import ServiceModule


class RDPModule(ServiceModule):
    name = "rdp"
    default_port = 3389
    alternate_ports: list[int] = []

    def test_credential(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> bool:
        port = target.port or self.default_port
        binary = shutil.which("xfreerdp3") or shutil.which("xfreerdp")
        if binary:
            result = self._try_xfreerdp(
                target.host, port, credential, timeout, binary, kwargs.get("domain", "")
            )
            self._backend = "FreeRDP"
            return result
        if shutil.which("nxc"):
            result = self._try_nxc(target.host, port, credential, timeout, **kwargs)
            self._backend = "NetExec"
            return result
        raise RuntimeError("RDP requires xfreerdp3, xfreerdp, or nxc on PATH")

    @staticmethod
    def _raise_for_lockout(output: str) -> None:
        markers = ("account_locked_out", "account is locked", "client_revoked", "status_account_disabled")
        if any(marker in output.lower() for marker in markers):
            raise AccountLockedError("RDP server reported an account lockout or revocation")

    def _try_xfreerdp(
        self,
        host: str,
        port: int,
        credential: Credential,
        timeout: int,
        binary: str,
        domain: str = "",
    ) -> bool:
        command = [
            binary,
            f"/v:{host}:{port}",
            f"/u:{credential.username}",
            "+auth-only",
            "/cert:ignore",
            f"/timeout:{int(timeout * 1000)}",
        ]
        if domain:
            command.append(f"/d:{domain}")
        if credential.is_hash:
            command.append(f"/pth:{credential.nthash}")
        else:
            command.append(f"/p:{credential.password}")
        try:
            process = subprocess.run(
                command, capture_output=True, text=True, timeout=timeout + 10, check=False
            )
        except subprocess.TimeoutExpired as exc:
            raise TimeoutError(f"RDP connection to {host}:{port} timed out") from exc
        output = f"{process.stdout}\n{process.stderr}"
        self._raise_for_lockout(output)
        if process.returncode == 0:
            return True
        lowered = output.lower()
        failure_markers = (
            "logon_failure",
            "account_logon_failure",
            "authentication failure",
            "authentication only, exit status 1",
            "status_logon_failure",
            "access_denied",
            "erconnect_password_cancelled",
        )
        if any(marker in lowered for marker in failure_markers):
            return False
        detail = next((line.strip() for line in output.splitlines() if line.strip()), "no diagnostic output")
        raise RuntimeError(f"FreeRDP authentication check failed (exit {process.returncode}): {detail}")

    def _try_nxc(self, host: str, port: int, credential: Credential, timeout: int, **kwargs) -> bool:
        command = ["nxc", "rdp", host, "--port", str(port), "-u", credential.username]
        if credential.is_hash:
            command += ["-H", credential.nthash]
        else:
            command += ["-p", credential.password]
        if kwargs.get("domain"):
            command += ["-d", kwargs["domain"]]
        try:
            process = subprocess.run(
                command, capture_output=True, text=True, timeout=timeout + 15, check=False
            )
        except subprocess.TimeoutExpired as exc:
            raise TimeoutError(f"NetExec RDP check against {host}:{port} timed out") from exc
        output = f"{process.stdout}\n{process.stderr}"
        self._raise_for_lockout(output)
        for line in output.splitlines():
            if "(Guest)" in line:
                return False
            if "[+]" in line:
                return True
        if "[-]" in output:
            return False
        detail = next((line.strip() for line in output.splitlines() if line.strip()), "no diagnostic output")
        raise RuntimeError(f"NetExec RDP result was inconclusive (exit {process.returncode}): {detail}")

    def verify_access(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> str | None:
        backend = getattr(self, "_backend", "external backend")
        return f"RDP authentication accepted by {backend}"
