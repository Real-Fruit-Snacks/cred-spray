"""IPMI credential checks through ipmitool."""

import shutil
import subprocess

from cred_spray.core.errors import UnsupportedCredentialError
from cred_spray.core.models import Credential, Target
from cred_spray.modules.base import ServiceModule


class IPMIModule(ServiceModule):
    name = "ipmi"
    default_port = 623
    alternate_ports: list[int] = []

    def _command(self, target: Target, credential: Credential) -> list[str]:
        if credential.is_hash:
            raise UnsupportedCredentialError("ipmitool authentication requires a password, not an NT hash")
        return [
            "ipmitool",
            "-I",
            "lanplus",
            "-H",
            target.host,
            "-p",
            str(target.port or self.default_port),
            "-U",
            credential.username,
            "-P",
            credential.password,
            "chassis",
            "status",
        ]

    def test_credential(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> bool:
        if not shutil.which("ipmitool"):
            raise RuntimeError("IPMI requires ipmitool on PATH")
        try:
            process = subprocess.run(
                self._command(target, credential),
                capture_output=True,
                text=True,
                timeout=timeout + 10,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise TimeoutError(
                f"IPMI connection to {target.host}:{target.port or self.default_port} timed out"
            ) from exc
        output = f"{process.stdout}\n{process.stderr}"
        if process.returncode == 0 and ("System Power" in output or "Chassis Power" in output):
            return True
        lowered = output.lower()
        if any(
            marker in lowered for marker in ("rakp", "invalid password", "incorrect password", "unauthorized")
        ):
            return False
        detail = next((line.strip() for line in output.splitlines() if line.strip()), "no diagnostic output")
        raise RuntimeError(f"ipmitool result was inconclusive (exit {process.returncode}): {detail}")

    def verify_access(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> str | None:
        process = subprocess.run(
            self._command(target, credential),
            capture_output=True,
            text=True,
            timeout=timeout + 10,
            check=False,
        )
        for line in process.stdout.splitlines():
            if "System Power" in line or "Chassis Power" in line:
                return line.strip()
        return None
