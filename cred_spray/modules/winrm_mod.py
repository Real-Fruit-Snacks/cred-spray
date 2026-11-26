"""WinRM authentication using pywinrm NTLM."""

import winrm

from cred_spray.core.errors import UnsupportedCredentialError
from cred_spray.core.models import Credential, Target
from cred_spray.modules.base import ServiceModule
from cred_spray.modules.http_basic import _host_for_url


class WinRMModule(ServiceModule):
    name = "winrm"
    default_port = 5985
    alternate_ports = [5986]

    @staticmethod
    def _session(target: Target, credential: Credential, timeout: int, kwargs: dict) -> winrm.Session:
        if credential.is_hash:
            raise UnsupportedCredentialError(
                "native WinRM does not support NT hashes; use --nxc or install evil-winrm and select evil-winrm"
            )
        port = target.port or WinRMModule.default_port
        domain = kwargs.get("domain", "")
        username = credential.username
        if domain and "\\" not in username and "@" not in username:
            netbios = domain.split(".")[0].upper()
            username = f"{netbios}\\{username}"
        scheme = "https" if port == 5986 else "http"
        endpoint = f"{scheme}://{_host_for_url(target.host)}:{port}/wsman"
        session_kwargs = {
            "server_cert_validation": "ignore" if kwargs.get("insecure") else "validate",
            "operation_timeout_sec": timeout,
            "read_timeout_sec": timeout + 5,
        }
        if kwargs.get("ca_bundle"):
            session_kwargs["ca_trust_path"] = kwargs["ca_bundle"]
        return winrm.Session(
            endpoint, auth=(username, credential.password), transport="ntlm", **session_kwargs
        )

    def test_credential(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> bool:
        try:
            response = self._session(target, credential, timeout, kwargs).run_cmd("whoami")
            if response.status_code == 0:
                return True
            if response.status_code in {401, 403}:
                return False
            detail = response.std_err.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"WinRM command returned status {response.status_code}: {detail[:300]}")
        except Exception as exc:
            error = str(exc).lower()
            if any(marker in error for marker in ("401", "unauthorized", "logon_failure", "access denied")):
                return False
            if "timed out" in error or "timeout" in error:
                raise TimeoutError("WinRM connection timed out") from exc
            raise

    def verify_access(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> str | None:
        response = self._session(target, credential, timeout, kwargs).run_cmd("whoami")
        return response.std_out.decode("utf-8", errors="replace").strip()
