"""Kerberos credential validation through Impacket."""

import shutil
import subprocess

from cred_spray.core.errors import AccountLockedError
from cred_spray.core.models import Credential, Target
from cred_spray.modules.base import ServiceModule


def _classify_kerberos_error(error: str) -> bool:
    if "KDC_ERR_CLIENT_REVOKED" in error:
        raise AccountLockedError("Kerberos KDC reported a revoked, locked, or disabled account")
    if "KDC_ERR_PREAUTH_FAILED" in error or "KDC_ERR_C_PRINCIPAL_UNKNOWN" in error:
        return False
    if "timed out" in error.lower() or "timeout" in error.lower():
        raise TimeoutError("Kerberos KDC request timed out")
    raise RuntimeError(f"Kerberos authentication check failed: {error}")


class KerberosModule(ServiceModule):
    name = "kerberos"
    default_port = 88
    alternate_ports: list[int] = []

    def test_credential(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> bool:
        domain = kwargs.get("domain", "")
        if not domain:
            raise ValueError("Kerberos requires a domain; use --domain")
        try:
            return self._try_impacket_lib(target.host, credential, domain, timeout)
        except ImportError:
            pass
        gettgt = shutil.which("impacket-getTGT") or shutil.which("getTGT.py")
        if gettgt:
            return self._try_impacket_cli(gettgt, target.host, credential, domain, timeout)
        raise RuntimeError("Kerberos authentication requires Impacket")

    @staticmethod
    def _try_impacket_lib(dc_ip: str, credential: Credential, domain: str, timeout: int) -> bool:
        from impacket.krb5.kerberosv5 import getKerberosTGT
        from impacket.krb5.types import Principal

        principal = Principal(credential.username, type=1)
        try:
            if credential.is_hash:
                getKerberosTGT(
                    principal,
                    "",
                    domain,
                    bytes.fromhex("0" * 32),
                    bytes.fromhex(credential.nthash),
                    None,
                    dc_ip,
                )
            else:
                getKerberosTGT(principal, credential.password, domain, None, None, None, dc_ip)
            return True
        except Exception as exc:
            return _classify_kerberos_error(str(exc))

    @staticmethod
    def _try_impacket_cli(binary: str, dc_ip: str, credential: Credential, domain: str, timeout: int) -> bool:
        if credential.is_hash:
            command = [
                binary,
                "-hashes",
                f":{credential.nthash}",
                f"{domain}/{credential.username}",
                "-dc-ip",
                dc_ip,
            ]
        else:
            command = [binary, f"{domain}/{credential.username}:{credential.password}", "-dc-ip", dc_ip]
        try:
            process = subprocess.run(
                command, capture_output=True, text=True, timeout=timeout + 10, check=False
            )
        except subprocess.TimeoutExpired as exc:
            raise TimeoutError(f"Kerberos getTGT request to {dc_ip} timed out") from exc
        output = f"{process.stdout}\n{process.stderr}"
        if "Saving ticket" in output:
            return True
        return _classify_kerberos_error(output)

    def verify_access(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> str | None:
        return f"TGT obtained for {credential.username}@{kwargs.get('domain', '')}"
