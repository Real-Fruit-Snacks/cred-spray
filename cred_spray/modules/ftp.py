"""FTP authentication using ftplib."""

import ftplib
from contextlib import suppress

from cred_spray.core.errors import UnsupportedCredentialError
from cred_spray.core.models import Credential, Target
from cred_spray.modules.base import ServiceModule


class FTPModule(ServiceModule):
    name = "ftp"
    default_port = 21
    alternate_ports = [2121]

    def test_credential(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> bool:
        if credential.is_hash:
            raise UnsupportedCredentialError("FTP authentication requires a password, not an NT hash")
        ftp = ftplib.FTP()
        try:
            ftp.connect(host=target.host, port=target.port or self.default_port, timeout=timeout)
            ftp.login(user=credential.username, passwd=credential.password)
            return True
        except ftplib.error_perm as exc:
            if str(exc).startswith("530"):
                return False
            raise
        finally:
            with suppress(Exception):
                ftp.quit()

    def verify_access(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> str | None:
        ftp = ftplib.FTP()
        try:
            ftp.connect(host=target.host, port=target.port or self.default_port, timeout=timeout)
            ftp.login(user=credential.username, passwd=credential.password)
            directory = ftp.pwd()
            listing = []
            ftp.retrlines("LIST", listing.append)
            return f"CWD={directory} ({len(listing)} items)"
        finally:
            with suppress(Exception):
                ftp.quit()
