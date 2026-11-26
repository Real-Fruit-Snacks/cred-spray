"""IMAP authentication using imaplib."""

import imaplib
import ssl

from cred_spray.core.errors import UnsupportedCredentialError
from cred_spray.core.models import Credential, Target
from cred_spray.modules.base import ServiceModule


class IMAPModule(ServiceModule):
    name = "imap"
    default_port = 143
    alternate_ports = [993]

    @staticmethod
    def _server(target: Target, timeout: int, kwargs: dict):
        port = target.port or IMAPModule.default_port
        if port != 993:
            return imaplib.IMAP4(target.host, port, timeout=timeout)
        context = ssl.create_default_context(cafile=kwargs.get("ca_bundle"))
        if kwargs.get("insecure"):
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        return imaplib.IMAP4_SSL(target.host, port, timeout=timeout, ssl_context=context)

    def test_credential(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> bool:
        if credential.is_hash:
            raise UnsupportedCredentialError("IMAP authentication requires a password, not an NT hash")
        server = self._server(target, timeout, kwargs)
        try:
            server.login(credential.username, credential.password)
            return True
        except imaplib.IMAP4.error as exc:
            error = str(exc).lower().replace(" ", "")
            if any(
                marker in error
                for marker in ("authenticationfailed", "invalidcredentials", "loginfailed", "denied")
            ):
                return False
            raise
        finally:
            try:
                server.logout()
            except (imaplib.IMAP4.error, OSError):
                pass

    def verify_access(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> str | None:
        server = self._server(target, timeout, kwargs)
        try:
            server.login(credential.username, credential.password)
            status, folders = server.list()
            if status == "OK" and folders:
                names = [
                    item.decode("utf-8", errors="replace").split('" ')[-1].strip('"') for item in folders[:5]
                ]
                return f"{len(folders)} folders: {', '.join(names)}"
            return "IMAP login accepted"
        finally:
            server.logout()
