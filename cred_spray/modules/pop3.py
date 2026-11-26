"""POP3 authentication using poplib."""

import poplib
import ssl

from cred_spray.core.errors import UnsupportedCredentialError
from cred_spray.core.models import Credential, Target
from cred_spray.modules.base import ServiceModule


class POP3Module(ServiceModule):
    name = "pop3"
    default_port = 110
    alternate_ports = [995]

    @staticmethod
    def _server(target: Target, timeout: int, kwargs: dict):
        port = target.port or POP3Module.default_port
        if port != 995:
            return poplib.POP3(target.host, port, timeout=timeout)
        context = ssl.create_default_context(cafile=kwargs.get("ca_bundle"))
        if kwargs.get("insecure"):
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        return poplib.POP3_SSL(target.host, port, timeout=timeout, context=context)

    def test_credential(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> bool:
        if credential.is_hash:
            raise UnsupportedCredentialError("POP3 authentication requires a password, not an NT hash")
        server = self._server(target, timeout, kwargs)
        try:
            server.user(credential.username)
            server.pass_(credential.password)
            return True
        except poplib.error_proto as exc:
            error = str(exc).lower()
            if any(marker in error for marker in ("authentication", "login", "denied", "invalid", "-err")):
                return False
            raise
        finally:
            try:
                server.quit()
            except (poplib.error_proto, OSError):
                pass

    def verify_access(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> str | None:
        server = self._server(target, timeout, kwargs)
        try:
            server.user(credential.username)
            server.pass_(credential.password)
            count, size = server.stat()
            return f"{count} messages ({size} bytes)"
        finally:
            server.quit()
