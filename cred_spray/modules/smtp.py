"""SMTP AUTH using smtplib with STARTTLS when available."""

import smtplib
import ssl
from contextlib import suppress

from cred_spray.core.errors import UnsupportedCredentialError
from cred_spray.core.models import Credential, Target
from cred_spray.modules.base import ServiceModule


class SMTPModule(ServiceModule):
    name = "smtp"
    default_port = 587
    alternate_ports = [25, 465, 2525]

    @staticmethod
    def _server(target: Target, timeout: int, kwargs: dict):
        port = target.port or SMTPModule.default_port
        context = ssl.create_default_context(cafile=kwargs.get("ca_bundle"))
        if kwargs.get("insecure"):
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        if port == 465:
            return smtplib.SMTP_SSL(target.host, port, timeout=timeout, context=context)
        server = smtplib.SMTP(target.host, port, timeout=timeout)
        with suppress(smtplib.SMTPNotSupportedError):
            server.starttls(context=context)
        return server

    def test_credential(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> bool:
        if credential.is_hash:
            raise UnsupportedCredentialError("SMTP AUTH requires a password, not an NT hash")
        server = self._server(target, timeout, kwargs)
        try:
            server.login(credential.username, credential.password)
            return True
        except smtplib.SMTPAuthenticationError:
            return False
        except smtplib.SMTPNotSupportedError as exc:
            raise RuntimeError(
                f"SMTP server {target.host}:{target.port or self.default_port} does not support AUTH"
            ) from exc
        finally:
            try:
                server.quit()
            except (smtplib.SMTPException, OSError):
                pass

    def verify_access(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> str | None:
        server = self._server(target, timeout, kwargs)
        try:
            server.login(credential.username, credential.password)
            _code, message = server.ehlo()
            banner = message.decode("utf-8", errors="replace").splitlines()[0] if message else "?"
            return f"SMTP banner={banner}"
        finally:
            server.quit()
