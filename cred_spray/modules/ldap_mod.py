"""LDAP simple and NTLM bind authentication."""

import ssl

import ldap3
from ldap3.core.exceptions import LDAPBindError, LDAPSocketOpenError

from cred_spray.core.errors import AccountLockedError
from cred_spray.core.models import Credential, Target
from cred_spray.modules.base import ServiceModule


def _bind_result(connection: ldap3.Connection) -> bool:
    if connection.bind():
        return True
    result = connection.result or {}
    diagnostic = str(result.get("diagnostic_message", ""))
    normalized = diagnostic.lower().replace(" ", "_").replace("-", "_")
    lockout_markers = ("data_775", "data_533", "data_532", "account_locked", "account_is_disabled")
    if any(marker in normalized for marker in lockout_markers):
        raise AccountLockedError("LDAP server reported a locked, disabled, or expired account")
    if (
        result.get("result") == 49
        or "invalid_credentials" in normalized
        or "invalid credentials" in diagnostic.lower()
    ):
        return False
    description = result.get("description", "unknown")
    raise RuntimeError(f"LDAP bind failed: {description}: {diagnostic or 'no diagnostic message'}")


class LDAPModule(ServiceModule):
    name = "ldap"
    default_port = 389
    alternate_ports = [636, 3268, 3269]

    @staticmethod
    def _connection(target: Target, credential: Credential, timeout: int, kwargs: dict, get_info=ldap3.NONE):
        port = target.port or LDAPModule.default_port
        domain = kwargs.get("domain", "")
        username = credential.username
        if domain and "\\" not in username and "@" not in username:
            username = f"{domain}\\{username}"
        if credential.is_hash and "\\" not in username:
            username = f".\\{username}"
        tls = None
        if port in {636, 3269}:
            tls = ldap3.Tls(
                validate=ssl.CERT_NONE if kwargs.get("insecure") else ssl.CERT_REQUIRED,
                ca_certs_file=kwargs.get("ca_bundle"),
            )
        server = ldap3.Server(
            target.host,
            port=port,
            use_ssl=port in {636, 3269},
            tls=tls,
            get_info=get_info,
            connect_timeout=timeout,
        )
        if credential.is_hash:
            return ldap3.Connection(
                server,
                user=username,
                password=f"aad3b435b51404eeaad3b435b51404ee:{credential.nthash}",
                authentication=ldap3.NTLM,
                receive_timeout=timeout,
            ), server
        return ldap3.Connection(
            server,
            user=username,
            password=credential.password,
            authentication=ldap3.NTLM if "\\" in username else ldap3.SIMPLE,
            receive_timeout=timeout,
        ), server

    def test_credential(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> bool:
        connection = None
        try:
            connection, _server = self._connection(target, credential, timeout, kwargs)
            return _bind_result(connection)
        except LDAPBindError as exc:
            error = str(exc).lower()
            if any(marker in error for marker in ("775", "locked", "disabled")):
                raise AccountLockedError("LDAP server rejected a locked or disabled account") from exc
            return False
        except LDAPSocketOpenError as exc:
            if "timed out" in str(exc).lower() or "timeout" in str(exc).lower():
                raise TimeoutError("LDAP connection timed out") from exc
            raise
        finally:
            if connection is not None:
                connection.unbind()

    def verify_access(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> str | None:
        connection, server = self._connection(target, credential, timeout, kwargs, get_info=ldap3.ALL)
        try:
            if not _bind_result(connection):
                return None
            info = server.info
            return f"namingContexts={info.naming_contexts}" if info else "LDAP bind successful"
        finally:
            connection.unbind()
