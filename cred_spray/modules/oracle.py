"""Oracle Database authentication using python-oracledb thin mode."""

import oracledb

from cred_spray.core.errors import AccountLockedError, UnsupportedCredentialError
from cred_spray.core.models import Credential, Target
from cred_spray.modules.base import ServiceModule


class OracleModule(ServiceModule):
    name = "oracle"
    default_port = 1521
    alternate_ports = [1522]

    @staticmethod
    def _connect(target: Target, credential: Credential, timeout: int, kwargs: dict):
        if credential.is_hash:
            raise UnsupportedCredentialError("Oracle module does not support NT-hash authentication")
        port = target.port or OracleModule.default_port
        service_name = kwargs.get("oracle_sid", "ORCL")
        dsn = oracledb.makedsn(target.host, port, service_name=service_name)
        return oracledb.connect(
            user=credential.username,
            password=credential.password,
            dsn=dsn,
            tcp_connect_timeout=timeout,
        )

    def test_credential(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> bool:
        try:
            connection = self._connect(target, credential, timeout, kwargs)
            connection.close()
            return True
        except oracledb.DatabaseError as exc:
            error = str(exc).lower()
            if "ora-01017" in error:
                return False
            if "ora-28000" in error or "ora-28001" in error:
                raise AccountLockedError("Oracle reported a locked account or expired password") from exc
            if "timed out" in error or "timeout" in error or "dpy-3010" in error:
                raise TimeoutError("Oracle connection timed out") from exc
            if "connection refused" in error or "dpy-6005" in error:
                raise ConnectionRefusedError("Oracle connection failed") from exc
            raise

    def verify_access(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> str | None:
        connection = self._connect(target, credential, timeout, kwargs)
        try:
            cursor = connection.cursor()
            cursor.execute("SELECT user, ora_database_name, banner FROM v$version WHERE ROWNUM = 1")
            row = cursor.fetchone()
            cursor.close()
            return f"user={row[0]} db={row[1]} {row[2]}" if row else "Oracle authentication accepted"
        finally:
            connection.close()
