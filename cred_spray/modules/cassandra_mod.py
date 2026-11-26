"""Apache Cassandra password authentication."""

import warnings

# The driver probes its legacy asyncore backend on Python 3.10/3.11. Keep that
# third-party deprecation from breaking CLI discovery when warnings are errors.
with warnings.catch_warnings():
    warnings.filterwarnings(
        "ignore",
        message=r"The asyncore module is deprecated.*",
        category=DeprecationWarning,
    )
    from cassandra.auth import PlainTextAuthProvider
    from cassandra.cluster import Cluster, NoHostAvailable

from cred_spray.core.errors import AuthenticationNotRequiredError, UnsupportedCredentialError
from cred_spray.core.models import Credential, Target
from cred_spray.modules.base import ServiceModule


class CassandraModule(ServiceModule):
    name = "cassandra"
    default_port = 9042
    alternate_ports = [9142]

    @staticmethod
    def _cluster(target: Target, timeout: int, credential: Credential | None = None) -> Cluster:
        auth = PlainTextAuthProvider(credential.username, credential.password) if credential else None
        return Cluster(
            contact_points=[target.host],
            port=target.port or CassandraModule.default_port,
            auth_provider=auth,
            connect_timeout=timeout,
        )

    @staticmethod
    def _classify_no_host(error: NoHostAvailable, target: Target) -> None:
        text = str(error).lower()
        if "authentication" in text or "credentials" in text or "unauthorized" in text:
            raise ConnectionRefusedError("Cassandra requires authentication") from error
        if "timed out" in text or "timeout" in text:
            raise TimeoutError("Cassandra connection timed out") from error
        raise ConnectionRefusedError(f"Cassandra connection to {target.host} failed") from error

    def test_credential(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> bool:
        if credential.is_hash:
            raise UnsupportedCredentialError("Cassandra authentication requires a password, not an NT hash")
        unauthenticated = self._cluster(target, timeout)
        try:
            session = unauthenticated.connect()
            session.shutdown()
        except NoHostAvailable as exc:
            text = str(exc).lower()
            if not any(marker in text for marker in ("authentication", "credentials", "unauthorized")):
                self._classify_no_host(exc, target)
        else:
            raise AuthenticationNotRequiredError("Cassandra accepts unauthenticated sessions")
        finally:
            unauthenticated.shutdown()
        cluster = self._cluster(target, timeout, credential)
        try:
            session = cluster.connect()
            session.shutdown()
            return True
        except NoHostAvailable as exc:
            text = str(exc).lower()
            if "authentication" in text or "credentials" in text or "unauthorized" in text:
                return False
            if "timed out" in text or "timeout" in text:
                raise TimeoutError("Cassandra connection timed out") from exc
            raise ConnectionRefusedError("Cassandra connection failed") from exc
        finally:
            cluster.shutdown()

    def verify_access(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> str | None:
        cluster = self._cluster(target, timeout, credential)
        try:
            session = cluster.connect()
            row = session.execute("SELECT cluster_name, release_version FROM system.local").one()
            session.shutdown()
            return (
                f"cluster={row.cluster_name} version={row.release_version}"
                if row
                else "Cassandra session accepted"
            )
        finally:
            cluster.shutdown()
