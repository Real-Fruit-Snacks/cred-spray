"""MongoDB SCRAM authentication with open-access detection."""

from pymongo import MongoClient
from pymongo.errors import ConnectionFailure, OperationFailure, ServerSelectionTimeoutError

from cred_spray.core.errors import AuthenticationNotRequiredError, UnsupportedCredentialError
from cred_spray.core.models import Credential, Target
from cred_spray.modules.base import ServiceModule


class MongoDBModule(ServiceModule):
    name = "mongodb"
    default_port = 27017
    alternate_ports = [27018, 27019]

    @staticmethod
    def _client(target: Target, timeout: int, credential: Credential | None = None) -> MongoClient:
        options = {
            "host": target.host,
            "port": target.port or MongoDBModule.default_port,
            "serverSelectionTimeoutMS": int(timeout * 1000),
            "connectTimeoutMS": int(timeout * 1000),
            "socketTimeoutMS": int(timeout * 1000),
        }
        if credential is not None:
            options.update(username=credential.username, password=credential.password, authSource="admin")
        return MongoClient(**options)

    def test_credential(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> bool:
        if credential.is_hash:
            raise UnsupportedCredentialError("MongoDB SCRAM requires a password, not an NT hash")
        unauthenticated = self._client(target, timeout)
        try:
            unauthenticated.list_database_names()
        except OperationFailure as exc:
            if exc.code not in {13, 18} and "unauthorized" not in str(exc).lower():
                raise
        else:
            raise AuthenticationNotRequiredError("MongoDB accepts unauthenticated commands")
        finally:
            unauthenticated.close()
        client = self._client(target, timeout, credential)
        try:
            client.admin.command("ping")
            return True
        except OperationFailure as exc:
            if exc.code == 18 or "Authentication failed" in str(exc):
                return False
            raise
        except ServerSelectionTimeoutError as exc:
            raise TimeoutError(
                f"MongoDB connection to {target.host}:{target.port or self.default_port} timed out"
            ) from exc
        except ConnectionFailure as exc:
            if "timed out" in str(exc).lower():
                raise TimeoutError("MongoDB connection timed out") from exc
            raise
        finally:
            client.close()

    def verify_access(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> str | None:
        client = self._client(target, timeout, credential)
        try:
            info = client.server_info()
            databases = client.list_database_names()
            return f"version={info.get('version', '?')} dbs={','.join(databases)}"
        finally:
            client.close()
