"""Redis ACL/password authentication with open-access detection."""

import redis

from cred_spray.core.errors import AuthenticationNotRequiredError, UnsupportedCredentialError
from cred_spray.core.models import Credential, Target
from cred_spray.modules.base import ServiceModule


class RedisModule(ServiceModule):
    name = "redis"
    default_port = 6379
    alternate_ports = [6380]

    @staticmethod
    def _client(target: Target, timeout: int, credential: Credential | None = None) -> redis.Redis:
        options = {
            "host": target.host,
            "port": target.port or RedisModule.default_port,
            "socket_timeout": timeout,
            "socket_connect_timeout": timeout,
        }
        if credential is not None:
            options.update(
                password=credential.password,
                username=credential.username or None,
            )
        return redis.Redis(**options)

    def test_credential(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> bool:
        if credential.is_hash:
            raise UnsupportedCredentialError("Redis authentication requires a password, not an NT hash")
        unauthenticated = self._client(target, timeout)
        try:
            if unauthenticated.ping():
                raise AuthenticationNotRequiredError("Redis accepts unauthenticated commands")
        except redis.exceptions.AuthenticationError:
            pass
        except redis.exceptions.ResponseError as exc:
            if "NOAUTH" not in str(exc) and "AUTH" not in str(exc):
                raise
        finally:
            unauthenticated.close()
        client = self._client(target, timeout, credential)
        try:
            return bool(client.ping())
        except redis.exceptions.AuthenticationError:
            return False
        except redis.exceptions.ResponseError as exc:
            if (
                "NOAUTH" in str(exc)
                or "WRONGPASS" in str(exc)
                or "invalid username-password" in str(exc).lower()
            ):
                return False
            raise
        except redis.exceptions.TimeoutError as exc:
            raise TimeoutError("Redis connection timed out") from exc
        except redis.exceptions.ConnectionError as exc:
            raise ConnectionRefusedError("Redis connection failed") from exc
        finally:
            client.close()

    def verify_access(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> str | None:
        client = self._client(target, timeout, credential)
        try:
            info = client.info("server")
            return f"Redis {info.get('redis_version', '?')} on {info.get('os', '?')}"
        finally:
            client.close()
