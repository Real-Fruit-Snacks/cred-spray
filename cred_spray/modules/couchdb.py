"""CouchDB session authentication with open-access detection."""

import requests

from cred_spray.core.errors import AuthenticationNotRequiredError, UnsupportedCredentialError
from cred_spray.core.models import Credential, Target
from cred_spray.modules.base import ServiceModule
from cred_spray.modules.http_basic import _host_for_url, _scheme, _verify_option


class CouchDBModule(ServiceModule):
    name = "couchdb"
    default_port = 5984
    alternate_ports = [6984]

    def test_credential(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> bool:
        if credential.is_hash:
            raise UnsupportedCredentialError("CouchDB authentication requires a password, not an NT hash")
        port = target.port or self.default_port
        base = f"{_scheme(target, port, kwargs)}://{_host_for_url(target.host)}:{port}"
        try:
            unauthenticated = requests.get(f"{base}/_all_dbs", timeout=timeout, verify=_verify_option(kwargs))
            if unauthenticated.status_code == 200:
                raise AuthenticationNotRequiredError("CouchDB databases are listable without credentials")
            if unauthenticated.status_code not in {401, 403}:
                raise RuntimeError(f"CouchDB returned unexpected status {unauthenticated.status_code}")
            response = requests.post(
                f"{base}/_session",
                json={"name": credential.username, "password": credential.password},
                timeout=timeout,
                verify=_verify_option(kwargs),
            )
            if response.status_code == 200:
                return bool(response.json().get("ok"))
            if response.status_code in {401, 403}:
                return False
            raise RuntimeError(f"CouchDB session request returned status {response.status_code}")
        except requests.Timeout as exc:
            raise TimeoutError(f"CouchDB connection to {target.host}:{port} timed out") from exc
        except requests.ConnectionError as exc:
            raise ConnectionRefusedError(f"CouchDB connection to {target.host}:{port} failed") from exc

    def verify_access(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> str | None:
        port = target.port or self.default_port
        base = f"{_scheme(target, port, kwargs)}://{_host_for_url(target.host)}:{port}"
        verify = _verify_option(kwargs)
        info = requests.get(
            f"{base}/", auth=(credential.username, credential.password), timeout=timeout, verify=verify
        )
        databases = requests.get(
            f"{base}/_all_dbs",
            auth=(credential.username, credential.password),
            timeout=timeout,
            verify=verify,
        )
        version = info.json().get("version", "?") if info.status_code == 200 else "?"
        if databases.status_code == 200:
            names = databases.json()
            return f"version={version} dbs({len(names)})={','.join(names[:10])}"
        return f"version={version}"
