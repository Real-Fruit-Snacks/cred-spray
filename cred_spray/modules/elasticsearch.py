"""Elasticsearch REST API authentication."""

import requests

from cred_spray.core.errors import AuthenticationNotRequiredError
from cred_spray.core.models import Credential, Target
from cred_spray.modules.base import ServiceModule
from cred_spray.modules.http_basic import _host_for_url, _verify_option


class ElasticsearchModule(ServiceModule):
    name = "elasticsearch"
    default_port = 9200
    alternate_ports = [9201, 9243]

    @staticmethod
    def _schemes(kwargs: dict) -> tuple[str, ...]:
        configured = kwargs.get("http_scheme", "auto")
        return (configured,) if configured != "auto" else ("https", "http")

    def test_credential(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> bool:
        port = target.port or self.default_port
        connection_errors = []
        for scheme in self._schemes(kwargs):
            url = f"{scheme}://{_host_for_url(target.host)}:{port}/"
            try:
                unauthenticated = requests.get(url, timeout=timeout, verify=_verify_option(kwargs))
                if unauthenticated.status_code == 200:
                    raise AuthenticationNotRequiredError(
                        "Elasticsearch API is accessible without credentials"
                    )
                if unauthenticated.status_code not in {401, 403}:
                    raise RuntimeError(
                        f"Elasticsearch returned unexpected unauthenticated status {unauthenticated.status_code}"
                    )
                response = requests.get(
                    url,
                    auth=(credential.username, credential.password),
                    timeout=timeout,
                    verify=_verify_option(kwargs),
                )
                if response.status_code == 200:
                    self._verified_url = url
                    return True
                if response.status_code in {401, 403}:
                    return False
                raise RuntimeError(
                    f"Elasticsearch returned unexpected authenticated status {response.status_code}"
                )
            except AuthenticationNotRequiredError:
                raise
            except requests.Timeout as exc:
                raise TimeoutError(f"Elasticsearch connection to {target.host}:{port} timed out") from exc
            except requests.ConnectionError as exc:
                connection_errors.append(str(exc))
        raise ConnectionRefusedError(
            f"could not connect to Elasticsearch at {target.host}:{port} using {', '.join(self._schemes(kwargs))}"
        ) from (connection_errors[-1] if connection_errors else None)

    def verify_access(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> str | None:
        url = getattr(self, "_verified_url", None)
        if not url:
            return None
        response = requests.get(
            url,
            auth=(credential.username, credential.password),
            timeout=timeout,
            verify=_verify_option(kwargs),
        )
        data = response.json()
        return (
            f"node={data.get('name', '?')} cluster={data.get('cluster_name', '?')} "
            f"version={data.get('version', {}).get('number', '?')}"
        )
