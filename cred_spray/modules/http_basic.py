"""HTTP Basic and explicit-criterion form authentication."""

from urllib.parse import unquote_plus

import requests

from cred_spray.core.errors import AuthenticationNotRequiredError
from cred_spray.core.models import Credential, Target
from cred_spray.modules.base import ServiceModule


def _host_for_url(host: str) -> str:
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


def _verify_option(kwargs: dict) -> bool | str:
    if kwargs.get("insecure"):
        return False
    return kwargs.get("ca_bundle") or True


def _scheme(target: Target, port: int, kwargs: dict) -> str:
    configured = kwargs.get("http_scheme", "auto")
    if configured != "auto":
        return configured
    if target.nmap_service == "https":
        return "https"
    return "https" if port in {443, 8443} else "http"


class HTTPModule(ServiceModule):
    name = "http"
    default_port = 80
    alternate_ports = [443, 8080, 8443, 8000, 8888]

    def test_credential(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> bool:
        port = target.port or self.default_port
        path = kwargs.get("url_path", "/")
        if not path.startswith("/"):
            raise ValueError("HTTP url_path must start with '/'")
        url = f"{_scheme(target, port, kwargs)}://{_host_for_url(target.host)}:{port}{path}"
        try:
            if kwargs.get("http_form_data"):
                return self._try_form_login(url, credential, timeout, kwargs)
            return self._try_basic_auth(url, credential, timeout, kwargs)
        except requests.Timeout as exc:
            raise TimeoutError(f"HTTP request to {url} timed out") from exc
        except requests.ConnectionError as exc:
            if "timed out" in str(exc).lower():
                raise TimeoutError(f"HTTP request to {url} timed out") from exc
            raise ConnectionRefusedError(f"HTTP connection to {url} failed") from exc

    @staticmethod
    def _try_basic_auth(url: str, credential: Credential, timeout: int, kwargs: dict) -> bool:
        verify = _verify_option(kwargs)
        unauthenticated = requests.get(url, timeout=timeout, verify=verify, allow_redirects=True)
        if 200 <= unauthenticated.status_code < 400:
            raise AuthenticationNotRequiredError("HTTP endpoint is accessible without credentials")
        if unauthenticated.status_code not in {401, 403}:
            raise RuntimeError(
                f"HTTP endpoint returned unexpected unauthenticated status {unauthenticated.status_code}"
            )
        response = requests.get(
            url,
            auth=(credential.username, credential.password),
            timeout=timeout,
            verify=verify,
            allow_redirects=True,
        )
        if response.status_code in {401, 403}:
            return False
        if 200 <= response.status_code < 400:
            return True
        raise RuntimeError(f"HTTP endpoint returned unexpected authenticated status {response.status_code}")

    @staticmethod
    def _try_form_login(url: str, credential: Credential, timeout: int, kwargs: dict) -> bool:
        template = kwargs["http_form_data"]
        success_string = kwargs.get("success_string")
        failure_string = kwargs.get("failure_string")
        if not success_string and not failure_string:
            raise ValueError("form login requires a success or failure response string")
        if "^USER^" not in template or "^PASS^" not in template:
            raise ValueError("HTTP form template must contain ^USER^ and ^PASS^")
        data = {}
        for pair in template.split("&"):
            if "=" not in pair:
                raise ValueError("HTTP form fields must use key=value syntax")
            key, value = pair.split("=", 1)
            key = (
                unquote_plus(key)
                .replace("^USER^", credential.username)
                .replace("^PASS^", credential.password)
            )
            value = (
                unquote_plus(value)
                .replace("^USER^", credential.username)
                .replace("^PASS^", credential.password)
            )
            data[key] = value
        response = requests.post(
            url,
            data=data,
            timeout=timeout,
            verify=_verify_option(kwargs),
            allow_redirects=True,
        )
        if failure_string and failure_string in response.text:
            return False
        if success_string and success_string in response.text:
            return True
        if success_string and failure_string:
            raise RuntimeError("HTTP form response matched neither success nor failure criteria")
        if success_string:
            return False
        return True

    def verify_access(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> str | None:
        port = target.port or self.default_port
        url = f"{_scheme(target, port, kwargs)}://{_host_for_url(target.host)}:{port}{kwargs.get('url_path', '/')}"
        if kwargs.get("http_form_data"):
            return "HTTP form response matched the configured success criteria"
        response = requests.get(
            url,
            auth=(credential.username, credential.password),
            timeout=timeout,
            verify=_verify_option(kwargs),
            allow_redirects=True,
        )
        lowered = response.text.lower()
        title = ""
        if "<title>" in lowered and "</title>" in lowered:
            start = lowered.index("<title>") + 7
            end = lowered.index("</title>", start)
            title = response.text[start:end].strip()
        return f"HTTP {response.status_code} title={title}" if title else f"HTTP {response.status_code}"
