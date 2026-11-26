import base64
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests

from cred_spray.core.errors import AuthenticationNotRequiredError
from cred_spray.core.models import Credential, Target
from cred_spray.modules.elasticsearch import ElasticsearchModule
from cred_spray.modules.http_basic import HTTPModule


class Handler(BaseHTTPRequestHandler):
    def log_message(self, _format, *_args):
        pass

    def do_GET(self):
        if self.path == "/open":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"public")
            return
        expected = "Basic " + base64.b64encode(b"user:good").decode()
        if self.headers.get("Authorization") == expected:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"private")
        else:
            self.send_response(401)
            self.send_header("WWW-Authenticate", "Basic realm=test")
            self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"welcome user" if "password=good" in body else b"invalid login")


@pytest.fixture(scope="module")
def http_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_http_open_service_is_not_a_credential_hit(http_server):
    host, port = http_server
    with pytest.raises(AuthenticationNotRequiredError):
        HTTPModule().test_credential(
            Target(host, port, "http"), Credential("u", "anything"), url_path="/open"
        )


def test_http_basic_accepts_only_valid_credentials(http_server):
    host, port = http_server
    target = Target(host, port, "http")
    assert HTTPModule().test_credential(target, Credential("user", "good"))
    assert not HTTPModule().test_credential(target, Credential("user", "bad"))


def test_http_form_uses_explicit_success_and_failure_strings(http_server):
    host, port = http_server
    target = Target(host, port, "http")
    options = {
        "url_path": "/login",
        "http_form_data": "username=^USER^&password=^PASS^",
        "success_string": "welcome",
        "failure_string": "invalid",
    }
    assert HTTPModule().test_credential(target, Credential("user", "good"), **options)
    assert not HTTPModule().test_credential(target, Credential("user", "bad"), **options)


def test_http_form_requires_criteria_inside_module(http_server):
    host, port = http_server
    with pytest.raises(ValueError, match="success or failure"):
        HTTPModule().test_credential(
            Target(host, port, "http"),
            Credential("user", "good"),
            http_form_data="username=^USER^&password=^PASS^",
        )


def test_http_tls_verification_option(monkeypatch):
    observed = []

    class Response:
        status_code = 401

    def fake_get(*_args, **kwargs):
        observed.append(kwargs["verify"])
        return Response()

    monkeypatch.setattr(requests, "get", fake_get)
    HTTPModule().test_credential(Target("host", 443, "http"), Credential("u", "p"), ca_bundle="lab-ca.pem")
    assert observed == ["lab-ca.pem", "lab-ca.pem"]


def test_elasticsearch_open_service_is_not_a_hit(monkeypatch):
    class Response:
        status_code = 200

    monkeypatch.setattr(requests, "get", lambda *_args, **_kwargs: Response())
    with pytest.raises(AuthenticationNotRequiredError):
        ElasticsearchModule().test_credential(Target("host", 9200, "elasticsearch"), Credential("u", "p"))
