import io
import threading
from urllib.parse import quote_plus

import pytest
from rich.console import Console

from cred_spray.core.engine import SprayEngine
from cred_spray.core.errors import AccountLockedError, AuthenticationNotRequiredError
from cred_spray.core.models import Credential, ResultStatus, Target
from cred_spray.core.planner import build_endpoints, deduplicate_targets
from cred_spray.modules.base import ServiceModule


class FakeModule(ServiceModule):
    name = "fake"
    default_port = 1234
    outcomes = []
    calls = []
    active = set()
    lock = threading.Lock()

    def test_credential(self, target, credential, timeout=5, **kwargs):
        with self.lock:
            assert target.port not in self.active
            self.active.add(target.port)
            self.calls.append((target.host, target.port, credential.username))
        try:
            outcome = self.outcomes.pop(0)
            if isinstance(outcome, BaseException):
                raise outcome
            return outcome
        finally:
            with self.lock:
                self.active.remove(target.port)


@pytest.fixture
def console():
    return Console(file=io.StringIO(), force_terminal=False, width=160)


@pytest.fixture(autouse=True)
def reset_fake():
    FakeModule.outcomes = []
    FakeModule.calls = []
    FakeModule.active = set()


def test_planner_preserves_distinct_service_ports():
    targets = [
        Target("host", 443, "fake"),
        Target("host", 8443, "fake"),
        Target("host", 443, "fake"),
    ]
    endpoints = build_endpoints(targets, {"fake": FakeModule})
    assert [endpoint.target.port for endpoint in endpoints] == [443, 8443]
    assert len(deduplicate_targets(targets)) == 2


def test_planner_infers_only_matching_protocol_for_bare_port():
    class OtherModule(FakeModule):
        name = "other"
        default_port = 4321
        alternate_ports = []

    endpoints = build_endpoints([Target("host", 1234)], {"fake": FakeModule, "other": OtherModule})
    assert [(endpoint.service, endpoint.target.port) for endpoint in endpoints] == [("fake", 1234)]
    assert build_endpoints([Target("host", 9999)], {"fake": FakeModule}) == []


def test_engine_records_success_failure_open_and_errors(console):
    FakeModule.outcomes = [True, False, AuthenticationNotRequiredError("open"), ConnectionRefusedError()]
    engine = SprayEngine(threads=1, console=console)
    results = engine.spray(
        [Target("host", 1234, "fake")],
        [Credential(str(index), "pw") for index in range(4)],
        {"fake": FakeModule},
    )
    assert [item.status for item in results] == [
        ResultStatus.SUCCESS,
        ResultStatus.FAILURE,
        ResultStatus.OPEN,
        ResultStatus.ERROR,
    ]
    assert all(item.attempted for item in results)


def test_engine_sequences_credentials_per_endpoint(console):
    FakeModule.outcomes = [True, True, True, True]
    engine = SprayEngine(threads=2, console=console)
    results = engine.spray(
        [Target("host", 1234, "fake"), Target("host", 1235, "fake")],
        [Credential("a", "pw"), Credential("b", "pw")],
        {"fake": FakeModule},
    )
    assert len(results) == 4
    assert len(FakeModule.calls) == 4


def test_stop_on_success_marks_remaining_work_skipped(console):
    FakeModule.outcomes = [True]
    engine = SprayEngine(threads=1, stop_on_success=True, console=console)
    results = engine.spray(
        [Target("host", 1234, "fake")],
        [Credential("a", "pw"), Credential("b", "pw")],
        {"fake": FakeModule},
    )
    assert [item.status for item in results] == [ResultStatus.SUCCESS, ResultStatus.SKIPPED]
    assert not results[1].attempted


def test_failure_budget_stops_new_attempts(console):
    FakeModule.outcomes = [False]
    engine = SprayEngine(threads=1, fail_limit=1, console=console)
    results = engine.spray(
        [Target("host", 1234, "fake"), Target("host", 1235, "fake")],
        [Credential("a", "pw"), Credential("b", "pw")],
        {"fake": FakeModule},
    )
    assert sum(item.status == ResultStatus.FAILURE for item in results) == 1
    assert sum(item.status == ResultStatus.SKIPPED for item in results) == 3
    assert len(FakeModule.calls) == 1


def test_consecutive_timeouts_skip_only_matching_endpoint(console):
    FakeModule.outcomes = [TimeoutError(), TimeoutError(), False, False, False]
    engine = SprayEngine(threads=1, endpoint_skip_after=2, console=console)
    results = engine.spray(
        [Target("host", 1234, "fake"), Target("host", 1235, "fake")],
        [Credential("a", "pw"), Credential("b", "pw"), Credential("c", "pw")],
        {"fake": FakeModule},
    )
    first = [item for item in results if item.target.port == 1234]
    second = [item for item in results if item.target.port == 1235]
    assert [item.status for item in first] == [
        ResultStatus.TIMEOUT,
        ResultStatus.TIMEOUT,
        ResultStatus.SKIPPED,
    ]
    assert [item.status for item in second] == [ResultStatus.FAILURE] * 3


def test_lockout_skips_same_account_on_other_endpoint(console):
    FakeModule.outcomes = [AccountLockedError("locked")]
    engine = SprayEngine(threads=1, console=console)
    results = engine.spray(
        [Target("host", 1234, "fake"), Target("host", 1235, "fake")],
        [Credential("User", "pw")],
        {"fake": FakeModule},
    )
    assert [item.status for item in results] == [ResultStatus.LOCKED, ResultStatus.SKIPPED]


def test_errors_redact_raw_and_encoded_secrets(console):
    secret = "p@ss word"
    FakeModule.outcomes = [RuntimeError(f"bad {secret}; encoded={quote_plus(secret)}")]
    engine = SprayEngine(threads=1, console=console)
    result = engine.spray([Target("host", 1234, "fake")], [Credential("u", secret)], {"fake": FakeModule})[0]
    assert result.status == ResultStatus.ERROR
    assert secret not in result.message
    assert quote_plus(secret) not in result.message
    assert "bad" in result.message


def test_invalid_engine_limits():
    with pytest.raises(ValueError):
        SprayEngine(threads=0)
    with pytest.raises(ValueError):
        SprayEngine(timeout=0)
