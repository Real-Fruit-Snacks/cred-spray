import socket

from click.testing import CliRunner

from cred_spray.cli import _select_modules, main


def test_dry_run_never_scans_discovers_or_sprays(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("network or live execution was reached")

    monkeypatch.setattr("cred_spray.cli.run_nmap_scan", forbidden)
    monkeypatch.setattr("cred_spray.cli.load_scan_cache", forbidden)
    monkeypatch.setattr("cred_spray.cli._discover_domains", forbidden)
    monkeypatch.setattr("cred_spray.cli.SprayEngine.spray", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    result = CliRunner().invoke(
        main,
        ["-t", "192.0.2.1:22:ssh", "-u", "user", "-p", "pw", "--dry-run", "--no-banner"],
    )
    assert result.exit_code == 0, result.output
    assert "DRY RUN" in result.output
    assert "192.0.2.1:22" in result.output


def test_max_attempts_rejects_oversized_plan():
    result = CliRunner().invoke(
        main,
        [
            "-t",
            "host:22:ssh",
            "-u",
            "u",
            "-p",
            "p",
            "--dry-run",
            "--no-banner",
            "--max-attempts",
            "1",
            "-t",
            "host:2222:ssh",
        ],
    )
    assert result.exit_code == 1
    assert "above --max-attempts 1" in result.output


def test_form_login_requires_response_criterion():
    result = CliRunner().invoke(
        main,
        [
            "-t",
            "host:80:http",
            "-u",
            "u",
            "-p",
            "p",
            "--dry-run",
            "--no-banner",
            "--http-form-data",
            "username=^USER^&password=^PASS^",
        ],
    )
    assert result.exit_code == 2
    assert "form login requires" in result.output


def test_insecure_and_ca_bundle_are_mutually_exclusive():
    result = CliRunner().invoke(
        main,
        ["-t", "host", "-u", "u", "-p", "p", "--dry-run", "--insecure", "--ca-bundle", "ca.pem"],
    )
    assert result.exit_code == 2
    assert "mutually exclusive" in result.output


def test_nxc_selection_does_not_fall_back_to_native_class():
    native = type("Native", (), {"name": "ssh", "default_port": 22})
    try:
        _select_modules([], {"ssh": native}, "ssh", True)
    except Exception as exc:
        assert "NetExec backend for ssh is unavailable" in str(exc)
    else:
        raise AssertionError("missing NetExec backend was silently replaced")


def test_version_and_module_listing():
    runner = CliRunner()
    version = runner.invoke(main, ["--version"])
    assert version.exit_code == 0
    assert "1.0.0" in version.output
    listing = runner.invoke(main, ["--list-modules"])
    assert listing.exit_code == 0
    assert "ssh\t22" in listing.output
