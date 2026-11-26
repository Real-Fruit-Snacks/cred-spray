import json
import shlex
from pathlib import Path

from cred_spray.core.connect_commands import format_connect_commands
from cred_spray.core.models import Credential, ResultStatus, SprayResult, Target
from cred_spray.core.output import write_json_output


def test_json_preserves_hash_and_counts(tmp_path: Path):
    destination = tmp_path / "results.json"
    result = SprayResult(
        target=Target("host", 445, "smb"),
        credential=Credential("user", "", "A" * 32),
        service="smb",
        status=ResultStatus.SUCCESS,
    )
    write_json_output(str(destination), [result], elapsed=1.25)
    payload = json.loads(destination.read_text(encoding="utf-8"))
    record = payload["all_results"][0]
    assert payload["schema_version"] == 1
    assert record["nthash"] == "A" * 32
    assert record["password"] is None
    assert record["secret_type"] == "nthash"
    assert record["attempted"] is True
    assert payload["summary"]["counts"]["SUCCESS"] == 1


def test_json_masks_hash_and_password(tmp_path: Path):
    destination = tmp_path / "masked.json"
    results = [
        SprayResult(Target("host", 22, "ssh"), Credential("u", "PlainText-Do-Not-Leak"), "ssh"),
        SprayResult(Target("host", 445, "smb"), Credential("u", "", "b" * 32), "smb"),
    ]
    write_json_output(str(destination), results, mask_creds=True)
    text = destination.read_text(encoding="utf-8")
    assert "PlainText-Do-Not-Leak" not in text
    assert "b" * 32 not in text
    payload = json.loads(text)
    assert payload["all_results"][0]["password"] == "***"
    assert payload["all_results"][1]["nthash"] == "***"


def test_mongodb_command_encodes_uri_credentials():
    result = SprayResult(
        Target("host", 27017, "mongodb"),
        Credential("user@example.com", "p@ss:word/with?"),
        "mongodb",
    )
    command = format_connect_commands(result)[0]
    assert "user%40example.com:p%40ss%3Aword%2Fwith%3F" in command
    assert shlex.split(command)[0] == "mongosh"


def test_shell_metacharacters_stay_inside_arguments():
    result = SprayResult(Target("host.example", 22, "ssh"), Credential("user;id", "pw"), "ssh")
    command = format_connect_commands(result)[0]
    arguments = shlex.split(command)
    assert arguments[1] == "user;id@host.example"
    assert ";" not in arguments


def test_ipmi_command_includes_target_port():
    result = SprayResult(Target("host", 1623, "ipmi"), Credential("u", "p"), "ipmi")
    arguments = shlex.split(format_connect_commands(result)[0])
    assert arguments[arguments.index("-p") + 1] == "1623"
