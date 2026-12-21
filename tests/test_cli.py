import json
import pytest

from cert_broker_client.cli import _write_fullchain, main


def test_cli_help_uses_standalone_name(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--help"])

    assert exc.value.code == 0
    output = capsys.readouterr().out
    assert "usage: cert-broker-client" in output
    assert "request" in output
    assert "deploy-nginx" in output
    assert "deploy-nginx-pair" in output


def test_request_requires_configuration(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["request"])

    assert exc.value.code == 2
    captured = capsys.readouterr()
    assert "--broker-url" in captured.out
    assert json.loads(captured.err)["outcome"] == "failure"


def test_fullchain_output_preserves_existing_file_if_activation_fails(monkeypatch, tmp_path):
    destination = tmp_path / "site" / "fullchain.pem"
    destination.parent.mkdir()
    destination.write_text("OLD")

    def fail_replace(source, target):
        raise OSError("activation failed")

    monkeypatch.setattr("cert_broker_client.cli.os.replace", fail_replace)
    with pytest.raises(OSError, match="activation failed"):
        _write_fullchain(destination, "NEW")

    assert destination.read_text() == "OLD"


def test_renew_configuration_failure_has_failure_event_and_nonzero_status(capsys):
    status = main(["renew"])

    captured = capsys.readouterr()
    events = [json.loads(line) for line in captured.err.splitlines()]
    assert status == 1
    assert "provide --config" in captured.out
    assert events[-1]["event"] == "cli.operation.completed"
    assert events[-1]["outcome"] == "failure"
    assert events[-1]["exit_status"] == 1


def test_renew_rejects_cli_validation_hook_with_manifest(capsys):
    status = main(
        [
            "renew",
            "--config",
            "client.toml",
            "--validation-command",
            "validate-service --strict",
        ]
    )

    captured = capsys.readouterr()
    assert status == 1
    assert "--config cannot be combined" in captured.out
    assert json.loads(captured.err.splitlines()[-1])["outcome"] == "failure"