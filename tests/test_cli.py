import pytest

from cert_broker_client.cli import main


def test_cli_help_uses_standalone_name(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--help"])

    assert exc.value.code == 0
    output = capsys.readouterr().out
    assert "usage: cert-broker-client" in output
    assert "request" in output
    assert "deploy-nginx" in output


def test_request_requires_configuration(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["request"])

    assert exc.value.code == 2
    assert "--broker-url" in capsys.readouterr().err