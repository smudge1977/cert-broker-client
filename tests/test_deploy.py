from pathlib import Path

import pytest

from cert_broker_client.deploy import DeploymentError, deploy_nginx


def test_deploy_installs_validated_fullchain(monkeypatch, tmp_path):
    source = tmp_path / "new.pem"
    destination = tmp_path / "site.pem"
    source.write_text("NEW")
    destination.write_text("OLD")
    calls = []
    monkeypatch.setattr("cert_broker_client.deploy.subprocess.run", lambda command, check: calls.append(command))

    deploy_nginx(source, destination, ["nginx", "-s", "reload"], nginx_test=["nginx"])

    assert destination.read_text() == "NEW"
    assert calls == [["nginx", "-t"], ["nginx", "-s", "reload"]]
    assert not destination.with_name(destination.name + ".previous").exists()


@pytest.mark.parametrize("failing_command", [("nginx", "-t"), ("nginx", "-s", "reload")])
def test_deploy_rolls_back_on_validation_or_reload_failure(monkeypatch, tmp_path, failing_command):
    source = tmp_path / "new.pem"
    destination = tmp_path / "site.pem"
    source.write_text("NEW")
    destination.write_text("OLD")

    def run(command, check):
        if tuple(command) == failing_command:
            raise __import__("subprocess").CalledProcessError(1, command)

    monkeypatch.setattr("cert_broker_client.deploy.subprocess.run", run)

    with pytest.raises(DeploymentError):
        deploy_nginx(source, destination, ["nginx", "-s", "reload"], nginx_test=["nginx"])

    assert destination.read_text() == "OLD"
