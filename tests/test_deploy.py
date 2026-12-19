from pathlib import Path
import subprocess

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from cert_broker_client.deploy import DeploymentError, deploy_nginx, deploy_nginx_pair
from tests.conftest import cert_pem


def test_deploy_installs_validated_fullchain(monkeypatch, tmp_path):
    source = tmp_path / "new.pem"
    destination = tmp_path / "site.pem"
    source.write_text("NEW")
    destination.write_text("OLD")
    calls = []
    monkeypatch.setattr("cert_broker_client.deploy.subprocess.run", lambda command, check, **kwargs: calls.append(command))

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

    def run(command, check, **kwargs):
        if tuple(command) == failing_command:
            raise __import__("subprocess").CalledProcessError(1, command)

    monkeypatch.setattr("cert_broker_client.deploy.subprocess.run", run)

    with pytest.raises(DeploymentError):
        deploy_nginx(source, destination, ["nginx", "-s", "reload"], nginx_test=["nginx"])

    assert destination.read_text() == "OLD"


def test_deploy_preserves_destination_when_source_is_missing(tmp_path):
    destination = tmp_path / "site.pem"
    destination.write_text("OLD")

    with pytest.raises(FileNotFoundError):
        deploy_nginx(tmp_path / "missing.pem", destination, ["nginx", "-s", "reload"])

    assert destination.read_text() == "OLD"


def _write_pair(directory: Path, key, content=None):
    directory.mkdir()
    fullchain = directory / "fullchain.pem"
    service_key = directory / "privkey.pem"
    fullchain.write_text(content or cert_pem(key))
    service_key.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return fullchain, service_key


def test_deploy_nginx_pair_atomically_switches_certificate_and_key(monkeypatch, key, tmp_path):
    fullchain, service_key = _write_pair(tmp_path / "source", key)
    deployment_dir = tmp_path / "site"
    deployment_dir.mkdir()
    stale_staging = deployment_dir / ".staging-orphan"
    stale_staging.mkdir()
    (stale_staging / "privkey.pem").write_text("stale")
    stale_link = deployment_dir / ".current-orphan"
    stale_link.symlink_to("version-missing")
    calls = []
    monkeypatch.setattr("cert_broker_client.deploy.subprocess.run", lambda command, check, **kwargs: calls.append(command))

    deploy_nginx_pair(
        fullchain,
        service_key,
        deployment_dir,
        ["nginx", "-s", "reload"],
        nginx_test=["nginx"],
    )

    current = deployment_dir / "current"
    assert current.is_symlink()
    assert (current / "fullchain.pem").read_text() == fullchain.read_text()
    assert (current / "privkey.pem").read_bytes() == service_key.read_bytes()
    assert (current / "privkey.pem").stat().st_mode & 0o777 == 0o600
    assert calls == [["nginx", "-t"], ["nginx", "-s", "reload"]]
    assert not stale_staging.exists()
    assert not stale_link.is_symlink()


@pytest.mark.parametrize("failing_command", [("nginx", "-t"), ("nginx", "-s", "reload")])
def test_deploy_nginx_pair_restores_previous_version(monkeypatch, key, tmp_path, failing_command):
    old_fullchain, old_key = _write_pair(tmp_path / "old", key)
    new_key = ec.generate_private_key(ec.SECP256R1())
    new_fullchain, new_key_path = _write_pair(tmp_path / "new", new_key)
    deployment_dir = tmp_path / "site"
    monkeypatch.setattr("cert_broker_client.deploy.subprocess.run", lambda command, check, **kwargs: None)
    deploy_nginx_pair(old_fullchain, old_key, deployment_dir, ["nginx", "-s", "reload"], nginx_test=["nginx"])
    old_target = (deployment_dir / "current").readlink()

    def run(command, check, **kwargs):
        if tuple(command) == failing_command:
            raise subprocess.CalledProcessError(1, command)

    monkeypatch.setattr("cert_broker_client.deploy.subprocess.run", run)
    with pytest.raises(DeploymentError):
        deploy_nginx_pair(
            new_fullchain,
            new_key_path,
            deployment_dir,
            ["nginx", "-s", "reload"],
            nginx_test=["nginx"],
        )

    current = deployment_dir / "current"
    assert current.is_symlink()
    assert current.readlink() == old_target
    assert (current / "fullchain.pem").read_text() == old_fullchain.read_text()
    assert (current / "privkey.pem").read_bytes() == old_key.read_bytes()


def test_deploy_nginx_pair_rejects_mismatched_key_before_activation(key, tmp_path):
    fullchain, _ = _write_pair(tmp_path / "source", key)
    wrong_key = ec.generate_private_key(ec.SECP256R1())
    wrong_key_path = tmp_path / "wrong.key"
    wrong_key_path.write_bytes(
        wrong_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    deployment_dir = tmp_path / "site"

    with pytest.raises(DeploymentError, match="does not match"):
        deploy_nginx_pair(fullchain, wrong_key_path, deployment_dir, ["nginx", "-s", "reload"])

    assert not (deployment_dir / "current").exists()


def test_deploy_nginx_pair_retains_active_and_recent_versions(monkeypatch, key, tmp_path):
    deployment_dir = tmp_path / "site"
    monkeypatch.setattr("cert_broker_client.deploy.subprocess.run", lambda command, check, **kwargs: None)

    for index in range(4):
        service_key = key if index == 0 else ec.generate_private_key(ec.SECP256R1())
        fullchain, key_path = _write_pair(tmp_path / f"source-{index}", service_key)
        deploy_nginx_pair(
            fullchain,
            key_path,
            deployment_dir,
            ["nginx", "-s", "reload"],
            nginx_test=["nginx"],
            retain_versions=2,
        )

    versions = list(deployment_dir.glob("version-*"))
    active = (deployment_dir / "current").readlink()
    assert len(versions) == 2
    assert (deployment_dir / active).is_dir()
