import json
import fcntl
from pathlib import Path
import subprocess
from threading import Event, Thread, current_thread

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from cert_broker_client.deploy import (
    DeploymentError,
    _recover_deployment_transaction,
    _write_transaction,
    deploy_nginx,
    deploy_nginx_pair,
)
from cert_broker_client.events import event_scope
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


def test_deploy_nginx_pair_runs_generic_argv_hooks_with_deployment_context(
    monkeypatch, key, tmp_path
):
    fullchain, service_key = _write_pair(tmp_path / "source", key)
    deployment_dir = tmp_path / "site"
    calls = []

    def run(command, check, **kwargs):
        calls.append((command, kwargs))

    monkeypatch.setattr("cert_broker_client.deploy.subprocess.run", run)
    deploy_nginx_pair(
        fullchain,
        service_key,
        deployment_dir,
        ["/usr/local/bin/reload-service", "--safe"],
        validation_command=["/usr/local/bin/validate-service", "--strict"],
        request_id="req-hook",
        name="site.example.com",
    )

    assert [command for command, _ in calls] == [
        ["/usr/local/bin/validate-service", "--strict"],
        ["/usr/local/bin/reload-service", "--safe"],
    ]
    for _, kwargs in calls:
        environment = kwargs["env"]
        assert environment["CERT_BROKER_DEPLOYMENT_DIR"] == str(deployment_dir.resolve())
        assert environment["CERT_BROKER_CURRENT_DIR"] == str(deployment_dir / "current")
        assert environment["CERT_BROKER_FULLCHAIN"] == str(deployment_dir / "current" / "fullchain.pem")
        assert environment["CERT_BROKER_PRIVATE_KEY"] == str(deployment_dir / "current" / "privkey.pem")
        assert environment["CERT_BROKER_NAME"] == "site.example.com"
        assert environment["CERT_BROKER_REQUEST_ID"] == "req-hook"
    assert (deployment_dir / "current" / "fullchain.pem").read_text() == fullchain.read_text()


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


def test_generic_validation_failure_restores_previous_version(monkeypatch, key, tmp_path):
    old_fullchain, old_key = _write_pair(tmp_path / "old-generic", key)
    new_key = ec.generate_private_key(ec.SECP256R1())
    new_fullchain, new_key_path = _write_pair(tmp_path / "new-generic", new_key)
    deployment_dir = tmp_path / "site"
    monkeypatch.setattr("cert_broker_client.deploy.subprocess.run", lambda *args, **kwargs: None)
    deploy_nginx_pair(old_fullchain, old_key, deployment_dir, ["reload-service"])
    old_target = (deployment_dir / "current").readlink()

    def fail_validation(command, check, **kwargs):
        if command == ["validate-service", "--strict"]:
            raise subprocess.CalledProcessError(1, command)

    monkeypatch.setattr("cert_broker_client.deploy.subprocess.run", fail_validation)
    with pytest.raises(DeploymentError, match="deployment validation failed"):
        deploy_nginx_pair(
            new_fullchain,
            new_key_path,
            deployment_dir,
            ["reload-service"],
            validation_command=["validate-service", "--strict"],
        )

    current = deployment_dir / "current"
    assert current.readlink() == old_target
    assert (current / "fullchain.pem").read_text() == old_fullchain.read_text()
    assert (current / "privkey.pem").read_bytes() == old_key.read_bytes()


def test_recovery_restores_previous_pair_and_reloads_after_interrupted_activation(
    monkeypatch, key, tmp_path
):
    deployment_dir = tmp_path / "site"
    deployment_dir.mkdir()
    old_dir = deployment_dir / "version-old"
    candidate_dir = deployment_dir / "version-interrupted"
    old_fullchain, old_key = _write_pair(old_dir, key)
    candidate_key = ec.generate_private_key(ec.SECP256R1())
    candidate_fullchain, candidate_key_path = _write_pair(
        tmp_path / "candidate-source", candidate_key
    )
    candidate_dir.mkdir()
    (candidate_dir / "fullchain.pem").write_bytes(candidate_fullchain.read_bytes())
    (candidate_dir / "privkey.pem").write_bytes(candidate_key_path.read_bytes())
    (candidate_dir / "privkey.pem").chmod(0o600)
    current = deployment_dir / "current"
    current.symlink_to(candidate_dir.name)
    _write_transaction(
        deployment_dir,
        {
            "version": 1,
            "phase": "activated",
            "old_target": old_dir.name,
            "candidate": candidate_dir.name,
            "request_id": "req-interrupted",
            "name": "site.example.com",
        },
    )
    calls = []

    def run(command, check, **kwargs):
        calls.append((command, kwargs["env"]))

    monkeypatch.setattr("cert_broker_client.deploy.subprocess.run", run)
    _recover_deployment_transaction(
        deployment_dir,
        current,
        ["validate-old"],
        ["reload-old"],
    )

    assert current.readlink() == Path(old_dir.name)
    assert (current / "fullchain.pem").read_bytes() == old_fullchain.read_bytes()
    assert (current / "privkey.pem").read_bytes() == old_key.read_bytes()
    assert [command for command, _ in calls] == [["validate-old"], ["reload-old"]]
    assert all(env["CERT_BROKER_REQUEST_ID"] == "req-interrupted" for _, env in calls)
    assert not candidate_dir.exists()
    assert not (deployment_dir / ".deployment-transaction.json").exists()


def test_recovery_discards_prepared_candidate_without_touching_active_pair(tmp_path):
    deployment_dir = tmp_path / "site"
    old_dir = deployment_dir / "version-old"
    old_dir.mkdir(parents=True)
    (old_dir / "fullchain.pem").write_text("old")
    (old_dir / "privkey.pem").write_text("old key")
    candidate_dir = deployment_dir / "version-prepared"
    candidate_dir.mkdir()
    current = deployment_dir / "current"
    current.symlink_to(old_dir.name)
    _write_transaction(
        deployment_dir,
        {
            "version": 1,
            "phase": "prepared",
            "old_target": old_dir.name,
            "candidate": candidate_dir.name,
            "request_id": None,
            "name": None,
        },
    )

    _recover_deployment_transaction(
        deployment_dir,
        current,
        ["validate"],
        ["reload"],
    )

    assert current.readlink() == Path(old_dir.name)
    assert not candidate_dir.exists()
    assert not (deployment_dir / ".deployment-transaction.json").exists()


def test_recovery_retries_when_reloading_restored_pair_fails(
    monkeypatch, key, tmp_path
):
    deployment_dir = tmp_path / "site"
    deployment_dir.mkdir()
    old_dir = deployment_dir / "version-old"
    candidate_dir = deployment_dir / "version-interrupted"
    _write_pair(old_dir, key)
    candidate_key = ec.generate_private_key(ec.SECP256R1())
    _write_pair(candidate_dir, candidate_key)
    current = deployment_dir / "current"
    current.symlink_to(candidate_dir.name)
    _write_transaction(
        deployment_dir,
        {
            "version": 1,
            "phase": "activated",
            "old_target": old_dir.name,
            "candidate": candidate_dir.name,
            "request_id": None,
            "name": "site.example.com",
        },
    )

    def fail_reload(command, check, **kwargs):
        if command == ["reload"]:
            raise subprocess.CalledProcessError(1, command)

    monkeypatch.setattr("cert_broker_client.deploy.subprocess.run", fail_reload)
    with pytest.raises(DeploymentError, match="previous deployment reload failed"):
        _recover_deployment_transaction(deployment_dir, current, ["validate"], ["reload"])

    assert current.readlink() == Path(old_dir.name)
    assert (deployment_dir / ".deployment-transaction.json").exists()

    monkeypatch.setattr("cert_broker_client.deploy.subprocess.run", lambda *args, **kwargs: None)
    _recover_deployment_transaction(deployment_dir, current, ["validate"], ["reload"])
    assert not (deployment_dir / ".deployment-transaction.json").exists()
    assert not candidate_dir.exists()


def test_recovery_rejects_transaction_paths_outside_deployment_dir(tmp_path):
    deployment_dir = tmp_path / "site"
    deployment_dir.mkdir()
    transaction_path = deployment_dir / ".deployment-transaction.json"
    transaction_path.write_text(
        '{"version":1,"phase":"prepared","old_target":null,'
        '"candidate":"../outside","request_id":null,"name":null}'
    )
    transaction_path.chmod(0o600)

    with pytest.raises(DeploymentError, match="unsafe version path"):
        _recover_deployment_transaction(
            deployment_dir,
            deployment_dir / "current",
            ["validate"],
            ["reload"],
        )

    assert transaction_path.exists()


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


def test_concurrent_deployments_serialize_activation_and_emit_lock_events(
    monkeypatch, key, tmp_path, capsys
):
    first_chain, first_key = _write_pair(tmp_path / "first", key)
    second_key = ec.generate_private_key(ec.SECP256R1())
    second_chain, second_key_path = _write_pair(tmp_path / "second", second_key)
    deployment_dir = tmp_path / "site"
    first_in_hook = Event()
    release_first = Event()
    second_in_hook = Event()
    second_lock_attempt = Event()
    errors = []
    real_flock = fcntl.flock

    def flock(fd, operation):
        if current_thread().name == "second-deployment" and operation == fcntl.LOCK_EX:
            second_lock_attempt.set()
        return real_flock(fd, operation)

    def run(command, check, **kwargs):
        if command == ["first-validation"]:
            first_in_hook.set()
            if not release_first.wait(10):
                raise TimeoutError("test timed out waiting for release")
        elif command == ["second-validation"]:
            second_in_hook.set()

    def deploy(chain, service_key, validation, run_id):
        try:
            with event_scope("deploy", run_id):
                deploy_nginx_pair(
                    chain,
                    service_key,
                    deployment_dir,
                    ["reload"],
                    validation_command=[validation],
                )
        except Exception as exc:
            errors.append(exc)

    monkeypatch.setattr("cert_broker_client.deploy.subprocess.run", run)
    monkeypatch.setattr("cert_broker_client.deploy.fcntl.flock", flock)
    first = Thread(target=deploy, args=(first_chain, first_key, "first-validation", "first"))
    second = Thread(
        target=deploy,
        args=(second_chain, second_key_path, "second-validation", "second"),
        name="second-deployment",
    )
    first.start()
    try:
        assert first_in_hook.wait(10)
        second.start()
        assert second_lock_attempt.wait(10)
        assert not second_in_hook.wait(0.2)
    finally:
        release_first.set()
        first.join(timeout=10)
        if second.ident is not None:
            second.join(timeout=10)
    assert not first.is_alive()
    assert not second.is_alive()
    assert not errors
    assert second_in_hook.is_set()
    assert (deployment_dir / "current" / "fullchain.pem").read_text() == second_chain.read_text()
    records = [json.loads(line) for line in capsys.readouterr().err.splitlines()]
    second_events = [record["event"] for record in records if record["run_id"] == "second"]
    assert "deployment.lock.started" in second_events
    assert "deployment.lock.completed" in second_events


def test_failed_reload_events_report_rollback_without_leaking_hook_output(
    monkeypatch, key, tmp_path, capsys
):
    old_chain, old_key = _write_pair(tmp_path / "old-event", key)
    new_key = ec.generate_private_key(ec.SECP256R1())
    new_chain, new_key_path = _write_pair(tmp_path / "new-event", new_key)
    deployment_dir = tmp_path / "site"
    monkeypatch.setattr("cert_broker_client.deploy.subprocess.run", lambda *args, **kwargs: None)
    deploy_nginx_pair(old_chain, old_key, deployment_dir, ["reload"], validation_command=["validate"])
    calls = 0

    def fail_first_reload(command, check, **kwargs):
        nonlocal calls
        if command == ["reload"]:
            calls += 1
            if calls == 1:
                raise subprocess.CalledProcessError(
                    1, command, output="SECRET KEY MATERIAL", stderr="SECRET KEY MATERIAL"
                )

    monkeypatch.setattr("cert_broker_client.deploy.subprocess.run", fail_first_reload)
    with event_scope("deploy", "rollback-run"):
        with pytest.raises(DeploymentError, match="reload failed"):
            deploy_nginx_pair(
                new_chain,
                new_key_path,
                deployment_dir,
                ["reload"],
                validation_command=["validate"],
                request_id="req-rollback",
            )
    output = capsys.readouterr().err
    records = [json.loads(line) for line in output.splitlines()]
    assert all(record["run_id"] == "rollback-run" for record in records)
    assert any(record["event"] == "nginx.reload.completed" and record["outcome"] == "failure" for record in records)
    assert any(record["event"] == "deployment.rollback.completed" and record["outcome"] == "success" for record in records)
    assert any(record.get("request_id") == "req-rollback" for record in records)
    assert "SECRET KEY MATERIAL" not in output
