import json
import signal
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock

from cryptography.hazmat.primitives import serialization

from cert_broker_client.client import BrokerClientError, BrokerResponse
from cert_broker_client.config import CertificateConfig, RenewalConfig
from cert_broker_client.renewal import renew_certificates
from cert_broker_client.events import event_scope
from cryptography.hazmat.primitives.asymmetric import ec
from tests.conftest import cert_pem


def _config(tmp_path, service_key, deployment_dir, trust_bundle):
    return RenewalConfig(
        broker_url="https://broker.example.com/renew",
        client_cert=tmp_path / "client.crt",
        client_key=tmp_path / "client.key",
        certificates=(CertificateConfig("site.example.com", service_key, deployment_dir),),
        issued_ca=trust_bundle,
        reload_command=("nginx", "-s", "reload"),
    )


def _write_active(deployment_dir: Path, key, chain: str):
    version_dir = deployment_dir / "version-initial"
    version_dir.mkdir(parents=True)
    (version_dir / "fullchain.pem").write_text(chain)
    (version_dir / "privkey.pem").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    (deployment_dir / "current").symlink_to(version_dir.name)


def test_daily_check_skips_valid_certificate_without_broker_request(monkeypatch, key, tmp_path):
    chain = cert_pem(key)
    trust_bundle = tmp_path / "issued-ca.pem"
    trust_bundle.write_text(chain)
    deployment_dir = tmp_path / "site"
    deployment_dir.mkdir()
    _write_active(deployment_dir, key, chain)
    service_key = tmp_path / "service.key"
    config = _config(tmp_path, service_key, deployment_dir, trust_bundle)
    post = Mock()
    monkeypatch.setattr("cert_broker_client.client.requests.post", post)

    results = renew_certificates(config)

    assert results[0].status == "not_due"
    post.assert_not_called()


def test_daily_check_renews_expiring_certificate_and_activates_pair(
    monkeypatch, key, tmp_path
):
    expired_chain = cert_pem(key, valid_from_days_ago=30, valid_days=-1)
    renewed_chain = cert_pem(key)
    trust_bundle = tmp_path / "issued-ca.pem"
    trust_bundle.write_text(renewed_chain)
    deployment_dir = tmp_path / "site"
    deployment_dir.mkdir()
    _write_active(deployment_dir, key, expired_chain)
    service_key = tmp_path / "service.key"
    config = _config(tmp_path, service_key, deployment_dir, trust_bundle)
    response = Mock(ok=True, status_code=200)
    response.json.return_value = {
        "request_id": "req-renewed",
        "names": ["site.example.com"],
        "fullchain_pem": renewed_chain,
        "not_after": "2027-01-01T00:00:00+00:00",
    }
    monkeypatch.setattr("cert_broker_client.client.requests.post", Mock(return_value=response))
    calls = []
    monkeypatch.setattr("cert_broker_client.deploy.subprocess.run", lambda command, check, **kwargs: calls.append(command))

    results = renew_certificates(config)

    assert results[0].status == "renewed"
    assert results[0].request_id == "req-renewed"
    assert (deployment_dir / "current" / "fullchain.pem").read_text() == renewed_chain
    assert calls == [["nginx", "-t"], ["nginx", "-s", "reload"]]


def test_broker_failure_preserves_active_version(monkeypatch, key, tmp_path):
    expired_chain = cert_pem(key, valid_from_days_ago=30, valid_days=-1)
    trust_bundle = tmp_path / "issued-ca.pem"
    trust_bundle.write_text(cert_pem(key))
    deployment_dir = tmp_path / "site"
    deployment_dir.mkdir()
    _write_active(deployment_dir, key, expired_chain)
    service_key = tmp_path / "service.key"
    config = _config(tmp_path, service_key, deployment_dir, trust_bundle)
    response = Mock(ok=False, status_code=503)
    response.json.return_value = {"request_id": "req-down", "error": "temporarily unavailable"}
    monkeypatch.setattr("cert_broker_client.client.requests.post", Mock(return_value=response))
    old_target = (deployment_dir / "current").readlink()

    results = renew_certificates(config)

    assert results[0].status == "failed"
    assert "req-down" in results[0].error
    assert (deployment_dir / "current").readlink() == old_target
    assert (deployment_dir / "current" / "fullchain.pem").read_text() == expired_chain


def test_batch_continues_after_one_certificate_fails(monkeypatch, tmp_path):
    first = CertificateConfig(
        "first.example.com",
        tmp_path / "first.key",
        tmp_path / "first",
    )
    second = CertificateConfig(
        "second.example.com",
        tmp_path / "second.key",
        tmp_path / "second",
    )
    config = RenewalConfig(
        broker_url="https://broker.example.com/renew",
        client_cert=tmp_path / "client.crt",
        client_key=tmp_path / "client.key",
        certificates=(first, second),
    )
    deployed = []

    def request(*args, **kwargs):
        if args[2] == ["first.example.com"]:
            raise BrokerClientError("broker unavailable")
        return BrokerResponse("req-second", ("second.example.com",), "test chain", "2027-01-01")

    monkeypatch.setattr("cert_broker_client.renewal.request_certificate_for_names", request)
    monkeypatch.setattr(
        "cert_broker_client.renewal.deploy_nginx_pair",
        lambda fullchain, service_key, deployment_dir, reload_command, **kwargs: deployed.append(deployment_dir),
    )

    results = renew_certificates(config)

    assert [result.status for result in results] == ["failed", "renewed"]
    assert deployed == [second.deployment_dir]


def test_renewal_recovers_process_killed_after_activation_before_not_due_skip(
    monkeypatch, key, tmp_path, capsys
):
    old_chain = cert_pem(key)
    deployment_dir = tmp_path / "site"
    deployment_dir.mkdir()
    _write_active(deployment_dir, key, old_chain)
    new_key = ec.generate_private_key(ec.SECP256R1())
    new_chain_path = tmp_path / "new.pem"
    new_chain_path.write_text(cert_pem(new_key))
    new_key_path = tmp_path / "new.key"
    new_key_path.write_bytes(
        new_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    script = (
        "import os, signal, sys\n"
        "from pathlib import Path\n"
        "import cert_broker_client.deploy as d\n"
        "d._run = lambda *a, **k: os.kill(os.getpid(), signal.SIGKILL)\n"
        "d.deploy_nginx_pair(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), "
        "['reload'], validation_command=['validate'])\n"
    )
    process = subprocess.run(
        [sys.executable, "-c", script, str(new_chain_path), str(new_key_path), str(deployment_dir)],
        check=False,
        timeout=15,
    )
    assert process.returncode == -signal.SIGKILL
    assert (deployment_dir / ".deployment-transaction.json").exists()
    assert (deployment_dir / "current").readlink() != Path("version-initial")

    trust_bundle = tmp_path / "issued-ca.pem"
    trust_bundle.write_text(old_chain)
    config = _config(tmp_path, tmp_path / "service.key", deployment_dir, trust_bundle)
    calls = []

    def run(command, check, **kwargs):
        calls.append(command)
        if command == ["nginx", "-s", "reload"] and calls.count(command) == 1:
            raise subprocess.CalledProcessError(1, command)

    monkeypatch.setattr(
        "cert_broker_client.deploy.subprocess.run",
        run,
    )
    post = Mock()
    monkeypatch.setattr("cert_broker_client.client.requests.post", post)

    with event_scope("renew", "recovery-run"):
        first_result = renew_certificates(config)
        assert first_result[0].status == "failed"
        assert (deployment_dir / ".deployment-transaction.json").exists()
        results = renew_certificates(config)

    assert results[0].status == "not_due"
    assert (deployment_dir / "current").readlink() == Path("version-initial")
    assert (deployment_dir / "current" / "fullchain.pem").read_text() == old_chain
    assert calls == [
        ["nginx", "-t"], ["nginx", "-s", "reload"],
        ["nginx", "-t"], ["nginx", "-s", "reload"],
    ]
    assert not (deployment_dir / ".deployment-transaction.json").exists()
    post.assert_not_called()
    events = [json.loads(line) for line in capsys.readouterr().err.splitlines()]
    assert any(event["event"] == "deployment.recovery.completed" and event["outcome"] == "failure" for event in events)
    assert any(event["event"] == "deployment.recovery.completed" and event["outcome"] == "success" for event in events)
    assert any(event["event"] == "renewal.decision.completed" and event["outcome"] == "skipped" for event in events)


def test_invalid_broker_certificate_leaves_active_pair_untouched(monkeypatch, key, tmp_path, capsys):
    old_chain = cert_pem(key, valid_from_days_ago=30, valid_days=-1)
    deployment_dir = tmp_path / "site"
    deployment_dir.mkdir()
    _write_active(deployment_dir, key, old_chain)
    old_key = (deployment_dir / "current" / "privkey.pem").read_bytes()
    config = _config(tmp_path, tmp_path / "service.key", deployment_dir, tmp_path / "root.pem")
    response = Mock(ok=True, status_code=200)
    response.json.return_value = {
        "request_id": "req-invalid",
        "names": ["site.example.com"],
        "fullchain_pem": "not a certificate",
        "not_after": "2027-01-01",
    }
    monkeypatch.setattr("cert_broker_client.client.requests.post", Mock(return_value=response))

    with event_scope("renew", "invalid-run"):
        results = renew_certificates(config)

    assert results[0].status == "failed"
    assert (deployment_dir / "current").readlink() == Path("version-initial")
    assert (deployment_dir / "current" / "fullchain.pem").read_text() == old_chain
    assert (deployment_dir / "current" / "privkey.pem").read_bytes() == old_key
    output = capsys.readouterr().err
    events = [json.loads(line) for line in output.splitlines()]
    assert any(e["event"] == "certificate.validation.completed" and e["outcome"] == "failure" for e in events)
    assert "PRIVATE KEY" not in output
    assert "not a certificate" not in output


def test_renewal_without_broker_request_id_does_not_fabricate_one(
    monkeypatch, key, tmp_path, capsys
):
    expired_chain = cert_pem(key, valid_from_days_ago=30, valid_days=-1)
    renewed_chain = cert_pem(key)
    deployment_dir = tmp_path / "site"
    deployment_dir.mkdir()
    _write_active(deployment_dir, key, expired_chain)
    trust_bundle = tmp_path / "issued-ca.pem"
    trust_bundle.write_text(renewed_chain)
    config = _config(tmp_path, tmp_path / "service.key", deployment_dir, trust_bundle)
    response = Mock(ok=True, status_code=200)
    response.json.return_value = {
        "names": ["site.example.com"],
        "fullchain_pem": renewed_chain,
        "not_after": "2027-01-01",
    }
    monkeypatch.setattr("cert_broker_client.client.requests.post", Mock(return_value=response))
    monkeypatch.setattr("cert_broker_client.deploy.subprocess.run", lambda *args, **kwargs: None)
    with event_scope("renew", "no-request-id"):
        results = renew_certificates(config)

    assert results[0].status == "renewed"
    assert results[0].request_id is None
    records = [json.loads(line) for line in capsys.readouterr().err.splitlines()]
    assert all(record["run_id"] == "no-request-id" for record in records)
    assert all("request_id" not in record for record in records)
