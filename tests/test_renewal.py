from pathlib import Path
from unittest.mock import Mock

from cryptography.hazmat.primitives import serialization

from cert_broker_client.client import BrokerClientError, BrokerResponse
from cert_broker_client.config import CertificateConfig, RenewalConfig
from cert_broker_client.renewal import renew_certificates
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
