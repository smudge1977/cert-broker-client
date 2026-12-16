from pathlib import Path
from importlib.metadata import version
from unittest.mock import Mock

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from cert_broker_client.client import BrokerClientError, request_certificate
from tests.conftest import cert_pem


def test_request_validates_key_and_names(monkeypatch, csr_pem, key, tmp_path):
    response = Mock(ok=True, status_code=200)
    response.json.return_value = {
        "request_id": "req-1",
        "names": ["site.example.com"],
        "fullchain_pem": cert_pem(key),
        "not_after": "2027-01-01T00:00:00+00:00",
    }
    post = Mock(return_value=response)
    monkeypatch.setattr("cert_broker_client.client.requests.post", post)

    result = request_certificate(
        "https://broker.example.com/renew",
        csr_pem,
        tmp_path / "client.crt",
        tmp_path / "client.key",
    )

    assert result.request_id == "req-1"
    assert result.names == ("site.example.com",)
    assert post.call_args.kwargs["headers"]["User-Agent"] == f"cert-broker-client/{version('cert-broker-client')}"
    assert post.call_args.kwargs["verify"] is True


def test_request_rejects_mismatched_public_key(monkeypatch, csr_pem, tmp_path):
    other_key = ec.generate_private_key(ec.SECP256R1())
    response = Mock(ok=True, status_code=200)
    response.json.return_value = {
        "request_id": "req-2",
        "names": ["site.example.com"],
        "fullchain_pem": cert_pem(other_key),
        "not_after": "2027-01-01T00:00:00+00:00",
    }
    monkeypatch.setattr("cert_broker_client.client.requests.post", Mock(return_value=response))

    with pytest.raises(BrokerClientError, match="public key"):
        request_certificate(
            "https://broker.example.com/renew",
            csr_pem,
            tmp_path / "client.crt",
            tmp_path / "client.key",
        )


def test_request_rejects_mismatched_names(monkeypatch, csr_pem, key, tmp_path):
    response = Mock(ok=True, status_code=200)
    response.json.return_value = {
        "request_id": "req-3",
        "names": ["site.example.com"],
        "fullchain_pem": cert_pem(key, ("other.example.com",)),
        "not_after": "2027-01-01T00:00:00+00:00",
    }
    monkeypatch.setattr("cert_broker_client.client.requests.post", Mock(return_value=response))

    with pytest.raises(BrokerClientError, match="names"):
        request_certificate(
            "https://broker.example.com/renew",
            csr_pem,
            tmp_path / "client.crt",
            tmp_path / "client.key",
        )


def test_request_surfaces_request_id_on_broker_error(monkeypatch, csr_pem, tmp_path):
    response = Mock(ok=False, status_code=403)
    response.json.return_value = {"request_id": "req-4", "error": "not authorized"}
    monkeypatch.setattr("cert_broker_client.client.requests.post", Mock(return_value=response))

    with pytest.raises(BrokerClientError, match="req-4"):
        request_certificate(
            "https://broker.example.com/renew",
            csr_pem,
            tmp_path / "client.crt",
            tmp_path / "client.key",
        )
