import json
from pathlib import Path
from importlib.metadata import version
from unittest.mock import Mock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from cert_broker_client.client import BrokerClientError, request_certificate, request_certificate_for_names
from cert_broker_client.events import event_scope
from tests.conftest import cert_pem, certificate_chain


def test_request_validates_key_and_names(monkeypatch, csr_pem, key, tmp_path):
    response = Mock(ok=True, status_code=200)
    response.json.return_value = {
        "request_id": "req-1",
        "names": ["site.example.com"],
        "fullchain_pem": cert_pem(key),
        "not_after": "2027-01-01T00:00:00+00:00",
    }
    issued_ca = tmp_path / "issued-ca.pem"
    issued_ca.write_text(response.json.return_value["fullchain_pem"])
    post = Mock(return_value=response)
    monkeypatch.setattr("cert_broker_client.client.requests.post", post)

    result = request_certificate(
        "https://broker.example.com/renew",
        csr_pem,
        tmp_path / "client.crt",
        tmp_path / "client.key",
        issued_ca=issued_ca,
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


def test_request_surfaces_request_id_on_broker_error(monkeypatch, csr_pem, tmp_path, capsys):
    response = Mock(ok=False, status_code=403)
    response.json.return_value = {"request_id": "req-4", "error": "not authorized\nPRIVATE KEY"}
    monkeypatch.setattr("cert_broker_client.client.requests.post", Mock(return_value=response))

    with event_scope("request", "request-run"):
        with pytest.raises(BrokerClientError, match="req-4"):
            request_certificate(
                "https://broker.example.com/renew",
                csr_pem,
                tmp_path / "client.crt",
                tmp_path / "client.key",
            )

    records = [json.loads(line) for line in capsys.readouterr().err.splitlines()]
    assert any(record.get("request_id") == "req-4" for record in records)
    assert "PRIVATE KEY" not in "\n".join(record["message"] for record in records)


def test_request_can_generate_csr_from_local_service_key(monkeypatch, key, tmp_path):
    service_key = tmp_path / "site.key"
    service_key.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    response = Mock(ok=True, status_code=200)
    response.json.return_value = {
        "request_id": "req-generated",
        "names": ["site.example.com"],
        "fullchain_pem": cert_pem(key),
        "not_after": "2027-01-01T00:00:00+00:00",
    }
    issued_ca = tmp_path / "issued-ca.pem"
    issued_ca.write_text(response.json.return_value["fullchain_pem"])
    post = Mock(return_value=response)
    monkeypatch.setattr("cert_broker_client.client.requests.post", post)

    result = request_certificate_for_names(
        "https://broker.example.com/renew",
        service_key,
        ["site.example.com"],
        tmp_path / "client.crt",
        tmp_path / "client.key",
        issued_ca=issued_ca,
    )

    csr_pem = post.call_args.kwargs["json"]["csr_pem"].encode()
    csr = x509.load_pem_x509_csr(csr_pem)
    assert csr.is_signature_valid
    assert set(post.call_args.kwargs["json"]) == {"csr_pem"}
    assert service_key.read_bytes() not in csr_pem
    assert result.request_id == "req-generated"
    assert result.service_key_path == service_key


def test_request_rejects_untrusted_issued_chain(monkeypatch, csr_pem, key, tmp_path):
    issued_key = ec.generate_private_key(ec.SECP256R1())
    response = Mock(ok=True, status_code=200)
    response.json.return_value = {
        "request_id": "req-untrusted",
        "names": ["site.example.com"],
        "fullchain_pem": cert_pem(key),
        "not_after": "2027-01-01T00:00:00+00:00",
    }
    monkeypatch.setattr("cert_broker_client.client.requests.post", Mock(return_value=response))
    issued_ca = tmp_path / "wrong-ca.pem"
    issued_ca.write_text(cert_pem(issued_key))

    with pytest.raises(BrokerClientError, match="untrusted"):
        request_certificate(
            "https://broker.example.com/renew",
            csr_pem,
            tmp_path / "client.crt",
            tmp_path / "client.key",
            issued_ca=issued_ca,
        )


def test_request_rejects_certificate_without_server_usage(monkeypatch, csr_pem, key, tmp_path):
    response = Mock(ok=True, status_code=200)
    response.json.return_value = {
        "request_id": "req-wrong-usage",
        "names": ["site.example.com"],
        "fullchain_pem": cert_pem(key, server_auth=False),
        "not_after": "2027-01-01T00:00:00+00:00",
    }
    monkeypatch.setattr("cert_broker_client.client.requests.post", Mock(return_value=response))

    with pytest.raises(BrokerClientError, match="no extended key usage"):
        request_certificate(
            "https://broker.example.com/renew",
            csr_pem,
            tmp_path / "client.crt",
            tmp_path / "client.key",
        )


def test_request_rejects_leaf_with_incompatible_key_usage(monkeypatch, csr_pem, key, tmp_path):
    response = Mock(ok=True, status_code=200)
    response.json.return_value = {
        "request_id": "req-wrong-key-usage",
        "names": ["site.example.com"],
        "fullchain_pem": cert_pem(key, server_key_usage=False),
        "not_after": "2027-01-01T00:00:00+00:00",
    }
    monkeypatch.setattr("cert_broker_client.client.requests.post", Mock(return_value=response))

    with pytest.raises(BrokerClientError, match="no TLS server key usage"):
        request_certificate(
            "https://broker.example.com/renew",
            csr_pem,
            tmp_path / "client.crt",
            tmp_path / "client.key",
        )


def test_request_rejects_leaf_without_basic_constraints(monkeypatch, csr_pem, key, tmp_path):
    response = Mock(ok=True, status_code=200)
    response.json.return_value = {
        "request_id": "req-no-constraints",
        "names": ["site.example.com"],
        "fullchain_pem": cert_pem(key, basic_constraints=False),
        "not_after": "2027-01-01T00:00:00+00:00",
    }
    monkeypatch.setattr("cert_broker_client.client.requests.post", Mock(return_value=response))

    with pytest.raises(BrokerClientError, match="no basic constraints"):
        request_certificate(
            "https://broker.example.com/renew",
            csr_pem,
            tmp_path / "client.crt",
            tmp_path / "client.key",
        )


@pytest.mark.parametrize(
    ("valid_from_days_ago", "valid_days"),
    [(30, -1), (-1, 30)],
)
def test_request_rejects_not_currently_valid_leaf(
    monkeypatch, csr_pem, key, tmp_path, valid_from_days_ago, valid_days
):
    chain = cert_pem(
        key,
        valid_from_days_ago=valid_from_days_ago,
        valid_days=valid_days,
    )
    response = Mock(ok=True, status_code=200)
    response.json.return_value = {
        "request_id": "req-invalid-dates",
        "names": ["site.example.com"],
        "fullchain_pem": chain,
        "not_after": "2027-01-01T00:00:00+00:00",
    }
    monkeypatch.setattr("cert_broker_client.client.requests.post", Mock(return_value=response))
    issued_ca = tmp_path / "issued-ca.pem"
    issued_ca.write_text(chain)

    with pytest.raises(BrokerClientError, match="untrusted, invalid, expired"):
        request_certificate(
            "https://broker.example.com/renew",
            csr_pem,
            tmp_path / "client.crt",
            tmp_path / "client.key",
            issued_ca=issued_ca,
        )


def test_request_validates_leaf_and_intermediate_against_trusted_root(
    monkeypatch, csr_pem, key, tmp_path
):
    fullchain, root_pem = certificate_chain(key)
    issued_ca = tmp_path / "issued-root.pem"
    issued_ca.write_text(root_pem)
    response = Mock(ok=True, status_code=200)
    response.json.return_value = {
        "request_id": "req-chain",
        "names": ["site.example.com"],
        "fullchain_pem": fullchain,
        "not_after": "2027-01-01T00:00:00+00:00",
    }
    monkeypatch.setattr("cert_broker_client.client.requests.post", Mock(return_value=response))

    result = request_certificate(
        "https://broker.example.com/renew",
        csr_pem,
        tmp_path / "client.crt",
        tmp_path / "client.key",
        issued_ca=issued_ca,
    )

    assert result.request_id == "req-chain"


def test_request_rejects_chain_missing_intermediate(monkeypatch, csr_pem, key, tmp_path):
    fullchain, root_pem = certificate_chain(key)
    leaf_pem = fullchain.split("-----END CERTIFICATE-----", 1)[0] + "-----END CERTIFICATE-----\n"
    issued_ca = tmp_path / "issued-root.pem"
    issued_ca.write_text(root_pem)
    response = Mock(ok=True, status_code=200)
    response.json.return_value = {
        "request_id": "req-missing-intermediate",
        "names": ["site.example.com"],
        "fullchain_pem": leaf_pem,
        "not_after": "2027-01-01T00:00:00+00:00",
    }
    monkeypatch.setattr("cert_broker_client.client.requests.post", Mock(return_value=response))

    with pytest.raises(BrokerClientError, match="untrusted, invalid, expired"):
        request_certificate(
            "https://broker.example.com/renew",
            csr_pem,
            tmp_path / "client.crt",
            tmp_path / "client.key",
            issued_ca=issued_ca,
        )


@pytest.mark.parametrize("kind", ["malformed", "interchanged"])
def test_request_rejects_malformed_or_interchanged_chain(monkeypatch, csr_pem, key, tmp_path, kind):
    fullchain, root_pem = certificate_chain(key)
    leaf, intermediate = fullchain.split("-----END CERTIFICATE-----\n", 1)
    leaf += "-----END CERTIFICATE-----\n"
    response = Mock(ok=True, status_code=200)
    response.json.return_value = {
        "request_id": "req-bad-chain",
        "names": ["site.example.com"],
        "fullchain_pem": "not a certificate" if kind == "malformed" else intermediate + leaf,
        "not_after": "2027-01-01",
    }
    ca = tmp_path / "root.pem"
    ca.write_text(root_pem)
    monkeypatch.setattr("cert_broker_client.client.requests.post", Mock(return_value=response))
    with pytest.raises(BrokerClientError, match="invalid PEM|public key"):
        request_certificate(
            "https://broker.example.com/renew", csr_pem, tmp_path / "client.crt",
            tmp_path / "client.key", issued_ca=ca,
        )


@pytest.mark.parametrize("request_id", [None, "-----BEGIN PRIVATE KEY-----\nsecret"])
def test_broker_error_without_valid_request_id_does_not_invent_event_correlation(
    monkeypatch, csr_pem, tmp_path, capsys, request_id
):
    response = Mock(ok=False, status_code=503)
    response.json.return_value = {
        "request_id": request_id,
        "error": "secret broker response",
    }
    monkeypatch.setattr("cert_broker_client.client.requests.post", Mock(return_value=response))
    with event_scope("request", "local-run"):
        with pytest.raises(BrokerClientError):
            request_certificate(
                "https://broker.example.com/renew", csr_pem,
                tmp_path / "client.crt", tmp_path / "client.key",
            )
    output = capsys.readouterr().err
    records = [json.loads(line) for line in output.splitlines()]
    assert all(record["run_id"] == "local-run" for record in records)
    assert all("request_id" not in record for record in records)
    assert "secret broker response" not in output
    assert "PRIVATE KEY" not in output


def test_success_without_request_id_omits_it_from_response_and_events(
    monkeypatch, csr_pem, key, tmp_path, capsys
):
    chain = cert_pem(key)
    ca = tmp_path / "ca.pem"
    ca.write_text(chain)
    response = Mock(ok=True, status_code=200)
    response.json.return_value = {
        "names": ["site.example.com"],
        "fullchain_pem": chain,
        "not_after": "2027-01-01",
    }
    monkeypatch.setattr("cert_broker_client.client.requests.post", Mock(return_value=response))
    with event_scope("request", "local-run"):
        result = request_certificate(
            "https://broker.example.com/renew", csr_pem,
            tmp_path / "client.crt", tmp_path / "client.key", issued_ca=ca,
        )
    records = [json.loads(line) for line in capsys.readouterr().err.splitlines()]
    assert result.request_id is None
    assert all("request_id" not in record for record in records)
