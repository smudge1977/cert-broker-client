"""CSR submission and leaf response checks for cert-broker-core."""
import json
from dataclasses import dataclass
from importlib.metadata import version
from pathlib import Path

import requests
from cryptography import x509
from cryptography.hazmat.primitives import serialization


class BrokerClientError(RuntimeError):
    pass


@dataclass(frozen=True)
class BrokerResponse:
    request_id: str
    names: tuple[str, ...]
    fullchain_pem: str
    not_after: str


def request_certificate(
    broker_url: str,
    csr_path: Path,
    client_cert: Path,
    client_key: Path,
    *,
    server_ca: Path | None = None,
    timeout: float = 300,
) -> BrokerResponse:
    csr_pem = csr_path.read_bytes()
    csr = x509.load_pem_x509_csr(csr_pem)
    if not csr.is_signature_valid:
        raise BrokerClientError("CSR signature is invalid")

    requested_names = _csr_names(csr)
    try:
        response = requests.post(
            broker_url,
            json={"csr_pem": csr_pem.decode()},
            cert=(str(client_cert), str(client_key)),
            verify=str(server_ca) if server_ca else True,
            timeout=timeout,
            headers={"User-Agent": f"cert-broker-client/{version('cert-broker-client')}"},
        )
    except requests.RequestException as exc:
        raise BrokerClientError(f"broker request failed: {exc}") from exc

    try:
        payload = response.json()
    except ValueError as exc:
        raise BrokerClientError(f"broker returned invalid JSON (HTTP {response.status_code})") from exc
    request_id = str(payload.get("request_id", "unknown"))
    if not response.ok:
        error = str(payload.get("error", "broker request failed"))
        raise BrokerClientError(f"broker rejected request {request_id}: {error}")

    try:
        returned_names = tuple(str(name).lower() for name in payload["names"])
        fullchain_pem = str(payload["fullchain_pem"])
        not_after = str(payload["not_after"])
    except (KeyError, TypeError, ValueError) as exc:
        raise BrokerClientError(f"broker response {request_id} is incomplete") from exc

    if set(returned_names) != set(requested_names):
        raise BrokerClientError(f"broker response {request_id} names do not match CSR")
    _validate_fullchain(csr, fullchain_pem, requested_names, request_id)
    return BrokerResponse(request_id, returned_names, fullchain_pem, not_after)


def _csr_names(csr: x509.CertificateSigningRequest) -> tuple[str, ...]:
    names = [
        str(value.value).lower()
        for value in csr.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    ]
    try:
        extension = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        names.extend(name.lower() for name in extension.value.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        pass
    names = list(dict.fromkeys(names))
    if not names:
        raise BrokerClientError("CSR has no DNS common name or subject alternative name")
    return tuple(names)


def _validate_fullchain(
    csr: x509.CertificateSigningRequest,
    fullchain_pem: str,
    requested_names: tuple[str, ...],
    request_id: str,
) -> None:
    try:
        certs = x509.load_pem_x509_certificates(fullchain_pem.encode())
    except ValueError as exc:
        raise BrokerClientError(f"broker response {request_id} contains invalid PEM") from exc
    if not certs:
        raise BrokerClientError(f"broker response {request_id} contains no certificate")
    leaf = certs[0]
    csr_key = csr.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    leaf_key = leaf.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if leaf_key != csr_key:
        raise BrokerClientError(f"broker response {request_id} public key does not match CSR")

    cert_names = _certificate_names(leaf)
    if set(cert_names) != set(requested_names):
        raise BrokerClientError(f"broker response {request_id} certificate names do not match CSR")


def _certificate_names(cert: x509.Certificate) -> tuple[str, ...]:
    names = [
        str(value.value).lower()
        for value in cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    ]
    try:
        extension = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        names.extend(name.lower() for name in extension.value.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        pass
    return tuple(dict.fromkeys(names))
