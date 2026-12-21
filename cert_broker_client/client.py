"""CSR submission and leaf response checks for cert-broker-core."""
import json
import re
from dataclasses import dataclass, replace
from importlib.metadata import version
from pathlib import Path
import ssl
import time

import requests
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509 import verification
from cryptography.x509.oid import ExtendedKeyUsageOID

from .errors import BrokerClientError
from .events import emit_event
from .keys import create_csr


@dataclass(frozen=True)
class BrokerResponse:
    request_id: str | None
    names: tuple[str, ...]
    fullchain_pem: str
    not_after: str
    service_key_path: Path | None = None


def request_certificate(
    broker_url: str,
    csr_path: Path,
    client_cert: Path,
    client_key: Path,
    *,
    server_ca: Path | None = None,
    issued_ca: Path | None = None,
    timeout: float = 300,
) -> BrokerResponse:
    csr_pem = csr_path.read_bytes()
    return _request_certificate(
        broker_url,
        csr_pem,
        client_cert,
        client_key,
        server_ca=server_ca,
        issued_ca=issued_ca,
        timeout=timeout,
    )


def request_certificate_for_names(
    broker_url: str,
    service_key: Path,
    dns_names: list[str],
    client_cert: Path,
    client_key: Path,
    *,
    server_ca: Path | None = None,
    issued_ca: Path | None = None,
    timeout: float = 300,
    rotate_key: bool = False,
    key_type: str = "ec",
) -> BrokerResponse:
    started = time.monotonic()
    emit_event("service_key_csr.started", "started", "Preparing local service key and CSR")
    try:
        csr_pem = create_csr(service_key, dns_names, rotate_key=rotate_key, key_type=key_type)
    except (BrokerClientError, OSError, ValueError) as exc:
        emit_event(
            "service_key_csr.completed",
            "failure",
            "Local service key or CSR preparation failed",
            severity="error",
            duration_ms=int((time.monotonic() - started) * 1000),
            reason=type(exc).__name__,
        )
        raise
    emit_event(
        "service_key_csr.completed",
        "success",
        "Local service key and CSR are ready",
        duration_ms=int((time.monotonic() - started) * 1000),
    )
    response = _request_certificate(
        broker_url,
        csr_pem,
        client_cert,
        client_key,
        server_ca=server_ca,
        issued_ca=issued_ca,
        timeout=timeout,
    )
    active_key_path = service_key.with_name(f"{service_key.name}.pending") if rotate_key else service_key
    return replace(response, service_key_path=active_key_path)


def _request_certificate(
    broker_url: str,
    csr_pem: bytes,
    client_cert: Path,
    client_key: Path,
    *,
    server_ca: Path | None = None,
    issued_ca: Path | None = None,
    timeout: float = 300,
) -> BrokerResponse:
    started = time.monotonic()
    emit_event("csr.validation.started", "started", "Validating submitted CSR")
    try:
        csr = x509.load_pem_x509_csr(csr_pem)
    except ValueError as exc:
        emit_event(
            "csr.validation.completed",
            "failure",
            "CSR could not be parsed",
            severity="error",
            reason=type(exc).__name__,
        )
        raise BrokerClientError("CSR is malformed") from exc
    if not csr.is_signature_valid:
        emit_event("csr.validation.completed", "failure", "CSR signature is invalid", severity="error")
        raise BrokerClientError("CSR signature is invalid")

    try:
        requested_names = _csr_names(csr)
    except BrokerClientError:
        emit_event("csr.validation.completed", "failure", "CSR has no supported DNS names", severity="error")
        raise
    emit_event(
        "csr.validation.completed",
        "success",
        "CSR signature and DNS names are valid",
        name=",".join(requested_names),
        duration_ms=int((time.monotonic() - started) * 1000),
    )
    request_started = time.monotonic()
    emit_event("broker.request.started", "started", "Submitting CSR to broker", name=",".join(requested_names))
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
        emit_event(
            "broker.request.completed",
            "failure",
            "Broker request failed",
            severity="error",
            name=",".join(requested_names),
            duration_ms=int((time.monotonic() - request_started) * 1000),
            reason=type(exc).__name__,
        )
        raise BrokerClientError(f"broker request failed: {type(exc).__name__}") from exc

    emit_event(
        "broker.request.completed",
        "success",
        "Broker returned an HTTP response",
        name=",".join(requested_names),
        duration_ms=int((time.monotonic() - request_started) * 1000),
    )
    try:
        payload = response.json()
    except ValueError as exc:
        emit_event(
            "broker.response.completed",
            "failure",
            "Broker returned invalid JSON",
            severity="error",
            name=",".join(requested_names),
            duration_ms=int((time.monotonic() - request_started) * 1000),
            reason=f"http_{response.status_code}",
        )
        raise BrokerClientError(f"broker returned invalid JSON (HTTP {response.status_code})") from exc
    if not isinstance(payload, dict):
        emit_event(
            "broker.response.completed",
            "failure",
            "Broker response must be a JSON object",
            severity="error",
            name=",".join(requested_names),
            duration_ms=int((time.monotonic() - request_started) * 1000),
        )
        raise BrokerClientError("broker response must be a JSON object")
    raw_request_id = payload.get("request_id")
    event_request_id = (
        raw_request_id
        if isinstance(raw_request_id, str) and re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", raw_request_id)
        else None
    )
    request_id = event_request_id or "unknown"
    if not response.ok:
        emit_event(
            "broker.response.completed",
            "failure",
            "Broker rejected certificate request",
            severity="error",
            request_id=event_request_id,
            name=",".join(requested_names),
            duration_ms=int((time.monotonic() - request_started) * 1000),
            reason=f"http_{response.status_code}",
        )
        raise BrokerClientError(f"broker rejected request {request_id} (HTTP {response.status_code})")
    emit_event(
        "broker.response.completed",
        "success",
        "Broker returned a certificate response",
        request_id=event_request_id,
        name=",".join(requested_names),
        duration_ms=int((time.monotonic() - request_started) * 1000),
    )

    try:
        returned_names = tuple(str(name).lower() for name in payload["names"])
        fullchain_pem = str(payload["fullchain_pem"])
        not_after = _safe_text(str(payload["not_after"]), 64)
    except (KeyError, TypeError, ValueError) as exc:
        emit_event(
            "broker.response.validation",
            "failure",
            "Broker response is missing required certificate fields",
            severity="error",
            request_id=event_request_id,
            name=",".join(requested_names),
            reason=type(exc).__name__,
        )
        raise BrokerClientError(f"broker response {request_id} is incomplete") from exc

    if set(returned_names) != set(requested_names):
        emit_event(
            "broker.response.validation",
            "failure",
            "Broker response DNS names do not match CSR",
            severity="error",
            request_id=event_request_id,
            name=",".join(requested_names),
        )
        raise BrokerClientError(f"broker response {request_id} names do not match CSR")
    validation_started = time.monotonic()
    emit_event(
        "certificate.validation.started",
        "started",
        "Validating broker-issued certificate",
        request_id=event_request_id,
        name=",".join(requested_names),
    )
    try:
        _validate_fullchain(csr, fullchain_pem, requested_names, request_id, issued_ca=issued_ca)
    except BrokerClientError as exc:
        emit_event(
            "certificate.validation.completed",
            "failure",
            "Broker-issued certificate failed validation",
            severity="error",
            request_id=event_request_id,
            name=",".join(requested_names),
            duration_ms=int((time.monotonic() - validation_started) * 1000),
            reason=type(exc).__name__,
        )
        raise
    emit_event(
        "certificate.validation.completed",
        "success",
        "Broker-issued certificate passed validation",
        request_id=event_request_id,
        name=",".join(requested_names),
        duration_ms=int((time.monotonic() - validation_started) * 1000),
    )
    return BrokerResponse(event_request_id, returned_names, fullchain_pem, not_after)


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
    *,
    issued_ca: Path | None,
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
    _validate_leaf_usage(leaf, request_id)
    _validate_chain(certs, requested_names, request_id, issued_ca=issued_ca)


def _validate_leaf_usage(cert: x509.Certificate, request_id: str) -> None:
    try:
        constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound as exc:
        raise BrokerClientError(f"broker response {request_id} leaf certificate has no basic constraints") from exc
    if constraints.ca:
        raise BrokerClientError(f"broker response {request_id} leaf certificate is a CA")
    try:
        extended_usage = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound as exc:
        raise BrokerClientError(f"broker response {request_id} leaf certificate has no extended key usage") from exc
    if ExtendedKeyUsageOID.SERVER_AUTH not in extended_usage:
        raise BrokerClientError(f"broker response {request_id} leaf certificate is not valid for TLS servers")
    try:
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        return
    if not (usage.digital_signature or usage.key_encipherment or usage.key_agreement):
        raise BrokerClientError(f"broker response {request_id} leaf certificate has no TLS server key usage")


def _validate_chain(
    certs: list[x509.Certificate],
    names: tuple[str, ...],
    request_id: str,
    *,
    issued_ca: Path | None,
) -> None:
    try:
        if issued_ca:
            trust_anchors = x509.load_pem_x509_certificates(issued_ca.read_bytes())
        else:
            trust_anchors = [
                x509.load_der_x509_certificate(cert)
                for cert in ssl.create_default_context().get_ca_certs(binary_form=True)
            ]
    except (OSError, ValueError) as exc:
        raise BrokerClientError(f"cannot load issued-certificate trust anchors: {issued_ca or 'system trust'}") from exc
    if not trust_anchors:
        raise BrokerClientError(f"no issued-certificate trust anchors available: {issued_ca or 'system trust'}")

    try:
        store = verification.Store(trust_anchors)
        intermediates = certs[1:]
        for name in names:
            verifier = verification.PolicyBuilder().store(store).build_server_verifier(
                verification.DNSName(name)
            )
            verifier.verify(certs[0], intermediates)
    except (verification.VerificationError, TypeError, ValueError) as exc:
        raise BrokerClientError(
            f"broker response {request_id} certificate chain is untrusted, invalid, expired or not valid for the requested DNS name"
        ) from exc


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


def _safe_text(value: str, maximum: int) -> str:
    return "".join(character if character.isprintable() else " " for character in value)[:maximum].strip()
