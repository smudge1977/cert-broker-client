"""Expiry-driven certificate renewal and nginx deployment."""
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import fcntl
import os
from pathlib import Path
import tempfile
import time

from cryptography import x509

from .client import (
    BrokerResponse,
    _certificate_names,
    _validate_chain,
    _validate_leaf_usage,
    request_certificate_for_names,
)
from .config import CertificateConfig, RenewalConfig
from .deploy import DeploymentError, _validate_key_pair, deploy_nginx_pair, recover_deployment
from .errors import BrokerClientError
from .events import emit_event


@dataclass(frozen=True)
class RenewalResult:
    name: str
    status: str
    request_id: str | None = None
    error: str | None = None


def renew_certificates(
    config: RenewalConfig,
    *,
    force: bool = False,
    rotate_keys: bool = False,
) -> tuple[RenewalResult, ...]:
    results = []
    for certificate in config.certificates:
        started = time.monotonic()
        try:
            results.append(
                _renew_one(config, certificate, force=force, rotate_key=rotate_keys)
            )
        except (BrokerClientError, DeploymentError, OSError, ValueError) as exc:
            emit_event(
                "renewal.certificate.completed",
                "failure",
                "Certificate renewal failed",
                severity="error",
                name=certificate.name,
                reason=type(exc).__name__,
                exit_status=1,
                duration_ms=int((time.monotonic() - started) * 1000),
            )
            results.append(RenewalResult(certificate.name, "failed", error=str(exc)))
    return tuple(results)


def _renew_one(
    config: RenewalConfig,
    certificate: CertificateConfig,
    *,
    force: bool,
    rotate_key: bool,
) -> RenewalResult:
    deployment_dir = certificate.deployment_dir
    started = time.monotonic()
    emit_event("renewal.certificate.started", "started", "Checking certificate renewal", name=certificate.name)
    deployment_dir.mkdir(parents=True, exist_ok=True, mode=0o750)
    with _renewal_lock(deployment_dir, certificate.name):
        recover_deployment(
            deployment_dir,
            list(config.reload_command),
            nginx_test=[config.nginx_command],
            validation_command=(
                list(config.validation_command) if config.validation_command is not None else None
            ),
        )
        current = deployment_dir / "current"
        active_chain = current / "fullchain.pem"
        active_key = current / "privkey.pem"
        emit_event("renewal.decision.started", "started", "Checking active certificate expiry", name=certificate.name)
        decision_started = time.monotonic()
        if current.exists() or current.is_symlink():
            try:
                due = _renewal_due(
                    active_chain,
                    active_key,
                    certificate.name,
                    config.issued_ca,
                    config.renew_before_days,
                    force,
                )
            except (BrokerClientError, DeploymentError, OSError, ValueError) as exc:
                emit_event(
                    "renewal.decision.completed",
                    "failure",
                    "Active certificate could not be safely evaluated",
                    severity="error",
                    name=certificate.name,
                    exit_status=1,
                    reason=type(exc).__name__,
                    duration_ms=int((time.monotonic() - decision_started) * 1000),
                )
                raise
            key_path = certificate.service_key if rotate_key else active_key
        else:
            due = True
            key_path = certificate.service_key
        if not due:
            emit_event(
                "renewal.decision.completed",
                "skipped",
                "Active certificate is outside the renewal window",
                name=certificate.name,
                exit_status=0,
                duration_ms=int((time.monotonic() - decision_started) * 1000),
            )
            emit_event(
                "renewal.certificate.completed",
                "not_due",
                "Certificate renewal is not due",
                name=certificate.name,
                exit_status=0,
                duration_ms=int((time.monotonic() - started) * 1000),
            )
            return RenewalResult(certificate.name, "not_due")
        emit_event(
            "renewal.decision.completed",
            "due",
            "Certificate is due for renewal",
            name=certificate.name,
            exit_status=0,
            duration_ms=int((time.monotonic() - decision_started) * 1000),
        )

        response = request_certificate_for_names(
            config.broker_url,
            key_path,
            [certificate.name],
            config.client_cert,
            config.client_key,
            server_ca=config.server_ca,
            issued_ca=config.issued_ca,
            timeout=config.timeout,
            rotate_key=rotate_key,
            key_type=certificate.key_type,
        )
        service_key_path = response.service_key_path or key_path
        staged_chain = _write_staged_chain(deployment_dir, response)
        try:
            deploy_nginx_pair(
                staged_chain,
                service_key_path,
                deployment_dir,
                list(config.reload_command),
                nginx_test=[config.nginx_command],
                validation_command=(
                    list(config.validation_command) if config.validation_command is not None else None
                ),
                request_id=response.request_id,
                name=certificate.name,
            )
        finally:
            staged_chain.unlink(missing_ok=True)
        emit_event(
            "renewal.certificate.completed",
            "renewed",
            "Certificate renewed and deployed",
            request_id=response.request_id,
            name=certificate.name,
            exit_status=0,
            duration_ms=int((time.monotonic() - started) * 1000),
        )
        return RenewalResult(certificate.name, "renewed", request_id=response.request_id)


def _renewal_due(
    fullchain_path: Path,
    service_key_path: Path,
    name: str,
    issued_ca: Path | None,
    renew_before_days: int,
    force: bool,
) -> bool:
    try:
        certs = x509.load_pem_x509_certificates(fullchain_path.read_bytes())
    except (OSError, ValueError) as exc:
        raise BrokerClientError(f"cannot inspect active certificate for {name}") from exc
    if not certs:
        raise BrokerClientError(f"active fullchain for {name} contains no certificates")
    leaf = certs[0]
    _validate_key_pair(fullchain_path, service_key_path)

    now = datetime.now(timezone.utc)
    if force or leaf.not_valid_before_utc > now or leaf.not_valid_after_utc <= now:
        return True
    if leaf.not_valid_after_utc <= now + timedelta(days=renew_before_days):
        return True
    actual_names = set(_certificate_names(leaf))
    if actual_names != {name}:
        raise BrokerClientError(f"active certificate names do not match configured name {name}")
    _validate_leaf_usage(leaf, "active")
    _validate_chain(certs, (name,), "active", issued_ca=issued_ca)
    return False


def _write_staged_chain(deployment_dir: Path, response: BrokerResponse) -> Path:
    fd, filename = tempfile.mkstemp(prefix=".fullchain-", dir=deployment_dir)
    path = Path(filename)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as staged:
            staged.write(response.fullchain_pem)
            staged.flush()
            os.fsync(staged.fileno())
        os.chmod(path, 0o644)
        return path
    except Exception:
        path.unlink(missing_ok=True)
        raise


@contextmanager
def _renewal_lock(deployment_dir: Path, name: str):
    started = time.monotonic()
    emit_event("renewal.lock.started", "started", "Waiting for certificate renewal lock", name=name)
    lock_path = deployment_dir / ".renew.lock"
    try:
        lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    except OSError as exc:
        emit_event(
            "renewal.lock.completed",
            "failure",
            "Could not open certificate renewal lock",
            severity="error",
            name=name,
            duration_ms=int((time.monotonic() - started) * 1000),
            reason=type(exc).__name__,
        )
        raise
    try:
        os.fchmod(lock_fd, 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
    except OSError as exc:
        try:
            emit_event(
                "renewal.lock.completed",
                "failure",
                "Could not acquire certificate renewal lock",
                severity="error",
                name=name,
                duration_ms=int((time.monotonic() - started) * 1000),
                reason=type(exc).__name__,
            )
        finally:
            os.close(lock_fd)
        raise
    try:
        emit_event(
            "renewal.lock.completed",
            "success",
            "Certificate renewal lock acquired",
            name=name,
            duration_ms=int((time.monotonic() - started) * 1000),
        )
        yield
    finally:
        try:
            emit_event("renewal.lock.release.started", "started", "Releasing certificate renewal lock", name=name)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            except OSError as exc:
                emit_event(
                    "renewal.lock.release.completed",
                    "failure",
                    "Certificate renewal lock release failed",
                    severity="error",
                    name=name,
                    reason=type(exc).__name__,
                    exit_status=1,
                )
                raise
            emit_event(
                "renewal.lock.release.completed",
                "success",
                "Certificate renewal lock released",
                name=name,
                exit_status=0,
            )
        finally:
            os.close(lock_fd)
