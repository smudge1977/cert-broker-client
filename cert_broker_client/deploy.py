"""nginx certificate installation, validation and reload helper."""
import argparse
import fcntl
import os
import shutil
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from .events import emit_event, event_step


class DeploymentError(RuntimeError):
    pass


def deploy_nginx(
    fullchain_src: Path,
    destination: Path,
    reload_command: list[str],
    *,
    nginx_test: list[str] | None = None,
) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    old = destination.with_name(destination.name + ".previous")
    staged_fd, staged_name = tempfile.mkstemp(prefix=f".{destination.name}.", dir=destination.parent)
    staged = Path(staged_name)
    os.close(staged_fd)
    activated = False
    try:
        shutil.copyfile(fullchain_src, staged)
        staged.chmod(0o644)
        if destination.exists():
            if old.exists():
                old.unlink()
            shutil.copy2(destination, old)
        os.replace(staged, destination)
        activated = True
        _run(
            (nginx_test or reload_command[:1]) + ["-t"],
            "nginx configuration validation failed",
            event_name="nginx.configuration_test",
        )
        _run(reload_command, "nginx reload failed", event_name="nginx.reload")
        if old.exists():
            old.unlink()
    except Exception:
        if activated:
            if destination.exists():
                destination.unlink()
            if old.exists():
                os.replace(old, destination)
        if staged.exists():
            staged.unlink()
        raise


def deploy_nginx_pair(
    fullchain_src: Path,
    service_key_src: Path,
    deployment_dir: Path,
    reload_command: list[str],
    *,
    nginx_test: list[str] | None = None,
    retain_versions: int = 3,
    request_id: str | None = None,
    name: str | None = None,
) -> None:
    if retain_versions < 1:
        raise DeploymentError("at least one deployment version must be retained")
    emit_event(
        "deployment.pair_validation.started",
        "started",
        "Checking certificate and service key pairing",
        request_id=request_id,
        name=name,
    )
    try:
        _validate_key_pair(fullchain_src, service_key_src)
    except DeploymentError as exc:
        emit_event(
            "deployment.pair_validation.completed",
            "failure",
            "Certificate and service key do not match",
            severity="error",
            request_id=request_id,
            name=name,
            reason=type(exc).__name__,
            exit_status=1,
        )
        raise
    emit_event(
        "deployment.pair_validation.completed",
        "success",
        "Certificate and service key match",
        request_id=request_id,
        name=name,
        exit_status=0,
    )
    deployment_dir.mkdir(parents=True, exist_ok=True, mode=0o750)
    current = deployment_dir / "current"
    lock_path = deployment_dir / ".deploy.lock"
    lock_started = time.monotonic()
    emit_event("deployment.lock.started", "started", "Waiting for deployment lock", request_id=request_id, name=name)
    try:
        lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    except OSError as exc:
        emit_event(
            "deployment.lock.completed",
            "failure",
            "Could not open deployment lock",
            severity="error",
            request_id=request_id,
            name=name,
            duration_ms=int((time.monotonic() - lock_started) * 1000),
            reason=type(exc).__name__,
            exit_status=1,
        )
        raise
    staging: Path | None = None
    temporary_link: Path | None = None
    activated = False
    locked = False
    try:
        try:
            os.fchmod(lock_fd, 0o600)
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
        except OSError as exc:
            emit_event(
                "deployment.lock.completed",
                "failure",
                "Could not acquire deployment lock",
                severity="error",
                request_id=request_id,
                name=name,
                duration_ms=int((time.monotonic() - lock_started) * 1000),
                reason=type(exc).__name__,
                exit_status=1,
            )
            raise
        locked = True
        emit_event(
            "deployment.lock.completed",
            "success",
            "Deployment lock acquired",
            request_id=request_id,
            name=name,
            duration_ms=int((time.monotonic() - lock_started) * 1000),
            exit_status=0,
        )
        with event_step("deployment.recovery_cleanup", "Removing abandoned staging artifacts"):
            _cleanup_staging_artifacts(deployment_dir)
        old_target = _current_target(current, deployment_dir)
        if old_target:
            _validate_key_pair(current / "fullchain.pem", current / "privkey.pem")
        staging = Path(tempfile.mkdtemp(prefix=".staging-", dir=deployment_dir))
        version_dir = deployment_dir / f"version-{uuid.uuid4().hex}"
        temporary_link = deployment_dir / f".current-{uuid.uuid4().hex}"
        staging_started = time.monotonic()
        staging_completed = False
        activation_started = False
        activation_completed = False
        emit_event(
            "deployment.staging.started",
            "started",
            "Staging versioned certificate and key",
            request_id=request_id,
            name=name,
        )
        try:
            _copy_and_sync(fullchain_src, staging / "fullchain.pem", 0o644)
            _copy_and_sync(service_key_src, staging / "privkey.pem", 0o600)
            os.chmod(staging, 0o750)
            _sync_directory(staging)
            os.replace(staging, version_dir)
            _sync_directory(deployment_dir)
            staging_completed = True
            emit_event(
                "deployment.staging.completed",
                "success",
                "Certificate and key staged",
                request_id=request_id,
                name=name,
                duration_ms=int((time.monotonic() - staging_started) * 1000),
                exit_status=0,
            )

            emit_event(
                "deployment.activation.started",
                "started",
                "Switching active certificate and key pair",
                request_id=request_id,
                name=name,
            )
            activation_started = True
            os.symlink(version_dir.name, temporary_link)
            os.replace(temporary_link, current)
            activated = True
            _sync_directory(deployment_dir)
            emit_event(
                "deployment.activation.completed",
                "success",
                "Active certificate and key pair switched",
                request_id=request_id,
                name=name,
                exit_status=0,
            )
            activation_completed = True
            _run(
                (nginx_test or reload_command[:1]) + ["-t"],
                "nginx configuration validation failed",
                event_name="nginx.configuration_test",
                request_id=request_id,
                name=name,
            )
            _run(
                reload_command,
                "nginx reload failed",
                event_name="nginx.reload",
                request_id=request_id,
                name=name,
            )
        except Exception as exc:
            rollback_log_error = None
            try:
                if activated:
                    try:
                        emit_event(
                            "deployment.rollback.started",
                            "started",
                            "Restoring previous active certificate pair",
                            request_id=request_id,
                            name=name,
                        )
                    except OSError as log_exc:
                        rollback_log_error = log_exc
                    _restore_current(current, old_target, deployment_dir)
            except OSError as rollback_exc:
                emit_event(
                    "deployment.rollback.completed",
                    "failure",
                    "Restoring previous certificate pair failed",
                    severity="error",
                    request_id=request_id,
                    name=name,
                    reason=type(rollback_exc).__name__,
                    exit_status=1,
                )
                raise DeploymentError(f"deployment failed and restoring the previous certificate pair failed: {rollback_exc}") from exc
            if activated:
                try:
                    emit_event(
                        "deployment.rollback.completed",
                        "success",
                        "Previous certificate pair restored",
                        request_id=request_id,
                        name=name,
                        exit_status=0,
                    )
                except OSError as log_exc:
                    rollback_log_error = rollback_log_error or log_exc
            if not staging_completed:
                emit_event(
                    "deployment.staging.completed",
                    "failure",
                    "Certificate and key staging failed",
                    severity="error",
                    request_id=request_id,
                    name=name,
                    duration_ms=int((time.monotonic() - staging_started) * 1000),
                    reason=type(exc).__name__,
                    exit_status=1,
                )
            if activation_started and not activation_completed:
                emit_event(
                    "deployment.activation.completed",
                    "failure",
                    "Switching active certificate and key pair failed",
                    severity="error",
                    request_id=request_id,
                    name=name,
                    reason=type(exc).__name__,
                    exit_status=1,
                )
            if version_dir.exists():
                try:
                    shutil.rmtree(version_dir)
                except OSError as cleanup_exc:
                    raise DeploymentError(f"rollback succeeded but removing the failed deployment version failed: {cleanup_exc}") from exc
            emit_event(
                "deployment.completed",
                "failure",
                "Certificate deployment failed",
                severity="error",
                request_id=request_id,
                name=name,
                reason=type(exc).__name__,
                exit_status=1,
            )
            if rollback_log_error is not None:
                raise DeploymentError("rollback succeeded but event output failed") from rollback_log_error
            raise
        try:
            with event_step("deployment.retention_cleanup", "Removing old inactive deployment versions"):
                _prune_versions(deployment_dir, current, retain_versions)
        except OSError as exc:
            raise DeploymentError(f"certificate pair is active, but old deployment cleanup failed: {exc}") from exc
        emit_event(
            "deployment.completed",
            "success",
            "Certificate pair is active",
            request_id=request_id,
            name=name,
            exit_status=0,
        )
    finally:
        if staging is not None and staging.exists():
            shutil.rmtree(staging)
        if temporary_link is not None and temporary_link.is_symlink():
            temporary_link.unlink()
        try:
            if locked:
                emit_event("deployment.lock.release.started", "started", "Releasing deployment lock", request_id=request_id, name=name)
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                except OSError as exc:
                    emit_event(
                        "deployment.lock.release.completed",
                        "failure",
                        "Deployment lock release failed",
                        severity="error",
                        request_id=request_id,
                        name=name,
                        reason=type(exc).__name__,
                        exit_status=1,
                    )
                    raise
                emit_event(
                    "deployment.lock.release.completed",
                    "success",
                    "Deployment lock released",
                    request_id=request_id,
                    name=name,
                    exit_status=0,
                )
        finally:
            os.close(lock_fd)


def _cleanup_staging_artifacts(deployment_dir: Path) -> None:
    for path in deployment_dir.iterdir():
        if path.name.startswith(".staging-") and path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
        elif path.name.startswith((".current-", ".rollback-")) and path.is_symlink():
            path.unlink()


def _validate_key_pair(fullchain_src: Path, service_key_src: Path) -> None:
    try:
        certs = x509.load_pem_x509_certificates(fullchain_src.read_bytes())
        key = serialization.load_pem_private_key(service_key_src.read_bytes(), password=None)
    except (OSError, ValueError, TypeError) as exc:
        raise DeploymentError("cannot read the fullchain or service private key") from exc
    if not certs:
        raise DeploymentError("fullchain contains no certificates")
    cert_key = certs[0].public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    service_key = key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if cert_key != service_key:
        raise DeploymentError("service private key does not match the fullchain leaf")


def _current_target(current: Path, deployment_dir: Path) -> str | None:
    if not current.is_symlink():
        if current.exists():
            raise DeploymentError(f"current deployment path is not a symlink: {current}")
        return None
    target = Path(os.readlink(current))
    if target.is_absolute() or target.parent != Path(".") or not target.name.startswith("version-"):
        raise DeploymentError(f"current deployment symlink points outside the managed directory: {current}")
    if not (deployment_dir / target).is_dir():
        raise DeploymentError(f"current deployment symlink target does not exist: {current}")
    return target.name


def _copy_and_sync(source: Path, destination: Path, mode: int) -> None:
    with source.open("rb") as source_file, destination.open("wb") as destination_file:
        os.fchmod(destination_file.fileno(), mode)
        shutil.copyfileobj(source_file, destination_file)
        destination_file.flush()
        os.fsync(destination_file.fileno())


def _sync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _restore_current(current: Path, old_target: str | None, deployment_dir: Path) -> None:
    if old_target is None:
        current.unlink(missing_ok=True)
    else:
        temporary_link = deployment_dir / f".rollback-{uuid.uuid4().hex}"
        try:
            os.symlink(old_target, temporary_link)
            os.replace(temporary_link, current)
        finally:
            temporary_link.unlink(missing_ok=True)
    _sync_directory(deployment_dir)


def _prune_versions(deployment_dir: Path, current: Path, retain_versions: int) -> None:
    active_target = _current_target(current, deployment_dir)
    versions = sorted(
        (path for path in deployment_dir.glob("version-*") if path.is_dir()),
        key=lambda path: path.stat().st_mtime_ns,
        reverse=True,
    )
    retained = {path.name for path in versions[:retain_versions]}
    if active_target:
        retained.add(active_target)
    for version in versions:
        if version.name not in retained:
            shutil.rmtree(version)


def _run(
    command: list[str],
    message: str,
    *,
    event_name: str = "nginx.operation",
    request_id: str | None = None,
    name: str | None = None,
) -> None:
    started = time.monotonic()
    emit_event(event_name + ".started", "started", message, request_id=request_id, name=name)
    try:
        subprocess.run(command, check=True, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        emit_event(
            event_name + ".completed",
            "failure",
            message,
            severity="error",
            request_id=request_id,
            name=name,
            duration_ms=int((time.monotonic() - started) * 1000),
            reason=type(exc).__name__,
            exit_status=getattr(exc, "returncode", 124 if isinstance(exc, subprocess.TimeoutExpired) else 1),
        )
        raise DeploymentError(message) from exc
    emit_event(
        event_name + ".completed",
        "success",
        message,
        request_id=request_id,
        name=name,
        duration_ms=int((time.monotonic() - started) * 1000),
        exit_status=0,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Install a fullchain and validate and reload nginx")
    parser.add_argument("fullchain")
    parser.add_argument("destination")
    parser.add_argument(
        "--nginx-command",
        default="nginx",
        help="nginx executable or container wrapper; default: nginx",
    )
    parser.add_argument(
        "--reload-command",
        default="nginx -s reload",
        help="full reload command; default: nginx -s reload",
    )
    args = parser.parse_args(argv)
    nginx = [args.nginx_command]
    reload = args.reload_command.split()
    try:
        deploy_nginx(Path(args.fullchain), Path(args.destination), reload, nginx_test=nginx)
    except DeploymentError as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
