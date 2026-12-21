"""nginx certificate installation, validation and reload helper."""
import argparse
import fcntl
import json
import os
import shutil
import stat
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


_TRANSACTION_FILE = ".deployment-transaction.json"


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
    validation_command: list[str] | None = None,
    retain_versions: int = 3,
    request_id: str | None = None,
    name: str | None = None,
) -> None:
    if retain_versions < 1:
        raise DeploymentError("at least one deployment version must be retained")
    if validation_command is not None and (
        not validation_command or any(not part for part in validation_command)
    ):
        raise DeploymentError("validation command must be a non-empty argument vector")
    if not reload_command or any(not part for part in reload_command):
        raise DeploymentError("reload command must be a non-empty argument vector")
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
    hook_environment = _deployment_environment(deployment_dir, current, name, request_id)
    validation_argv = validation_command or (nginx_test or reload_command[:1]) + ["-t"]
    transaction_written = False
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
        with event_step(
            "deployment.recovery_cleanup",
            "Recovering interrupted deployment and cleaning abandoned staging artifacts",
        ):
            _recover_deployment_transaction(
                deployment_dir,
                current,
                validation_argv,
                reload_command,
            )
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

            transaction = {
                "version": 1,
                "phase": "prepared",
                "old_target": old_target,
                "candidate": version_dir.name,
                "request_id": request_id,
                "name": name,
            }
            _write_transaction(deployment_dir, transaction)
            transaction_written = True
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
            transaction["phase"] = "activated"
            _write_transaction(deployment_dir, transaction)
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
                validation_argv,
                "deployment validation failed",
                event_name="nginx.configuration_test",
                request_id=request_id,
                name=name,
                env=hook_environment,
            )
            _run(
                reload_command,
                "nginx reload failed",
                event_name="nginx.reload",
                request_id=request_id,
                name=name,
                env=hook_environment,
            )
            transaction["phase"] = "committed"
            _write_transaction(deployment_dir, transaction)
            _remove_transaction(deployment_dir)
            transaction_written = False
        except Exception as exc:
            rollback_log_error = None
            try:
                if activated:
                    transaction["phase"] = "rollback_pending"
                    transaction_error = None
                    try:
                        _write_transaction(deployment_dir, transaction)
                    except (OSError, DeploymentError) as state_error:
                        transaction_error = state_error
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
                    if old_target:
                        rollback_environment = _deployment_environment(
                            deployment_dir, current, name, request_id
                        )
                        _run(
                            validation_argv,
                            "previous deployment validation failed",
                            event_name="deployment.rollback_validation",
                            request_id=request_id,
                            name=name,
                            env=rollback_environment,
                        )
                        _run(
                            reload_command,
                            "previous deployment reload failed",
                            event_name="deployment.rollback_reload",
                            request_id=request_id,
                            name=name,
                            env=rollback_environment,
                        )
                    try:
                        _remove_transaction(deployment_dir)
                        transaction_written = False
                        transaction_error = None
                    except (OSError, DeploymentError) as state_error:
                        transaction_error = transaction_error or state_error
                    if transaction_error is not None:
                        raise DeploymentError(
                            "previous pair was restored but transaction recovery state remains"
                        ) from transaction_error
                elif transaction_written:
                    _remove_transaction(deployment_dir)
                    transaction_written = False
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
            except DeploymentError as rollback_exc:
                emit_event(
                    "deployment.rollback.completed",
                    "failure",
                    "Restoring the previous certificate pair failed",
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
            if version_dir.exists() and not transaction_written:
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


def _deployment_environment(
    deployment_dir: Path,
    current: Path,
    name: str | None,
    request_id: str | None,
) -> dict[str, str]:
    environment = os.environ.copy()
    environment.update(
        {
            "CERT_BROKER_DEPLOYMENT_DIR": str(deployment_dir.resolve()),
            "CERT_BROKER_CURRENT_DIR": str(current),
            "CERT_BROKER_FULLCHAIN": str(current / "fullchain.pem"),
            "CERT_BROKER_PRIVATE_KEY": str(current / "privkey.pem"),
            "CERT_BROKER_NAME": name or "",
            "CERT_BROKER_REQUEST_ID": request_id or "",
        }
    )
    return environment


def recover_deployment(
    deployment_dir: Path,
    reload_command: list[str],
    *,
    nginx_test: list[str],
    validation_command: list[str] | None = None,
) -> None:
    lock_path = deployment_dir / ".deploy.lock"
    with event_step("deployment.recovery_lock.open", "Opening deployment recovery lock"):
        lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        with event_step("deployment.recovery_lock.acquire", "Acquiring deployment recovery lock"):
            os.fchmod(lock_fd, 0o600)
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
        try:
            with event_step(
                "deployment.recovery_cleanup",
                "Recovering interrupted deployment and cleaning abandoned staging artifacts",
            ):
                _recover_deployment_transaction(
                    deployment_dir,
                    deployment_dir / "current",
                    validation_command or nginx_test + ["-t"],
                    reload_command,
                )
                _cleanup_staging_artifacts(deployment_dir)
        finally:
            with event_step("deployment.recovery_lock.release", "Releasing deployment recovery lock"):
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
    finally:
        os.close(lock_fd)


def _write_transaction(deployment_dir: Path, transaction: dict) -> None:
    transaction_path = deployment_dir / _TRANSACTION_FILE
    if transaction_path.is_symlink():
        raise DeploymentError("deployment transaction path must not be a symbolic link")
    temporary_path: Path | None = None
    try:
        fd, filename = tempfile.mkstemp(prefix=".transaction-", dir=deployment_dir)
        temporary_path = Path(filename)
        payload = json.dumps(transaction, separators=(",", ":"), ensure_ascii=True).encode()
        with os.fdopen(fd, "wb") as transaction_file:
            os.fchmod(transaction_file.fileno(), 0o600)
            transaction_file.write(payload)
            transaction_file.flush()
            os.fsync(transaction_file.fileno())
        os.replace(temporary_path, transaction_path)
        _sync_directory(deployment_dir)
    except OSError as exc:
        raise DeploymentError("cannot persist deployment transaction state") from exc
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def _read_transaction(deployment_dir: Path) -> dict | None:
    transaction_path = deployment_dir / _TRANSACTION_FILE
    try:
        metadata = transaction_path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(metadata.st_mode):
        raise DeploymentError("deployment transaction state must be a regular file")
    if stat.S_IMODE(metadata.st_mode) & 0o077:
        raise DeploymentError("deployment transaction state permissions must be 0600")
    try:
        fd = os.open(transaction_path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "r", encoding="utf-8") as transaction_file:
            transaction = json.load(transaction_file)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise DeploymentError("deployment transaction state is unreadable or malformed") from exc
    if (
        not isinstance(transaction, dict)
        or type(transaction.get("version")) is not int
        or transaction.get("version") != 1
    ):
        raise DeploymentError("deployment transaction state has an unsupported format")
    if set(transaction) != {
        "version", "phase", "old_target", "candidate", "request_id", "name"
    }:
        raise DeploymentError("deployment transaction state has an invalid shape")
    if transaction.get("phase") not in {"prepared", "activated", "rollback_pending", "committed"}:
        raise DeploymentError("deployment transaction state has an invalid phase")
    _validate_version_name(transaction.get("candidate"))
    old_target = transaction.get("old_target")
    if old_target is not None:
        _validate_version_name(old_target)
        old_path = deployment_dir / old_target
        if old_path.is_symlink() or not old_path.is_dir():
            raise DeploymentError("deployment transaction references an invalid previous version")
    candidate_path = deployment_dir / transaction["candidate"]
    if candidate_path.is_symlink() or (
        candidate_path.exists() and not candidate_path.is_dir()
    ):
        raise DeploymentError("deployment transaction references an invalid candidate version")
    for field in ("request_id", "name"):
        if transaction.get(field) is not None and not isinstance(transaction[field], str):
            raise DeploymentError("deployment transaction state has invalid correlation data")
    return transaction


def _validate_version_name(value: object) -> None:
    if (
        not isinstance(value, str)
        or not value.startswith("version-")
        or value in {"version-", "version-.", "version-.."}
        or Path(value).name != value
    ):
        raise DeploymentError("deployment transaction contains an unsafe version path")


def _remove_transaction(deployment_dir: Path) -> None:
    transaction_path = deployment_dir / _TRANSACTION_FILE
    try:
        metadata = transaction_path.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISREG(metadata.st_mode):
        raise DeploymentError("deployment transaction state must be a regular file")
    transaction_path.unlink()
    _sync_directory(deployment_dir)


def _remove_version(deployment_dir: Path, version_name: str) -> None:
    _validate_version_name(version_name)
    version_path = deployment_dir / version_name
    if version_path.is_symlink():
        raise DeploymentError("deployment version path must not be a symbolic link")
    if version_path.exists():
        if not version_path.is_dir():
            raise DeploymentError("deployment version path is not a directory")
        shutil.rmtree(version_path)


def _recover_deployment_transaction(
    deployment_dir: Path,
    current: Path,
    validation_command: list[str],
    reload_command: list[str],
) -> None:
    transaction = _read_transaction(deployment_dir)
    if transaction is None:
        return
    request_id = transaction.get("request_id")
    name = transaction.get("name")
    with event_step(
        "deployment.recovery",
        "Recovering interrupted certificate deployment",
        request_id=request_id,
        name=name,
    ):
        phase = transaction["phase"]
        old_target = transaction["old_target"]
        candidate = transaction["candidate"]
        active_target = _current_target(current, deployment_dir)
        if phase == "committed":
            if active_target != candidate:
                raise DeploymentError("committed deployment does not match the active version")
            _remove_transaction(deployment_dir)
            return
        if active_target not in {old_target, candidate}:
            raise DeploymentError("active deployment does not match interrupted transaction state")
        if phase == "prepared" and active_target == old_target:
            _remove_version(deployment_dir, candidate)
            _remove_transaction(deployment_dir)
            return
        if active_target == candidate:
            transaction["phase"] = "rollback_pending"
            _write_transaction(deployment_dir, transaction)
            _restore_current(current, old_target, deployment_dir)
        if phase != "prepared" and old_target is not None:
            _validate_key_pair(current / "fullchain.pem", current / "privkey.pem")
            environment = _deployment_environment(deployment_dir, current, name, request_id)
            _run(
                validation_command,
                "previous deployment validation failed",
                event_name="deployment.recovery_validation",
                request_id=request_id,
                name=name,
                env=environment,
            )
            _run(
                reload_command,
                "previous deployment reload failed",
                event_name="deployment.recovery_reload",
                request_id=request_id,
                name=name,
                env=environment,
            )
        _remove_version(deployment_dir, candidate)
        _remove_transaction(deployment_dir)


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
    target_path = deployment_dir / target
    if target_path.is_symlink() or not target_path.is_dir():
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
    env: dict[str, str] | None = None,
) -> None:
    started = time.monotonic()
    emit_event(event_name + ".started", "started", message, request_id=request_id, name=name)
    try:
        subprocess.run(command, check=True, capture_output=True, text=True, timeout=30, env=env)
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
