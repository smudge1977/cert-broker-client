"""Validated TOML configuration for certificate renewal."""
from dataclasses import dataclass
import math
from pathlib import Path
import tomllib

from .errors import BrokerClientError
from .keys import normalize_dns_names


@dataclass(frozen=True)
class CertificateConfig:
    name: str
    service_key: Path
    deployment_dir: Path
    key_type: str = "ec"


@dataclass(frozen=True)
class RenewalConfig:
    broker_url: str
    client_cert: Path
    client_key: Path
    certificates: tuple[CertificateConfig, ...]
    renew_before_days: int = 30
    server_ca: Path | None = None
    issued_ca: Path | None = None
    timeout: float = 300
    nginx_command: str = "nginx"
    validation_command: tuple[str, ...] | None = None
    reload_command: tuple[str, ...] = ("nginx", "-s", "reload")


def load_config(path: Path) -> RenewalConfig:
    try:
        raw = tomllib.loads(path.read_text())
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise BrokerClientError(f"cannot read renewal configuration: {path}") from exc
    allowed = {
        "version", "broker_url", "client_cert", "client_key", "server_ca", "issued_ca",
        "timeout", "renew_before_days", "nginx_command", "validation_command",
        "reload_command", "certificates",
    }
    _reject_unknown(raw, allowed, "configuration")
    if raw.get("version") != 1:
        raise BrokerClientError("renewal configuration must set version = 1")
    broker_url = _required_string(raw, "broker_url", "configuration")
    client_cert = _config_path(raw, "client_cert", path)
    client_key = _config_path(raw, "client_key", path)
    server_ca = _optional_path(raw, "server_ca", path)
    issued_ca = _optional_path(raw, "issued_ca", path)
    timeout = raw.get("timeout", 300)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise BrokerClientError("timeout must be a positive number")
    renew_before_days = raw.get("renew_before_days", 30)
    if isinstance(renew_before_days, bool) or not isinstance(renew_before_days, int) or renew_before_days < 1:
        raise BrokerClientError("renew_before_days must be a positive integer")
    nginx_command = raw.get("nginx_command", "nginx")
    if not isinstance(nginx_command, str) or not nginx_command:
        raise BrokerClientError("nginx_command must be a non-empty string")
    validation_command = raw.get("validation_command")
    if validation_command is not None and (
        not isinstance(validation_command, list)
        or not validation_command
        or any(not isinstance(part, str) or not part for part in validation_command)
    ):
        raise BrokerClientError("validation_command must be a non-empty array of strings")
    reload_command = raw.get("reload_command", ["nginx", "-s", "reload"])
    if not isinstance(reload_command, list) or not reload_command or any(
        not isinstance(part, str) or not part for part in reload_command
    ):
        raise BrokerClientError("reload_command must be a non-empty array of strings")

    raw_certificates = raw.get("certificates")
    if not isinstance(raw_certificates, list) or not raw_certificates:
        raise BrokerClientError("certificates must contain at least one certificate entry")
    certificates = []
    for index, item in enumerate(raw_certificates):
        context = f"certificates[{index}]"
        if not isinstance(item, dict):
            raise BrokerClientError(f"{context} must be a table")
        _reject_unknown(item, {"name", "service_key", "deployment_dir", "key_type"}, context)
        name = normalize_dns_names([_required_string(item, "name", context)])[0]
        key_type = item.get("key_type", "ec")
        if key_type not in {"ec", "rsa"}:
            raise BrokerClientError(f"{context}.key_type must be 'ec' or 'rsa'")
        certificates.append(
            CertificateConfig(
                name=name,
                service_key=_config_path(item, "service_key", path),
                deployment_dir=_config_path(item, "deployment_dir", path),
                key_type=key_type,
            )
        )
    names = [certificate.name for certificate in certificates]
    directories = [certificate.deployment_dir for certificate in certificates]
    if len(set(names)) != len(names):
        raise BrokerClientError("certificate DNS names must be unique")
    if len(set(directories)) != len(directories):
        raise BrokerClientError("each certificate must use a distinct deployment_dir")

    return RenewalConfig(
        broker_url=broker_url,
        client_cert=client_cert,
        client_key=client_key,
        certificates=tuple(certificates),
        renew_before_days=renew_before_days,
        server_ca=server_ca,
        issued_ca=issued_ca,
        timeout=float(timeout),
        nginx_command=nginx_command,
        validation_command=tuple(validation_command) if validation_command is not None else None,
        reload_command=tuple(reload_command),
    )


def _required_string(values: dict, key: str, context: str) -> str:
    value = values.get(key)
    if not isinstance(value, str) or not value:
        raise BrokerClientError(f"{context}.{key} must be a non-empty string")
    return value


def _config_path(values: dict, key: str, config_path: Path) -> Path:
    value = _required_string(values, key, "configuration")
    path = Path(value).expanduser()
    return path if path.is_absolute() else (config_path.parent / path).resolve()


def _optional_path(values: dict, key: str, config_path: Path) -> Path | None:
    if key not in values:
        return None
    return _config_path(values, key, config_path)


def _reject_unknown(values: dict, allowed: set[str], context: str) -> None:
    unknown = set(values) - allowed
    if unknown:
        raise BrokerClientError(f"unknown {context} field(s): {', '.join(sorted(unknown))}")
