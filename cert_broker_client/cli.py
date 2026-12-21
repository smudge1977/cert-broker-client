"""Command-line entry point for the standalone certificate client."""
import argparse
import math
import os
from pathlib import Path
import shlex
import sys
import tempfile

from .client import BrokerClientError, request_certificate, request_certificate_for_names
from .config import CertificateConfig, RenewalConfig, load_config
from .deploy import DeploymentError, deploy_nginx, deploy_nginx_pair
from .events import EventLogger, event_scope, event_step
from .keys import normalize_dns_names
from .renewal import renew_certificates


class _EventArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        EventLogger().emit(
            "cli.arguments.completed",
            "failure",
            "Command arguments are invalid",
            severity="error",
            reason="invalid_arguments",
            exit_status=2,
        )
        self.print_usage(sys.stdout)
        print(f"{self.prog}: error: {message}", file=sys.stdout)
        raise SystemExit(2)


def main(argv: list[str] | None = None) -> int:
    parser = _EventArgumentParser(prog="cert-broker-client")
    sub = parser.add_subparsers(dest="command", required=True)

    request = sub.add_parser("request", help="submit a local CSR and check the returned leaf")
    request.add_argument("--broker-url", required=True)
    request.add_argument("--csr", type=Path, help="existing CSR; use instead of --service-key and --name")
    request.add_argument("--service-key", type=Path, help="local service key to reuse or create")
    request.add_argument("--name", action="append", dest="dns_names", help="DNS name to include (repeatable)")
    request.add_argument("--rotate-key", action="store_true", help="replace the service key before creating the CSR")
    request.add_argument("--key-type", choices=("ec", "rsa"), default="ec", help="key type when creating or rotating")
    request.add_argument("--client-cert", type=Path, required=True)
    request.add_argument("--client-key", type=Path, required=True)
    request.add_argument("--server-ca", type=Path)
    request.add_argument(
        "--issued-ca",
        type=Path,
        help="CA bundle for validating the issued certificate (defaults to the system trust store)",
    )
    request.add_argument("--timeout", type=float, default=300)
    request.add_argument("--output", type=Path, required=True)
    request.add_argument("--run-id", help="reuse a run ID to correlate separate command invocations")

    deploy = sub.add_parser("deploy-nginx", help="atomically install a fullchain and reload nginx")
    deploy.add_argument("--fullchain", type=Path, required=True)
    deploy.add_argument("--destination", type=Path, required=True)
    deploy.add_argument("--nginx-command", default="nginx")
    deploy.add_argument("--reload-command", default="nginx -s reload")
    deploy.add_argument("--run-id", help="reuse a run ID to correlate separate command invocations")

    deploy_pair = sub.add_parser(
        "deploy-nginx-pair",
        help="atomically activate a fullchain and matching service key through a current symlink",
    )
    deploy_pair.add_argument("--fullchain", type=Path, required=True)
    deploy_pair.add_argument("--service-key", type=Path, required=True)
    deploy_pair.add_argument("--deployment-dir", type=Path, required=True)
    deploy_pair.add_argument("--nginx-command", default="nginx")
    deploy_pair.add_argument("--reload-command", default="nginx -s reload")
    deploy_pair.add_argument("--run-id", help="reuse a run ID to correlate separate command invocations")
    deploy_pair.add_argument("--request-id", help="broker request ID from the matching request command")
    deploy_pair.add_argument("--name", help="DNS name for lifecycle event correlation")

    renew = sub.add_parser("renew", help="check expiry and renew one or more nginx certificates")
    renew.add_argument("--config", type=Path, help="TOML manifest for a daily batch renewal")
    renew.add_argument("--broker-url")
    renew.add_argument("--client-cert", type=Path)
    renew.add_argument("--client-key", type=Path)
    renew.add_argument("--server-ca", type=Path)
    renew.add_argument("--issued-ca", type=Path)
    renew.add_argument("--timeout", type=float, default=300)
    renew.add_argument("--renew-before-days", type=int, default=30)
    renew.add_argument("--service-key", type=Path)
    renew.add_argument("--name", help="single DNS name for this nginx server block")
    renew.add_argument("--key-type", choices=("ec", "rsa"), default="ec")
    renew.add_argument("--deployment-dir", type=Path)
    renew.add_argument("--nginx-command", default="nginx")
    renew.add_argument(
        "--validation-command",
        help="shell-free command line for deployment validation; defaults to nginx -t",
    )
    renew.add_argument("--reload-command", default="nginx -s reload")
    renew.add_argument("--force", action="store_true", help="renew even if the active certificate is not due")
    renew.add_argument("--rotate-key", action="store_true", help="stage a new local service key for this renewal")
    renew.add_argument("--run-id", help="reuse a run ID to correlate separate command invocations")

    args = parser.parse_args(argv)
    try:
        with event_scope(args.command, getattr(args, "run_id", None)) as operation:
            if args.command == "renew":
                with event_step("renewal.configuration", "Loading and validating renewal configuration"):
                    config = _renewal_config_from_args(args)
                results = renew_certificates(config, force=args.force, rotate_keys=args.rotate_key)
                for result in results:
                    detail = f" request_id={result.request_id}" if result.request_id else ""
                    detail += f" error={result.error}" if result.error else ""
                    print(f"name={result.name} status={result.status}{detail}")
                if any(result.status == "failed" for result in results):
                    operation.finish("failure", reason="certificate_renewal_failed", exit_status=1)
                    return 1
                return 0
            if args.command == "request":
                if args.csr:
                    if args.service_key or args.dns_names or args.rotate_key:
                        raise BrokerClientError("--csr cannot be combined with service-key or DNS-name options")
                    result = request_certificate(
                        args.broker_url,
                        args.csr,
                        args.client_cert,
                        args.client_key,
                        server_ca=args.server_ca,
                        issued_ca=args.issued_ca,
                        timeout=args.timeout,
                    )
                else:
                    if not args.service_key or not args.dns_names:
                        raise BrokerClientError("provide --csr or both --service-key and at least one --name")
                    result = request_certificate_for_names(
                        args.broker_url,
                        args.service_key,
                        args.dns_names,
                        args.client_cert,
                        args.client_key,
                        server_ca=args.server_ca,
                        issued_ca=args.issued_ca,
                        timeout=args.timeout,
                        rotate_key=args.rotate_key,
                        key_type=args.key_type,
                    )
                _write_fullchain(args.output, result.fullchain_pem)
                print(f"request_id={result.request_id or 'unknown'} names={','.join(result.names)} not_after={result.not_after}")
                if result.service_key_path is not None:
                    print(f"service_key={result.service_key_path}")
                return 0
            if args.command == "deploy-nginx":
                deploy_nginx(
                    args.fullchain,
                    args.destination,
                    args.reload_command.split(),
                    nginx_test=[args.nginx_command],
                )
                return 0
            deploy_nginx_pair(
                args.fullchain,
                args.service_key,
                args.deployment_dir,
                args.reload_command.split(),
                nginx_test=[args.nginx_command],
                request_id=args.request_id,
                name=args.name,
            )
            return 0
    except (BrokerClientError, DeploymentError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stdout)
        return 1
    return 0


def _renewal_config_from_args(args) -> RenewalConfig:
    if args.config:
        configured_options = (
            args.broker_url, args.client_cert, args.client_key, args.server_ca,
            args.issued_ca, args.service_key, args.name, args.deployment_dir,
            args.validation_command,
        )
        if any(value is not None for value in configured_options):
            raise BrokerClientError("--config cannot be combined with per-certificate configuration options")
        return load_config(args.config)

    required = (
        args.broker_url, args.client_cert, args.client_key,
        args.service_key, args.name, args.deployment_dir,
    )
    if not all(required):
        raise BrokerClientError(
            "provide --config or all of --broker-url, --client-cert, --client-key, "
            "--service-key, --name and --deployment-dir"
        )
    if not math.isfinite(args.timeout) or args.timeout <= 0 or args.renew_before_days < 1:
        raise BrokerClientError("--timeout and --renew-before-days must be positive")
    reload_command = tuple(shlex.split(args.reload_command))
    if not reload_command:
        raise BrokerClientError("--reload-command must not be empty")
    validation_command = (
        tuple(shlex.split(args.validation_command))
        if args.validation_command is not None
        else None
    )
    if args.validation_command is not None and (
        not validation_command or not validation_command[0]
    ):
        raise BrokerClientError("--validation-command must not be empty")
    return RenewalConfig(
        broker_url=args.broker_url,
        client_cert=args.client_cert,
        client_key=args.client_key,
        certificates=(
            CertificateConfig(
                name=normalize_dns_names([args.name])[0],
                service_key=args.service_key,
                deployment_dir=args.deployment_dir,
                key_type=args.key_type,
            ),
        ),
        renew_before_days=args.renew_before_days,
        server_ca=args.server_ca,
        issued_ca=args.issued_ca,
        timeout=args.timeout,
        nginx_command=args.nginx_command,
        validation_command=validation_command,
        reload_command=reload_command,
    )


def _write_fullchain(path: Path, fullchain_pem: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, filename = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary = Path(filename)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as output:
            output.write(fullchain_pem)
            output.flush()
            os.fsync(output.fileno())
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise


if __name__ == "__main__":
    raise SystemExit(main())
