"""Command-line entry point for the standalone certificate client."""
import argparse
from pathlib import Path

from .client import BrokerClientError, request_certificate
from .deploy import DeploymentError, deploy_nginx


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cert-broker-client")
    sub = parser.add_subparsers(dest="command", required=True)

    request = sub.add_parser("request", help="submit a local CSR and check the returned leaf")
    request.add_argument("--broker-url", required=True)
    request.add_argument("--csr", type=Path, required=True)
    request.add_argument("--client-cert", type=Path, required=True)
    request.add_argument("--client-key", type=Path, required=True)
    request.add_argument("--server-ca", type=Path)
    request.add_argument("--timeout", type=float, default=300)
    request.add_argument("--output", type=Path, required=True)

    deploy = sub.add_parser("deploy-nginx", help="atomically install a fullchain and reload nginx")
    deploy.add_argument("--fullchain", type=Path, required=True)
    deploy.add_argument("--destination", type=Path, required=True)
    deploy.add_argument("--nginx-command", default="nginx")
    deploy.add_argument("--reload-command", default="nginx -s reload")

    args = parser.parse_args(argv)
    try:
        if args.command == "request":
            result = request_certificate(
                args.broker_url,
                args.csr,
                args.client_cert,
                args.client_key,
                server_ca=args.server_ca,
                timeout=args.timeout,
            )
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(result.fullchain_pem)
            args.output.chmod(0o644)
            print(f"request_id={result.request_id} names={','.join(result.names)} not_after={result.not_after}")
        else:
            deploy_nginx(
                args.fullchain,
                args.destination,
                args.reload_command.split(),
                nginx_test=[args.nginx_command],
            )
    except (BrokerClientError, DeploymentError, OSError, ValueError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
