"""nginx certificate installation, validation and reload helper."""
import argparse
import os
import shutil
import subprocess
import tempfile
from pathlib import Path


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
    try:
        shutil.copyfile(fullchain_src, staged)
        staged.chmod(0o644)
        if destination.exists():
            if old.exists():
                old.unlink()
            shutil.copy2(destination, old)
        os.replace(staged, destination)
        _run((nginx_test or reload_command[:1]) + ["-t"], "nginx configuration validation failed")
        _run(reload_command, "nginx reload failed")
        if old.exists():
            old.unlink()
    except Exception:
        if destination.exists():
            destination.unlink()
        if old.exists():
            os.replace(old, destination)
        if staged.exists():
            staged.unlink()
        raise


def _run(command: list[str], message: str) -> None:
    try:
        subprocess.run(command, check=True)
    except (OSError, subprocess.CalledProcessError) as exc:
        raise DeploymentError(message) from exc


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
