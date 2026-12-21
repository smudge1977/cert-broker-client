import hashlib
import json
import shutil
import socket
import ssl
import subprocess
import sys
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from cert_broker_client.deploy import DeploymentError, deploy_nginx_pair
from tests.conftest import cert_pem


NGINX = shutil.which("nginx")


def _write_identity(directory, key):
    directory.mkdir()
    fullchain = directory / "fullchain.pem"
    private_key = directory / "privkey.pem"
    fullchain.write_text(cert_pem(key, names=("site.example.com",)))
    private_key.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return fullchain, private_key


def _served_fingerprint(port):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection(("127.0.0.1", port), timeout=1) as connection:
        with context.wrap_socket(connection, server_hostname="site.example.com") as tls:
            return hashlib.sha256(tls.getpeercert(binary_form=True)).digest()


def _wait_for_fingerprint(port, expected):
    deadline = time.monotonic() + 10
    last_error = None
    while time.monotonic() < deadline:
        try:
            if _served_fingerprint(port) == expected:
                return
        except (OSError, ssl.SSLError) as exc:
            last_error = exc
        time.sleep(0.1)
    pytest.fail(f"nginx did not serve the expected certificate: {last_error}")


@pytest.mark.skipif(NGINX is None, reason="nginx is not installed")
def test_nginx_serves_new_certificate_after_transactional_reload(tmp_path):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]

    prefix_path = tmp_path / "nginx-prefix"
    prefix_path.mkdir()
    prefix = f"{prefix_path}/"
    config = tmp_path / "nginx.conf"
    deployment_dir = tmp_path / "managed-certificate"
    config.write_text(
        f"""
worker_processes 1;
pid {json.dumps(str(prefix_path / "nginx.pid"))};
error_log {json.dumps(str(prefix_path / "error.log"))} notice;
events {{ worker_connections 64; }}
http {{
    access_log off;
    client_body_temp_path {json.dumps(str(prefix_path / "client_body"))};
    proxy_temp_path {json.dumps(str(prefix_path / "proxy"))};
    fastcgi_temp_path {json.dumps(str(prefix_path / "fastcgi"))};
    uwsgi_temp_path {json.dumps(str(prefix_path / "uwsgi"))};
    scgi_temp_path {json.dumps(str(prefix_path / "scgi"))};
    server {{
        listen 127.0.0.1:{port} ssl;
        server_name site.example.com;
        ssl_certificate {json.dumps(str(deployment_dir / "current" / "fullchain.pem"))};
        ssl_certificate_key {json.dumps(str(deployment_dir / "current" / "privkey.pem"))};
        location / {{ return 200 "ok"; }}
    }}
}}
"""
    )
    nginx_command = [NGINX, "-p", prefix, "-c", str(config)]
    validation_command = nginx_command + ["-t"]
    first_key = ec.generate_private_key(ec.SECP256R1())
    first_chain, first_private_key = _write_identity(tmp_path / "first", first_key)
    first_certificate = x509.load_pem_x509_certificate(first_chain.read_bytes())
    second_key = ec.generate_private_key(ec.SECP256R1())
    second_chain, second_private_key = _write_identity(tmp_path / "second", second_key)
    second_certificate = x509.load_pem_x509_certificate(second_chain.read_bytes())
    first_fingerprint = first_certificate.fingerprint(hashes.SHA256())
    second_fingerprint = second_certificate.fingerprint(hashes.SHA256())
    started = False

    try:
        deploy_nginx_pair(
            first_chain,
            first_private_key,
            deployment_dir,
            [sys.executable, "-c", "pass"],
            validation_command=validation_command,
            name="site.example.com",
        )
        subprocess.run(nginx_command, check=True, capture_output=True, text=True, timeout=10)
        started = True
        _wait_for_fingerprint(port, first_fingerprint)

        deploy_nginx_pair(
            second_chain,
            second_private_key,
            deployment_dir,
            nginx_command + ["-s", "reload"],
            validation_command=validation_command,
            name="site.example.com",
        )
        _wait_for_fingerprint(port, second_fingerprint)

        third_key = ec.generate_private_key(ec.SECP256R1())
        third_chain, third_private_key = _write_identity(tmp_path / "third", third_key)
        marker = tmp_path / "reload-attempted"
        reload_script = (
            "import hashlib, pathlib, socket, ssl, subprocess, sys, time\n"
            "marker = pathlib.Path(sys.argv[1])\n"
            "subprocess.run(sys.argv[4:], check=True)\n"
            "if not marker.exists():\n"
            "    marker.write_text('attempted')\n"
            "    context = ssl._create_unverified_context()\n"
            "    for _ in range(80):\n"
            "        with socket.create_connection(('127.0.0.1', int(sys.argv[2])), timeout=1) as sock:\n"
            "            with context.wrap_socket(sock, server_hostname='site.example.com') as tls:\n"
            "                fingerprint = hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()\n"
            "        if fingerprint == sys.argv[3]:\n"
            "            break\n"
            "        time.sleep(0.1)\n"
            "    else:\n"
            "        sys.exit(2)\n"
            "    marker.write_text('observed')\n"
            "    sys.exit(1)\n"
        )
        third_fingerprint = x509.load_pem_x509_certificate(
            third_chain.read_bytes()
        ).fingerprint(hashes.SHA256()).hex()
        with pytest.raises(DeploymentError, match="reload failed"):
            deploy_nginx_pair(
                third_chain,
                third_private_key,
                deployment_dir,
                [
                    sys.executable, "-c", reload_script, str(marker), str(port),
                    third_fingerprint, *nginx_command, "-s", "reload",
                ],
                validation_command=validation_command,
                name="site.example.com",
            )
        assert marker.read_text() == "observed"
        assert x509.load_pem_x509_certificate(
            (deployment_dir / "current" / "fullchain.pem").read_bytes()
        ).fingerprint(hashes.SHA256()) == second_fingerprint
        _wait_for_fingerprint(port, second_fingerprint)
    finally:
        if started:
            subprocess.run(
                nginx_command + ["-s", "quit"],
                check=False,
                capture_output=True,
                text=True,
                timeout=10,
            )
