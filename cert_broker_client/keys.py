"""Local service key and CSR management."""
import os
import re
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from .errors import BrokerClientError


def create_csr(
    key_path: Path,
    dns_names: list[str],
    *,
    rotate_key: bool = False,
    key_type: str = "ec",
) -> bytes:
    names = normalize_dns_names(dns_names)
    if rotate_key:
        key_path = key_path.with_name(f"{key_path.name}.pending")
    key = _load_or_create_key(key_path, rotate_key=rotate_key, key_type=key_type)
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name) for name in names]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM)


def normalize_dns_names(dns_names: list[str]) -> tuple[str, ...]:
    if not dns_names:
        raise BrokerClientError("at least one DNS name is required")
    names = []
    for raw_name in dns_names:
        try:
            name = raw_name.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError as exc:
            raise BrokerClientError(f"invalid DNS name: {raw_name!r}") from exc
        if (
            not name
            or len(name) > 253
            or "*" in name
            or any(
                not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                for label in name.split(".")
            )
        ):
            raise BrokerClientError(f"invalid DNS name: {raw_name!r}")
        names.append(name)
    if len(set(names)) != len(names):
        raise BrokerClientError("DNS names must be unique")
    return tuple(names)


def _load_or_create_key(key_path: Path, *, rotate_key: bool, key_type: str):
    if key_type not in {"ec", "rsa"}:
        raise BrokerClientError(f"unsupported service key type: {key_type}")
    if key_path.is_symlink():
        raise BrokerClientError("service key path must not be a symbolic link")

    if key_path.exists() and not rotate_key:
        return _load_key(key_path)

    if key_type == "ec":
        key = ec.generate_private_key(ec.SECP256R1())
    else:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )

    key_path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix=f".{key_path.name}.", dir=key_path.parent)
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(fd, "wb") as temporary_file:
            temporary_file.write(key_pem)
            temporary_file.flush()
            os.fsync(temporary_file.fileno())
        if rotate_key:
            os.replace(temporary_path, key_path)
            return key
        try:
            os.link(temporary_path, key_path)
        except FileExistsError:
            return _load_key(key_path)
        return key
    finally:
        temporary_path.unlink(missing_ok=True)


def _load_key(key_path: Path):
    try:
        key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    except (OSError, ValueError, TypeError) as exc:
        raise BrokerClientError(f"cannot load service private key: {key_path}") from exc
    if isinstance(key, rsa.RSAPrivateKey):
        if key.key_size < 2048:
            raise BrokerClientError("service RSA key must be at least 2048 bits")
    elif isinstance(key, ec.EllipticCurvePrivateKey):
        if not isinstance(key.curve, (ec.SECP256R1, ec.SECP384R1)):
            raise BrokerClientError("service EC key must use P-256 or P-384")
    else:
        raise BrokerClientError("service key must be an RSA or EC private key")
    try:
        key_path.chmod(0o600)
    except OSError as exc:
        raise BrokerClientError(f"cannot secure service private key permissions: {key_path}") from exc
    return key
