import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from cert_broker_client.client import BrokerClientError
from cert_broker_client.keys import create_csr


def test_create_csr_generates_secure_reusable_key(tmp_path):
    key_path = tmp_path / "nested" / "site.key"

    csr_pem = create_csr(key_path, ["site.example.com"])
    key_pem = key_path.read_bytes()
    csr = x509.load_pem_x509_csr(csr_pem)
    key = serialization.load_pem_private_key(key_pem, password=None)

    assert csr.is_signature_valid
    assert csr.public_key().public_numbers() == key.public_key().public_numbers()
    assert key_path.stat().st_mode & 0o777 == 0o600

    reused_csr = x509.load_pem_x509_csr(create_csr(key_path, ["site.example.com"]))
    assert reused_csr.public_key().public_numbers() == key.public_key().public_numbers()


def test_create_csr_stages_explicit_key_rotation(tmp_path):
    key_path = tmp_path / "site.key"
    create_csr(key_path, ["site.example.com"])
    original_key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)

    csr = x509.load_pem_x509_csr(create_csr(key_path, ["site.example.com"], rotate_key=True))
    pending_path = tmp_path / "site.key.pending"
    pending_key = serialization.load_pem_private_key(pending_path.read_bytes(), password=None)

    assert key_path.exists()
    assert pending_path.stat().st_mode & 0o777 == 0o600
    assert csr.public_key().public_numbers() == pending_key.public_key().public_numbers()
    assert pending_key.public_key().public_numbers() != original_key.public_key().public_numbers()


@pytest.mark.parametrize("name", ["", "*.example.com", "bad..example.com", "-bad.example.com"])
def test_create_csr_rejects_invalid_name_before_creating_key(tmp_path, name):
    key_path = tmp_path / "site.key"

    with pytest.raises(BrokerClientError, match="DNS name"):
        create_csr(key_path, [name])

    assert not key_path.exists()


def test_create_csr_refuses_symlink_key(tmp_path):
    actual_key = tmp_path / "actual.key"
    actual_key.write_text("not a key")
    key_path = tmp_path / "site.key"
    key_path.symlink_to(actual_key)

    with pytest.raises(BrokerClientError, match="symbolic link"):
        create_csr(key_path, ["site.example.com"])

    assert actual_key.read_text() == "not a key"


def test_create_csr_supports_rsa_and_rejects_malformed_existing_key(tmp_path):
    key_path = tmp_path / "rsa.key"
    csr = x509.load_pem_x509_csr(create_csr(key_path, ["site.example.com"], key_type="rsa"))
    key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    assert csr.is_signature_valid
    assert key.key_size == 2048

    malformed_key = tmp_path / "malformed.key"
    malformed_key.write_text("invalid key data")
    with pytest.raises(BrokerClientError, match="cannot load"):
        create_csr(malformed_key, ["site.example.com"])
    assert malformed_key.read_text() == "invalid key data"


def test_create_csr_includes_all_normalized_names(tmp_path):
    csr = x509.load_pem_x509_csr(
        create_csr(tmp_path / "site.key", ["Site.Example.com.", "api.example.com"])
    )
    san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == ["site.example.com", "api.example.com"]


@pytest.mark.parametrize(
    "key",
    [
        pytest.param(lambda: rsa.generate_private_key(public_exponent=65537, key_size=1024), id="weak-rsa"),
        pytest.param(lambda: ec.generate_private_key(ec.SECP521R1()), id="unsupported-curve"),
    ],
)
def test_create_csr_rejects_unsupported_existing_key_without_replacing_it(tmp_path, key):
    key_path = tmp_path / "site.key"
    original = key().private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    key_path.write_bytes(original)
    with pytest.raises(BrokerClientError, match="service .* key"):
        create_csr(key_path, ["site.example.com"])
    assert key_path.read_bytes() == original
