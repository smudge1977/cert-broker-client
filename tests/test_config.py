import pytest

from cert_broker_client.client import BrokerClientError
from cert_broker_client.config import load_config


def _write_config(path, certificates, extra=""):
    path.write_text(
        'version = 1\n'
        'broker_url = "https://broker.example.com/renew"\n'
        'client_cert = "broker.crt"\n'
        'client_key = "broker.key"\n'
        f'{extra}\n'
        f'{certificates}'
    )


def test_load_config_resolves_relative_paths_and_single_name_profiles(tmp_path):
    config_path = tmp_path / "client.toml"
    _write_config(
        config_path,
        '[[certificates]]\nname = "Site.Example.com."\nservice_key = "keys/site.key"\ndeployment_dir = "nginx/site"\n',
        'issued_ca = "ca/issuer.pem"\nrenew_before_days = 21',
    )

    config = load_config(config_path)

    assert config.certificates[0].name == "site.example.com"
    assert config.certificates[0].service_key == (tmp_path / "keys/site.key").resolve()
    assert config.certificates[0].deployment_dir == (tmp_path / "nginx/site").resolve()
    assert config.issued_ca == (tmp_path / "ca/issuer.pem").resolve()
    assert config.renew_before_days == 21


def test_load_config_rejects_duplicate_names(tmp_path):
    config_path = tmp_path / "client.toml"
    profile = 'name = "site.example.com"\nservice_key = "keys/site.key"\ndeployment_dir = "nginx/site"\n'
    _write_config(
        config_path,
        f'[[certificates]]\n{profile}\n[[certificates]]\n{profile}',
    )

    with pytest.raises(BrokerClientError, match="DNS names must be unique"):
        load_config(config_path)


def test_load_config_rejects_unknown_fields(tmp_path):
    config_path = tmp_path / "client.toml"
    _write_config(
        config_path,
        '[[certificates]]\nname = "site.example.com"\nservice_key = "site.key"\ndeployment_dir = "site"\n',
        'unexpected = true',
    )

    with pytest.raises(BrokerClientError, match="unknown configuration field"):
        load_config(config_path)


def test_load_config_accepts_argv_validation_hook(tmp_path):
    config_path = tmp_path / "client.toml"
    _write_config(
        config_path,
        '[[certificates]]\nname = "site.example.com"\nservice_key = "site.key"\n'
        'deployment_dir = "site"\n',
        'validation_command = ["/usr/local/bin/check-config", "--strict"]\n'
        'reload_command = ["/usr/local/bin/reload-service"]',
    )

    config = load_config(config_path)

    assert config.validation_command == ("/usr/local/bin/check-config", "--strict")
    assert config.reload_command == ("/usr/local/bin/reload-service",)


def test_load_config_rejects_invalid_validation_hook(tmp_path):
    config_path = tmp_path / "client.toml"
    _write_config(
        config_path,
        '[[certificates]]\nname = "site.example.com"\nservice_key = "site.key"\n'
        'deployment_dir = "site"\n',
        'validation_command = "sh -c \\"unsafe\\""',
    )

    with pytest.raises(BrokerClientError, match="validation_command"):
        load_config(config_path)
