# cert-broker-client

A standalone CSR client and nginx deployment helper for [cert-broker-core](https://github.com/smudge1977/cert-broker-core). It is not a Dehydrated plugin and does not implement a Dehydrated issuer or ACME hook.

## Current scope

The client supports one-shot CSR requests and `renew` for expiry-driven renewals. It can create or reuse an EC P-256 service key (or RSA-2048), keeping its permissions at `0600`. Keys are reused by default. `--rotate-key` creates a separate `.pending` key and activates it only with its matching certificate.

The requesting host keeps its service private key. The client sends only the signed PKCS#10 CSR to the broker over verified HTTPS with mutual TLS. The broker authorizes the requested names and, when configured for ACME, owns the ACME account and DNS credentials and speaks ACME v2 to its CA. The client-facing `/renew` endpoint is a custom API, not an ACME server. The broker can also use a local CA issuer.

The request command checks the CSR signature, returned DNS names and leaf public key, then validates the certificate chain, validity period, DNS identity and TLS-server extended usage. Public chains are checked against the operating-system trust store; use `--issued-ca` for a private/local CA bundle. This is separate from verifying the broker's HTTPS identity with `--server-ca`.

## Installation from source

The distribution and primary command are named `cert-broker-client`; the Python import package is `cert_broker_client`.

```sh
git clone https://github.com/smudge1977/cert-broker-client.git
cd cert-broker-client
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
```

The renamed distribution is not yet a released version. See [CHANGELOG.md](CHANGELOG.md) for release status.

## Request a certificate

To create or reuse the service key and generate a CSR locally:

```sh
cert-broker-client request \
  --broker-url https://broker.example.com/renew \
  --service-key ./site.key \
  --name site.example.com \
  --client-cert ./broker-login.crt \
  --client-key ./broker-login.key \
  --output ./site.fullchain.pem
```

For an existing CSR, use `--csr ./site.csr` instead of `--service-key` and `--name`. Repeat `--name` to request a certificate with multiple DNS names; broker support and authorization for the entire name set are tracked in [core #9](https://github.com/smudge1977/cert-broker-core/issues/9). Wildcard names are rejected and broker wildcard support remains separate ([core #10](https://github.com/smudge1977/cert-broker-core/issues/10)). Add `--rotate-key` to create a new key at `./site.key.pending`; it does not overwrite the active service key.

The broker's HTTPS certificate is verified normally. For a private broker HTTPS CA, provide `--server-ca` explicitly. For a private/local CA that issued the service certificate, provide its trust bundle with `--issued-ca`; a complete chain alone does not establish trust. The broker login key is distinct from the service key; neither is sent as the service CSR.

## Scheduled renewal

Use a TOML file to check multiple independent, single-name nginx certificates in one daily run:

```toml
version = 1
broker_url = "https://broker.example.com/renew"
client_cert = "/etc/cert-broker-client/broker.crt"
client_key = "/etc/cert-broker-client/broker.key"
renew_before_days = 30
nginx_command = "nginx"
reload_command = ["nginx", "-s", "reload"]
# Optional shell-free argv hook; defaults to [nginx_command, "-t"].
validation_command = ["nginx", "-t"]
# Set this for a private/local issuer; public chains use the system trust store.
issued_ca = "/etc/cert-broker-client/issuer-ca.pem"

[[certificates]]
name = "site.example.com"
service_key = "/var/lib/cert-broker-client/site.key"
deployment_dir = "/etc/nginx/tls/site"

[[certificates]]
name = "api.example.com"
service_key = "/var/lib/cert-broker-client/api.key"
deployment_dir = "/etc/nginx/tls/api"
```

Paths in the manifest may be absolute or relative to the TOML file. Run `cert-broker-client renew --config /etc/cert-broker-client.toml` from a daily cron job or systemd timer. It skips healthy certificates, requests due renewals, validates the returned chain, atomically deploys each certificate/key pair, and reloads nginx only for renewed certificates. Failures are reported per certificate and produce a nonzero exit status without stopping checks for the other entries. A one-certificate invocation can use `renew` CLI options instead of a manifest. `--force` bypasses the expiry threshold; `--rotate-key` stages a new key and switches it with the certificate.

The manifest's `service_key` is used to bootstrap a certificate and to stage an explicitly requested rotation. Once deployed, routine renewals reuse the active key under `deployment_dir/current/privkey.pem`. Protect the bootstrap and deployment directories, keep secure backups of service keys, and do not manually replace a key without issuing and activating its matching certificate. The `client_key` is the separate broker mTLS login credential; rotate it out of band, updating the configured certificate/key together. The client does not renew or rotate broker login credentials.

The versioned `current` symlink is the transactional deployment step. Optional `validation_command` and `reload_command` settings are argument arrays run in that order after activation; commands are executed directly without a shell, inherit the process environment, and each has a 30-second timeout. If validation or reload fails, the previous `current` target is restored. Hooks receive `CERT_BROKER_DEPLOYMENT_DIR`, `CERT_BROKER_CURRENT_DIR`, `CERT_BROKER_FULLCHAIN`, `CERT_BROKER_PRIVATE_KEY`, `CERT_BROKER_NAME` and `CERT_BROKER_REQUEST_ID`; unset correlation values are empty strings. Configure wrappers using executable paths and separate arguments rather than shell command strings. Without `validation_command`, the existing `nginx_command -t` behavior remains.

## Lifecycle events

Commands emit version 1 JSON Lines events to standard error. Each line is a UTF-8 JSON object with a UTC timestamp, severity, event name, outcome, local `run_id`, and a concise message; completion events include duration and exit status, and broker `request_id` is included when available. DNS names are bounded and sanitized; filesystem paths are omitted. Standard output carries human-readable results and usage/error diagnostics. Subprocess output is captured rather than copied into the event stream, and deployment validation/reload commands have a 30-second timeout. Keys, credentials, CSRs, certificates and request bodies are never written to events.

The required fields are `schema_version`, `timestamp`, `severity`, `event`, `outcome`, `run_id` and `message`. `request_id`, `name`, `duration_ms`, `reason` and `exit_status` are optional. Broker request IDs are included only when present and composed of 1–128 ASCII letters, digits, dots, underscores, colons or hyphens; otherwise they are omitted from events and `request` displays `unknown`. Within schema version 1, field meanings remain stable; consumers should ignore unknown fields, and incompatible schema changes increment `schema_version`.

With systemd, the JSON line is stored as journal `MESSAGE`; the JSON fields are not native indexed journal fields. For example:

```sh
journalctl -u cert-broker-renew.service -o cat | jq -R 'fromjson?'
```

Renewal runs use one correlation ID for all certificate entries. For separate one-shot request and deployment commands, pass the same `--run-id` to both and pass the request's `request_id` to `deploy-nginx-pair --request-id`. If event output is unavailable, the command fails rather than silently dropping events.

## Deploy to nginx

For nginx, atomically activate the matching certificate and service key as a versioned pair:

```sh
cert-broker-client deploy-nginx-pair \
  --fullchain ./site.fullchain.pem \
  --service-key ./site.key \
  --deployment-dir /etc/nginx/tls/site
```

Configure the server block to use `/etc/nginx/tls/site/current/fullchain.pem` and `/etc/nginx/tls/site/current/privkey.pem`. The command verifies the key matches the leaf certificate, stages both files with restrictive key permissions, switches the `current` symlink atomically, runs `nginx -t`, and reloads nginx. On validation or reload failure, it restores the previous symlink target. A private, durable transaction record lets the next deployment or scheduled renewal recover an interrupted activation before the expiry check; it restores and reloads the previous pair when needed, and leaves the record in place if recovery hooks fail so a later run can retry. If an initial deployment is interrupted before there is a previous pair, recovery removes the uncommitted active link. Previous versions are retained (three by default) for recovery. The legacy `deploy-nginx` command remains available for fullchain-only setups. For containerized nginx, use executable wrappers appropriate for that environment.

## Relationship to Dehydrated

[Dehydrated](https://github.com/dehydrated-io/dehydrated) is an ACME client and a useful reference for certificate lifecycle features. This project neither runs it nor replaces its issuance flow. In particular, Dehydrated's `deploy_cert` hook runs after its own ACME issuance, so invoking the broker from that hook is not a broker-backed issuer. No Dehydrated configuration, hook, CLI or file-layout compatibility is claimed.

The intended direction is a tested standalone lifecycle manager, not a fork or a Dehydrated plugin. See [the scope and coordination notes](docs/SCOPE.md) for planned capabilities and [the Dehydrated feature audit](docs/DEHYDRATED-AUDIT.md) for the comparison and event coverage plan.

## Security

- Never disable broker HTTPS verification or send service private keys to the broker.
- Protect broker login private keys separately from service private keys.
- Keep `request_id` in operational logs, but do not log certificate PEM or credentials.
- The broker enforces `/renew` authorization; clients and services need their own appropriate certificate trust configuration.

## Development

```sh
python -m pip install -e '.[dev]'
pytest -q
```

The test suite includes a real-nginx TLS serving/reload integration test. Install nginx to run it; otherwise pytest skips that test. CI installs nginx and runs the integration test.

Licensed under Apache-2.0. See [SECURITY.md](SECURITY.md) and [CHANGELOG.md](CHANGELOG.md).
