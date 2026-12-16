# cert-broker-client

A standalone CSR client and nginx deployment helper for [cert-broker-core](https://github.com/smudge1977/cert-broker-core). It is not a Dehydrated plugin and does not implement a Dehydrated issuer or ACME hook.

## Current scope

The client has two one-shot commands: `request` submits an existing CSR, and `deploy-nginx` installs an existing fullchain. Separate local automation must create and retain the service private key, generate the CSR, decide when to renew, schedule requests and invoke deployment. The client does not yet manage certificate expiry, renewal schedules, key rotation or multiple certificates.

The requesting host keeps its service private key. The client sends only the signed PKCS#10 CSR to the broker over verified HTTPS with mutual TLS. The broker authorizes the requested names and, when configured for ACME, owns the ACME account and DNS credentials and speaks ACME v2 to its CA. The client-facing `/renew` endpoint is a custom API, not an ACME server. The broker can also use a local CA issuer.

The request command checks the CSR signature, returned DNS names and leaf public key. It parses the returned certificates but does **not** establish issued-chain trust, certificate validity dates or server usage. Normal verification of the broker's HTTPS identity is a separate trust decision; service clients must trust and validate the service certificate's issuer independently.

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

Create the service key and CSR locally before invoking the client:

```sh
cert-broker-client request \
  --broker-url https://broker.example.com/renew \
  --csr ./site.csr \
  --client-cert ./broker-login.crt \
  --client-key ./broker-login.key \
  --output ./site.fullchain.pem
```

The broker's HTTPS certificate is verified normally. For a private broker HTTPS CA, provide `--server-ca` explicitly. The broker login key is distinct from the service key; neither is sent as the service CSR.

## Deploy to nginx

```sh
cert-broker-client deploy-nginx \
  --fullchain ./site.fullchain.pem \
  --destination /etc/nginx/tls/site.fullchain.pem \
  --nginx-command nginx \
  --reload-command 'nginx -s reload'
```

The helper stages and replaces the fullchain, runs `nginx -t`, and reloads nginx. If validation or reload fails, it restores the previous file. It does not manage or rotate the service key. For containerized nginx, use executable wrappers appropriate for that environment.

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

Licensed under Apache-2.0. See [SECURITY.md](SECURITY.md) and [CHANGELOG.md](CHANGELOG.md).
