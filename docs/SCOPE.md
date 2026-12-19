# Standalone client scope

## Architecture and naming

The product, repository, distribution and primary command are `cert-broker-client`; the Python module is `cert_broker_client`. There are no current users requiring a compatibility layer or migration plan.

The service host owns its private key and submits a locally generated CSR using the client. The client can create or reuse local EC P-256 or RSA-2048 service keys and generate signed CSRs; key rotation is staged separately and does not replace an active key. The client verifies the broker's HTTPS identity and authenticates with its own mTLS login. The broker authorizes the CSR names and handles ACME/DNS-01 or local-CA issuance. A successful response contains a certificate chain, not a service private key. The client validates the leaf's key, DNS names, validity, server usage and chain against system public roots or an explicitly configured private CA bundle.

This project is not a Dehydrated plugin. Dehydrated drives its own ACME orders, and its deployment hook is called only after issuance. It is a useful reference for lifecycle features, but no CLI, hook, configuration or storage compatibility is promised. See the [capability audit](DEHYDRATED-AUDIT.md) for the pinned upstream baseline, scope decisions and event coverage.

## Implementation status and remaining scope

- Local service key and CSR management is implemented for one-shot requests; renewal activates an explicitly rotated key only with its matching certificate: [#2](https://github.com/smudge1977/cert-broker-client/issues/2).
- Expiry-driven renewal, per-certificate locking, daily TOML batch checks and single-certificate CLI invocation are implemented: [#3](https://github.com/smudge1977/cert-broker-client/issues/3).
- Versioned, atomic nginx certificate/key deployment with rollback and bounded retention is implemented. Generic validation/deploy/reload hooks and broader crash-recovery semantics remain: [#4](https://github.com/smudge1977/cert-broker-client/issues/4).
- Multi-certificate TOML configuration and independent per-certificate results are implemented; deeper status/monitoring and operational credential rotation guidance remain: [#5](https://github.com/smudge1977/cert-broker-client/issues/5).
- Lifecycle and security regression coverage: [#6](https://github.com/smudge1977/cert-broker-client/issues/6).
- Issued-certificate key/name, validity, server-usage and chain trust validation is implemented: [#8](https://github.com/smudge1977/cert-broker-client/issues/8).
- Version 1 JSON Lines lifecycle events to stderr, with run/request correlation and subprocess output isolation, are implemented: [#9](https://github.com/smudge1977/cert-broker-client/issues/9).
- OCSP and must-staple evaluation is deferred; it is not currently required for the intended rollout: [#10](https://github.com/smudge1977/cert-broker-client/issues/10).

ACME account management and DNS challenges remain broker responsibilities. Certificate revocation requires broker-side design ([core #17](https://github.com/smudge1977/cert-broker-core/issues/17)).

## Cross-repository coordination

- The [core integration harness](https://github.com/smudge1977/cert-broker-core/tree/main/integration) pins the old `v0.1.0` release and invokes its old command. That immutable release remains unchanged; after publishing the renamed client, update the pin, commands and misleading Dehydrated labels together, then rerun the local-CA and Pebble integration lanes. Coordinate with [core #14](https://github.com/smudge1977/cert-broker-core/issues/14).
- Caddy is a separate issuer module and does not depend on this distribution. Its documentation has no references to the old client name.
- The [blog article](https://github.com/smudge1977/kloger/blob/main/content/posts/cert-broker-clients/index.md) and core documentation must identify the renamed project while distinguishing the unreleased client name from the pinned `v0.1.0` release; update the release status when the new version is published.