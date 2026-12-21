# Changelog

## Unreleased

- Rename the distribution and primary command to `cert-broker-client` and clarify
	that this is a standalone client, not a Dehydrated integration.
- Document the existing one-shot workflow, its security checks and the planned
	lifecycle scope without claiming those future features are implemented.
- Audit Dehydrated lifecycle features and map planned client events to follow-up work.
- Generate CSRs from locally created or reused service keys, with secure permissions and staged explicit key rotation.
- Validate issued certificate chains against system trust or a configured private CA, including DNS identity, validity and TLS-server usage.
- Atomically switch nginx certificate and private-key pairs through a versioned `current` symlink, with rollback and retention.
- Emit versioned JSON Lines lifecycle events with run/request correlation and sanitized subprocess handling.
- Recover interrupted deployments before scheduled renewal decisions and test process interruption, concurrent deployment, nginx reload rollback, and certificate validation failures.

## 0.1.0 - 2026-12-07

Initial release.

- Submit PKCS#10 CSRs to cert-broker-core over mTLS.
- Validate returned leaf public key and requested DNS names.
- Install fullchains atomically.
- Validate nginx configuration before reload and roll back failed deployment.
- Provide request and nginx deployment commands with CI-tested failure paths.
