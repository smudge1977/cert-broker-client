# Changelog

## Unreleased

- Rename the distribution and primary command to `cert-broker-client` and clarify
	that this is a standalone client, not a Dehydrated integration.
- Document the existing one-shot workflow, its security checks and the planned
	lifecycle scope without claiming those future features are implemented.
- Audit Dehydrated lifecycle features and map planned client events to follow-up work.

## 0.1.0 - 2026-12-07

Initial release.

- Submit PKCS#10 CSRs to cert-broker-core over mTLS.
- Validate returned leaf public key and requested DNS names.
- Install fullchains atomically.
- Validate nginx configuration before reload and roll back failed deployment.
- Provide request and nginx deployment commands with CI-tested failure paths.
