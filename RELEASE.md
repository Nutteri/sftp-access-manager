# SFTP Access Manager 0.2.0rc11

**Supervised pilot · Qualification reviewed 30 December 2026**

This release includes guided access requests, team ownership, independent review, public key import and one-time private key pickup, account and folder lifecycle management, drift findings and verified reconciliation.

[Verify the downloads](release/README.md) before using the [installer](installer/INSTALL.md). The release includes installer 1.0.0-rc2 and operator guide edition 7. The source revision in application/release.json identifies the build input. This repository starts with a standalone source export and has its own commit history.

## Operational limits

- One controlled client network, one dedicated host and two customer roots. Separate management ingress and high availability are outside the pilot.
- The initial installation required a certificate label correction. The revised installer passed a targeted retest and publisher verification. An uninterrupted clean installation of the revised kit has yet to be demonstrated.
- Recovery was exercised in isolation on the same host. Clean-host recovery, a full endurance run and staffed alerting remain unqualified.
- The dependency review found no confirmed serious issue affecting the pilot. Some bundled libraries have upstream fixes. Native advisory coverage and provenance are incomplete. Keep host packages current and review library advisories before deployment.
- No independent security assessment has been completed. Review the [supported scope](docs/limitations.md) before using this software.

Use a private channel for sensitive security reports. Do not post credentials, private keys or customer records in an issue.
