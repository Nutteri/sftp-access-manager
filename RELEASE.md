# SFTP Access Manager 0.2.0rc12

**31 December 2026 · Pre-release for supervised evaluation**

## Changes for operators

- Assign each SFTP target to one end user. Review team ownership before reconciling accounts.
- When importing a key, download the portal challenge and sign it locally within five minutes. Upload only the signature and public key. Generated keys retain one-time pickup.
- Review folder identity and session impact before changing access. Verify that withdrawal stops the affected transfer and that an unrelated session continues.
- The management interface includes sign-in restriction recovery and aggregate denial counts. Review pending key changes before requesting another rotation.

## Installation and verification

Use a fresh dedicated Rocky Linux 9.9 x86_64 host with enforcing SELinux, PostgreSQL 16 and Python 3.12. This release includes database revisions through 0026, matching grants and updated service policy. Keep application, installer and policy files together by version. In-place upgrades are outside this pilot.

[Verify all three downloads](release/README.md) before using [installer 1.0.0-rc3](installer/INSTALL.md). Follow [operator guide edition 8](docs/README.md) and complete site acceptance before admitting data. The build revision in application/release.json identifies the original input. The public source snapshot has separate history.

## Operational limits

- One controlled client network, one dedicated host and two customer roots. Separate management ingress and high availability are outside the pilot.
- The initial installation required a certificate label correction. Earlier targeted checks covered the correction. A complete clean installation and live browser-to-SFTP workflow on this exact build remain unverified.
- Recovery was exercised in isolation on the same host. Clean-host recovery, a full endurance run and staffed alerting remain unqualified.
- The Python and browser dependency audits reported no known vulnerabilities in the locked inputs. Some bundled libraries have upstream fixes. Native advisory coverage and provenance are incomplete. Keep host packages current and review library advisories before deployment.
- No independent security assessment has been completed. Review the [supported scope](docs/limitations.md) before using this software.

Use a private channel for sensitive security reports. Do not post credentials, private keys or customer records in an issue.
