# SFTP Access Manager

Manage SFTP access on your own Linux host. Give administrators a way to grant folder access, review changes and spot differences between policy and the host. End users enroll SSH keys in a separate portal and transfer files with their usual SFTP client.

**0.2.0rc12 · Supervised pilot** · [Architecture](docs/architecture.md) · [Operator guide](docs/README.md) · [Scope and limitations](docs/limitations.md)

## How it works

1. An administrator assigns a target account to an end user and grants access to folders through roles. The [permission matrix](docs/permissions.md) describes who can propose, approve and inspect changes.
2. Workers apply approved changes to Linux accounts, groups, directory ACLs and public keys. PostgreSQL holds the desired access policy.
3. The user signs a challenge to import a public key or downloads a generated private key once, according to policy. OpenSSH handles file transfers directly.
4. The control center highlights drift and incomplete checks. Administrators can investigate, reconcile and verify the result against fresh observations.

## Try the pilot

Use a fresh dedicated Rocky Linux 9.9 x86_64 host with enforcing SELinux, PostgreSQL 16, two disjoint customer roots and one controlled network. Keep an independent administrative console available. Start with disposable accounts.

1. Download the **application**, **installer** and **guides** ZIPs for the same release. The automatically generated repository archives contain source only.
2. [Verify all three downloads](release/README.md) before running any code as root. The application ZIP includes the dependency notices and corresponding source.
3. Follow the [supervised installer instructions](installer/INSTALL.md) from the verified installer kit. The [manual installation guide](docs/installation.md) describes the underlying phases. Choose one installation method.
4. Follow [site acceptance and operations](docs/operations.md) and review [backup and recovery](docs/recovery.md) before admitting customer data.

The portal and management UI share network admission. Generated private keys have no passphrase. Revoking a key can interrupt other sessions on the same target account. Removing a folder grant does not recursively remove permissions from existing descendants. See the [release notes](RELEASE.md) for qualification limits.

## Source and licensing

[Build and test](BUILD.md) · [Route inventory](docs/rbac_route_inventory.md) · [OSS acknowledgements](docs/oss-acknowledgements.md) · [Library source guide](docs/SOURCE-GUIDE.md)

Copyright 2026 Teemu Suuronen. Original work is licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) and [third-party notices](THIRD_PARTY_NOTICES.md) for attribution and other applicable terms.
