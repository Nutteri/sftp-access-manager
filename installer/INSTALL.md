# Automated installation for 0.2.0rc12

The pilot installation required a manual certificate relabel. The corrected installer passed a targeted retest. An uninterrupted clean installation of this revision has not been demonstrated. Use only on an empty, dedicated Rocky Linux 9.9 x86_64 machine with SELinux targeted and enforcing. It does not upgrade a site, import existing users, alter firewall rules, patch the kernel or reboot the machine.

## Prepare

Keep the original administrator SSH session open. Test a separate console with administrative access and have a second client terminal ready for two fresh SSH logins. Review security updates, time synchronization, DNS, approved IPv4 client ranges, disk space and upstream filtering. Require system Python 3.9 or later, DNF repositories, OpenSSH, OpenSSL, curl and systemd. The dedicated local database, nginx listener and customer paths must be unused. Leave TCP 8000 and 5432 private. Allow only intended clients to reach 22 and 443.

Authenticate the independent installer archive against an approved, separately obtained digest or signed manifest **before extraction**. Never run from a user-writable checkout. Extract under /root as root. Keep the unpacked directory intact until verification and rollback have finished. The launcher must run from a local filesystem accessible to systemd. Place the independently trusted allowed-signers file at /root/sftpm-allowed-signers. Never take trust keys from a downloaded bundle without checking them separately.

Place SHA256SUMS, SHA256SUMS.sig and the application beside install.sh. Use application.tar.gz with principal release and namespace sftp-manager-application-v1 for an approved distribution. Do not use rehearsal mode for a publisher release. Verify all companion files separately before installation.

## Configure

Use the menu or copy installer/site.example.json to /root/site.json and edit it. Use root-owned files, no links and no group or other write access. Keep passwords out of JSON. Both UIs use the management DNS name on HTTPS. The portal host field specifies the SFTP endpoint on port 22. An empty management network list limits HTTPS to loopback. Enter canonical IPv4 ranges for approved clients. The first root is primary. Choose new, separate jail paths on local XFS or ext4 with ACL support.

For existing HTTPS, supply /root/sftpm-certs/https/fullchain.pem and private.pem. Require an exact DNS SAN and locally trusted chain. For existing database TLS use /root/sftpm-certs/database/ with fullchain.pem, private.pem and ca.pem and an IP SAN of 127.0.0.1. Use unencrypted server keys restricted to root, mode 0600. Both leaf certificates must remain valid for at least seven days.

Selecting generate creates a separate local CA per service and a one-year leaf. Generated HTTPS installs a host trust anchor. Distribute only the verified public HTTPS ca.pem to clients. Protect the CA keys in /var/lib/sftpm-install and plan replacement before expiry. Database trust is application-specific.

## Run

From /root/sftpm-install in a root terminal, run each command separately.

```sh
./install.sh --check --json --config /root/site.json
./install.sh --plan --config /root/site.json
./install.sh --install --config /root/site.json
./install.sh --verify
```

Check and plan do not install packages or modify configuration. Check returns 0 for no blocking issues, 1 for installable missing packages and 2 for a blocker. Warnings require operator review. Without a site, check covers platform and bundle only. Plan summarizes intended changes. Actual command previews and digests are computed on the prepared host.

Confirm console readiness and the installation scope. Review each displayed plan. The installer installs missing packages, enables the PostgreSQL 16 stream when required, stages verified files and uses the offline wheel set. It configures SELinux, replaces the pristine dedicated nginx configuration, initializes a new PostgreSQL cluster and restricts database clients to local TLS with SCRAM and local administrator peer authentication.

Set a unique temporary deployment_admin password when prompted by psql. Re-enter it for migration and the SSH preview and apply. Use a different initial application superuser password of 15 to 256 characters. Migration alone uses temporary database superuser access. A ten-minute fallback disables the login. Normal completion immediately demotes it and later clears its password and removes its authentication rule before service activation.

Review the new terminal SSH include and fingerprints. When prompted for the administrator username, specify your normal SSH administrator. **After** the fresh login prompt, open a second interactive SSH session with that account, prove administrative access and keep it open while confirming LOGIN. Repeat for PAM. Each change has a separate ten-minute fallback. Login proof requires a new sshd session visible through logind. Do not edit the files or reboot while a timer is armed.

Before continuing from baseline into inventory, keep the application idle and take a protected backup. Review all-root capabilities including account deletion, membership removal and expiry enforcement. Verify HTTPS, both signed-in UIs, SFTP and reboot persistence under console supervision before admitting users.

## Interruptions and recovery

At a checkpoint enter PAUSE. Continue with ./install.sh --resume. Keep the same installer, application, signing mode and saved inputs. State, redacted installation-report.json, original configuration copies and receipts are under /var/lib/sftpm-install, mode 0700. Verification rechecks the signed release, site, receipts, authentication files, database restrictions, service domains, login mappings, deployment and HTTPS. It does not issue credentials.

An interruption during a change requires manual review except for package installation and final verification. Never delete the journal to force a retry. Check the report, console and service journal. Inspect sftpm-limit-ssh and sftpm-limit-retire timers and confirm deployment_admin is disabled and unprivileged. If containment failed, use the local database administrator to disable the login and terminate its sessions immediately.

SSH fallback restores the previously empty managed include. PAM fallback restores the original PAM file. The installer validates sshd before reloading. Unexpected edits require console intervention. Inspect sftpm-recover-ssh and sftpm-recover-pam units. Recovery is scoped to administrative login and does not undo package, trust, database, SELinux or customer changes. Follow the operator recovery guide or rebuild a disposable host after preserving evidence. Do not admit users until all checks pass.
