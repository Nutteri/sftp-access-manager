# Install on a fresh host

[Guide index](README.md) · [Site acceptance](operations.md)

This procedure assumes a Linux administrator with PostgreSQL, OpenSSH and SELinux experience. Use a dedicated machine, a new empty database and two disjoint customer roots. Stop on any failed check. Never apply this procedure over a running installation.

## 1. Establish trust and recovery access

Obtain the release checksum list, detached signature, expected signing identity and namespace. Verify the public key fingerprint through a separately trusted channel. In an empty private directory, use the approved release values and a trusted allowed-signers file. Repeat verification with the separate guide manifest and its own namespace. Do not execute unsigned previews.

```sh
ssh-keygen -Y verify -f "$trusted_signers" -I "$publisher" -n "$namespace" -s SHA256SUMS.sig < SHA256SUMS
sha256sum --strict -c SHA256SUMS
```

Record the image, kernel, release digest and package versions. Review `dnf --refresh updateinfo list --security` and resolve applicable critical and important notices before admission. Reboot under console supervision for kernel changes and check the running version. Test an administrator login independent of SSH. Keep that console open through SSH, PAM and reboot checks.

## 2. Prepare the platform

- Require SELinux targeted and enforcing, systemd with credential support, synchronized time, working DNS, Python 3.12 with pip and venv, OpenSSH server and clients, shadow-utils, passwd, ACL tools, SELinux management utilities, nginx, curl and PostgreSQL 16. Verify local filesystem support for ACLs and persistent labels.
- Limit inbound connections to approved SSH and SFTP clients on TCP 22 and HTTPS clients on TCP 443. Keep the API on loopback TCP 8000 and PostgreSQL on loopback TCP 5432. Reserve the nginx listener, include its configuration directory and enable MIME types. Keep broad HTTP network-connect and relay booleans off.
- Save SSH and PAM files, service configuration and SELinux policy. Prepare root-owned, non-writable parent directories without symlinks. Reserve the managed identity prefixes `sftpm-` and `sftp_`. Use disjoint jail paths such as `/srv/sftp/customer-a` and `/srv/sftp/customer-b`. Keep customer data below each jail's data directory.
- Verify global `UsePAM yes`, `StrictModes yes`, one SFTP subsystem and no conflicting Match rules. The last active global line must be `Include /etc/ssh/sftp-manager.conf`. Validate with `/usr/sbin/sshd -t` before any SSH reload. Prepare a tested timed fallback for SSH and PAM files. Keep the original administrator session open.
- Require PostgreSQL TLS, SCRAM and a certificate matching the database hostname with full client verification. Reject plaintext and unintended clients. Revoke PUBLIC database access. Use a dedicated temporary database owner restricted to this database and local TLS sessions. It must create roles and transfer ownership during migration. Do not pre-create application roles. Use a separate database administrator to contain temporary elevation immediately on failure.
- Place the verified application tree at `/opt/sftp-manager/release` under root ownership. Use 0755 directories and 0644 files with no writable ancestors or links. Keep guides and signing secrets outside this tree. Create `/etc/sftp-manager` as root, mode 0755. Supply root-owned `database-ca.pem` and `fullchain.pem` at 0644 and matching unencrypted `private.pem` at 0600. Trust the HTTPS chain locally.
- Copy `deploy/install.example.json` into that configuration directory as `site.json`, root-owned 0600. Replace every sample value. Set the database hostname and installer login, HTTPS hostname, SFTP endpoint, both roots and the primary worker root. Explicitly allow approved client IPv4 ranges in `management_ipv4_cidrs`. The default is loopback only. Keep passwords outside JSON.

## 3. Stage and commission

Use a private Bash session as root without database or application environment overrides. Run each preview separately. Review its scope and use only its displayed digest for the matching apply command. A changed plan requires fresh review. Skip an empty SELinux plan.

```bash
cd /opt/sftp-manager/release
/usr/bin/python3.12 -IB deploy/bootstrap.py
/usr/bin/python3.12 -IB deploy/bootstrap.py --apply WHEEL_DIGEST
PY=/opt/sftp-manager/venv/bin/python
INSTALL=sftp_access_manager.runtime.install
"$PY" -IB -m sftp_access_manager.runtime.selinux
"$PY" -IB -m sftp_access_manager.runtime.selinux --apply SELINUX_DIGEST
"$PY" -IB -m sftp_access_manager.runtime.selinux --verify
"$PY" -IB -m "$INSTALL"
"$PY" -IB -m "$INSTALL" --apply INSTALL_DIGEST
```

Enter the installer password privately and a unique temporary superuser password twice. Retain the installation digest for activation. Close installer sessions. As the separate database administrator, from the release directory run the following using the actual database and login. Verify that migration elevation is gone and the application objects belong to the non-login schema owner. If demotion fails, disable the login immediately.

```sh
psql -X -v ON_ERROR_STOP=1 -d "$database" -v installer="$installer" -v phase=ssh -f deploy/commission-login.sql
```

From the root session, arm the fallback, review the SSH plan, fingerprints, groups and jails, then apply.

```bash
"$PY" -IB -m "$INSTALL" --ssh-plan
"$PY" -IB -m "$INSTALL" --ssh-apply SSH_DIGEST
```

Validate SSH syntax and prove a new administrator login before disarming recovery. As the database administrator retire the installer and remove its authentication rule. Confirm login denial.

```sh
psql -X -v ON_ERROR_STOP=1 -d "$database" -v installer="$installer" -v phase=retire -f deploy/commission-login.sql
```

Return to the root session. Verify the baseline while idle, before changing service profiles.

```bash
"$PY" -IB -m "$INSTALL" --activate INSTALL_DIGEST
"$PY" -IB -m "$INSTALL" --verify
```

## 4. Enable reviewed operations

Baseline installation leaves execution off. Drain work and take a protected backup. The commands below are individual previews and checks. For each modifying phase (inventory, prepare, login mappings, managers and activate), review the preview and repeat that command with `--apply DIGEST` before continuing. Never append apply to verification or PAM inspection. Protect PAM preparation with timed rollback and test a fresh administrator login immediately afterwards.

```bash
ACT=sftp_access_manager.runtime.activation
LOGIN=sftp_access_manager.runtime.login_mappings
"$PY" -IB -m "$ACT" inventory
"$PY" -IB -m sftp_access_manager.runtime.service_domains
"$PY" -IB -m "$LOGIN" --pam
"$PY" -IB -m "$ACT" prepare
"$PY" -IB -m "$LOGIN"
"$PY" -IB -m "$LOGIN" --verify
"$PY" -IB -m "$ACT" managers
```

Verify persistent per-UID manager masks, no lingering sessions and correct dedicated groups. Never mask the global template or an administrator. The following preview covers the two-root onboarding and withdrawal profile. Both roots receive the same capabilities. Review every permission, including destructive account operations. Do not enable unsupported actions.

```bash
"$PY" -IB -m "$ACT" activate --all-roots --expiry --enforce-expiry \
  --capability authorized_keys_sync --capability authorized_keys_remove \
  --capability acl_modify_access --capability acl_modify_default \
  --capability acl_remove_access --capability acl_remove_default \
  --capability filesystem_create_directory --capability group_create \
  --capability group_membership_modify --capability group_membership_remove \
  --capability user_create --capability user_disable --capability user_delete \
  --capability user_enable --capability user_suspend
```

After the reviewed apply, run `"$PY" -IB -m "$ACT" verify`. If commissioning fails, keep access closed and inspect the failed phase. For active execution, preview `"$PY" -IB -m "$ACT" rollback` and apply its reviewed digest to return to inventory. This leaves login safeguards in place. Recover SSH or PAM separately through the console if required. Complete [site acceptance](operations.md) before adding real data.
