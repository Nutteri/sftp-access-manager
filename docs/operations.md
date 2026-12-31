# Site acceptance and daily operations

[Guide index](README.md) · [Recovery](recovery.md)

## Before admitting customer data

Record site, operator, date, release digest, guide edition and evidence location. One person may own several operating responsibilities. Use separate eligible people for application workflows requiring independent review. Hold those workflows if no reviewer is available.

- [ ] Verify approved release and host updates, console recovery, enforcing SELinux, time synchronization, persistent labels and both root profiles. Test a new administrative connection and supervised restart with the console ready.
- [ ] Verify the intended network restrictions, HTTPS trust, loopback API and database, SSH host fingerprint and denial of anonymous management access. Remove temporary administrative access, installer credentials, test overrides and disposable accounts. Keep the approved recovery path.
- [ ] At the management origin sign in as `superuser`, change its temporary password and delegate the registered roots to administrators. Check independent review, wrong-root denial and end-user isolation with disposable identities.
- [ ] Test generated and imported credentials in both roots. Verify one-time collection, duplicate rejection, read and write boundaries, revocation of a held transfer, fresh denial and an unaffected control. Check actual files and ACLs.
- [ ] Confirm worker heartbeats, expiry enforcement, all scheduled phases, no unexplained drift, no failed removals and no outstanding claims. Verify an intentionally introduced test discrepancy, reviewed repair and independent observation.
- [ ] Verify the encrypted off-host copy, separate recovery secret, withdrawal and issuance records, retrieval and isolated restore. Record the last verified full checkpoint and test the containment procedure.
- [ ] Assign administration, incident response, backup, certificate, maintenance and audit responsibilities. Record residual risks, acceptance decision, outstanding actions and next review. Keep access closed if a required check fails.

## Grant and review access

1. Select the intended customer root. Under **Changes → Access requests**, create or select the end user, target account, folder, role and minimum grant. Assign each target to a single end user. Choose generated keys, imported keys or user choice separately from automatic or reviewed enrollment.
2. Review ownership, affected paths and existing access. Submit the request. Where required, another authorized administrator reviews it under **Approvals**. Follow **Jobs & workflows** through completion.
3. The end user signs in at `/portal`, selects a target and proves control of an imported public key by signing the portal challenge locally or collects a generated private key once. Never submit a private key. Store downloads privately and follow **Key permission help**. Verify the SSH host key through a trusted channel before connecting.
4. Confirm access in **Access overview** and verify a native transfer. To retire an account, disable it first, verify the block and separately review deletion. Preserve customer files.

## Routine checks

Start with **Control center**. Open a finding, compare desired and observed values, inspect evidence age and owner, and review the proposed reconciliation. Follow the job and require a fresh observation. Investigate missing evidence. Never retry interrupted work before checking what changed on Linux.

| When | Responsible operator action |
|---|---|
| During supervised service | Check each root, blocked approvals, scheduler progress, removals, failed jobs, service health and free space. Escalate a lost heartbeat or overdue cutoff immediately. |
| At every access change | Record affected authority, withdrawal or reservation in the protected record. Verify resulting access and preserve IDs and UTC times. |
| Daily by default | Verify a full encrypted backup within 24 hours, retrieval readiness, certificate lifetime, clock, capacity and failed units. |
| Monthly and after maintenance | Retrieve an audit sample, review root assignments and privileges, test recovery access, check labels and patch status. Start with 90 days of evidence retention and monthly retrieval checks. Follow local obligations and preserve holds. |

Run the installed monitor locally with protected operator access. Use the actual verified UTC checkpoint. Missing information must remain unknown.

```sh
/opt/sftp-manager/venv/bin/python -IB -m sftp_access_manager.runtime.monitor --verified-backup-at "$checkpoint_utc"
```

Investigate any nonzero status. Plan certificate replacement before 30 days remain. Back up the current pair privately, verify the replacement key, hostname, dates and chain, update one service at a time, validate configuration and reload. Test new trusted HTTPS or verified database connections and application health. Restore the original valid pair and recheck if verification fails.

## Urgent withdrawal

A request can precede enforcement. Freeze conflicting changes. Suspend all affected targets and check established sessions and new connections. For an unavailable control plane, use a separately authenticated root console on a trusted host. Confirm the username, numeric UID, registered root, original expiry and incident reference from trusted records.

```sh
/opt/sftp-manager/venv/bin/python -IB -m sftp_access_manager.runtime.containment \
  --root "$root" --username "$target" --uid "$target_uid" --incident "$incident"
```

Review the preview and repeat with `--apply DIGEST` only after confirming the target. Preserve the containment journal. Verify held transfers stop, old keys fail explicitly on reconnect and unaffected controls work. Repeat to catch racing sessions. For incomplete evidence, compromised enforcement or unknown scope, independently isolate the transfer endpoint and terminate existing flows while preserving console recovery. Keep access blocked. Never clear expiry manually. Reconcile through reviewed application suspension before considering fresh authorization.
