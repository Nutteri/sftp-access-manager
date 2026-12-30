# Backup and recovery

[Guide index](README.md) · [Emergency containment](operations.md)

**Default decision after loss is hold.** Keep client access isolated, terminate existing transfers and stop writers, workers and timers. Retain the independent console. No command below opens access.

## Protect a recoverable checkpoint

Pause changes, drain work and block new sessions. Record UTC time, release and host identity, backup UUID and journal sequence. Use a consistent PostgreSQL backup including roles, schema, grants, audit history, jobs and key reservations. Preserve wrapping keys, protected profiles, certificates, host keys, SSH and PAM configuration, SELinux mappings, service overrides, account IDs, retired IDs, manager masks, key files, ACLs and ownership. Arrange separate consistent backup of customer content.

Encrypt the recovery set, verify its manifest and keep a retrievable copy off the source host. Store the recovery secret separately. One person may manage both locations. Document the additional compromise risk. Never place passwords, private keys or connection strings in evidence. Rehearse restoration in isolation. Record only the timestamp of a successfully verified full checkpoint.

Keep two protected records outside the application. Use separately authenticated digests and closing counts. Record every issued key immediately, including generated, imported, rotated and uncollected keys. Retain reservations after retirement. Record every withdrawal, cancellation, authority change and scheduled expiry. Project indirect changes onto affected targets. Include actor, outcome and UTC timestamps in the supporting evidence. Manual recording requires continuous supervision. If completeness is uncertain, use restricted recovery.

## Verified recovery

Use a private working directory, new output filenames and an authorized operator. Set the local socket directory in PGHOST and the intended database and role in PGDATABASE and PGUSER. Never grant the normal application extra privileges. The following commands show separate checkpoints, not an unattended script.

At a trusted coordinated capture, save a full reservation inventory.

```sh
umask 077
PY=/opt/sftp-manager/venv/bin/python
"$PY" -IB -m sftp_access_manager.runtime.reservations capture \
  --backup "$backup_id" --through "$sequence" --register-sha256 "$register_digest" > "$baseline"
```

Verify the output, keep its exact bytes and protect its SHA-256 separately. A surviving isolated source can supply a fresh capture at incident close. If the source was lost, reconcile the baseline with the separate issuance record. The supplement is a JSON object with `backup_id`, `base_sha256`, offset-aware `closed_at` and an `entries` array. Each entry contains consecutive `sequence` starting at 1, unique UUID `evidence_id`, registered `root_id`, offset-aware `issued_at` and `digest` as lowercase hexadecimal SHA-256 of the decoded SSH public key blob. Use the independently verified final count even for an empty sequence.

```sh
cat "$baseline" "$supplement" | "$PY" -IB -m sftp_access_manager.runtime.reservation_close \
  --base-sha256 "$base_digest" --supplement-sha256 "$supplement_digest" \
  --backup "$backup_id" --through "$through" --register-sha256 "$register_digest" \
  --count "$issuance_count" --loss "$loss" --closed-at "$closed" > "$ledger"
```

Verify and authenticate the resulting ledger digest. Preserve UTC offsets. Restore the matching archive in a private environment, verify database identity and ownership, and point restored application profiles exclusively at the isolated instance. Invalidate sessions, quarantine pending pickups and contain unresolved jobs under a reviewed recovery plan. Do not retry old approvals. Reconcile withdrawals before running the reader.

The withdrawal JSON object contains `backup_id` and `entries`. Each entry has `sequence`, `root_id`, `kind`, `resource_id` and unique UUID `evidence_id`. Use immutable IDs and consecutive sequence numbers after the backup checkpoint. Kinds are generated, imported, entitlement, grant, authority, target and job.

```sh
"$PY" -IB -m sftp_access_manager.runtime.recovery \
  --backup "$backup_id" --start "$checkpoint_sequence" --through "$through" \
  --register-sha256 "$register_digest" --loss "$loss" --closed-at "$closed" < "$register"
```

Require `requires_reservation_review`. For reservation work the recovery cluster must be socket-only with other clients disconnected. Use the verified closing ledger and matching withdrawal digest.

```sh
"$PY" -IB -m sftp_access_manager.runtime.reservations check \
  --backup "$backup_id" --through "$through" --register-sha256 "$register_digest" \
  --ledger-sha256 "$ledger_digest" --loss "$loss" --closed-at "$closed" < "$ledger"
```

Exit 2 requires investigation. Exit 1 holds for missing reservations. After confirming every discrepancy, replace `check` with `restore-isolated` in the same command. Repeat the original check in a new transaction. Require zero missing and `requires_host_review`. Verify identities, memberships, masks, labels, ACLs, credentials, denial of withdrawn keys and unaffected clients independently. Record operator approval and a fresh verified checkpoint before reopening.

## Restricted recovery

If records are incomplete, keep the restored environment isolated. Preserve evidence and reconstruct trustworthy authority with resource owners. Require fresh approvals for uncertain access. Do not permit affected enrollment or reuse of keys while reservation history is incomplete. A database restore cannot prove that absent journal entries never existed.

There is no automatic selective reopening mode. If application-wide reservation uncertainty or isolation cannot be resolved, keep the entire service offline. Escalate to a reviewed recovery plan. The supported fallback is containment, with no promise of resumption or recovery time.
