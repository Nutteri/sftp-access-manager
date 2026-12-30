# Supported scope and limits

[Guide index](README.md)

Use this candidate for supervised evaluation on one dedicated Rocky Linux 9.9 x86_64 host with enforcing SELinux, PostgreSQL 16, local users, OpenSSH and two disjoint SFTP roots on one controlled network. Install fresh. Other platforms, upgrades, high availability and public internet deployment are outside this pilot.

| Condition | Operational consequence |
| --- | --- |
| Management and portal share HTTPS admission | Both are reachable by allowed clients. Sites requiring isolated ingress or mandatory multifactor authentication need additional controls. |
| A target has multiple keys | Revoking one can disconnect every transfer for the target UID. Surviving keys can reconnect. Use dedicated targets for independent cutoff and attribution. |
| A folder grant is withdrawn | Inherited ACLs on existing descendants, other grants and open handles can preserve access. Verify alternate paths. Recursive cleanup is deferred. |
| A worker is delayed or interrupted | Requested changes can remain unenforced. A Linux write can precede the database commit. Inspect actual state before any retry. |
| A generated key is downloaded | The file is unencrypted and available once. Protect it immediately, rotate if lost and revoke if exposed. Public-key import keeps user-generated private keys outside the service. |
| A policy changes during enrollment | New policy does not guarantee immediate removal of an installed credential. Verify revocation and review obsolete pending work. |
| An audit record identifies a login | Login correlation alone does not establish who performed an individual file operation. Preserve host logs separately. |

No independent security assessment, independent second installation or clean-host disaster recovery qualification has been completed. Recovery was exercised on the existing host in isolation. Automated external recovery journal delivery, external monitoring and staffed alerts are deferred. Startup can be delayed by host networking. Supervise rollback through verified completion.

No 24-hour endurance test was performed. No availability, sustained throughput, revocation deadline or recovery time is guaranteed. Maintain current host updates and review local security, retention and regulatory requirements before admitting data.
