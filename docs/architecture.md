# SFTP Access Manager architecture

**0.2.0rc11 · Single-host deployment**

## Required control for managed resources

Every monitored resource must have a defined intended state, an observable actual state and a clear indication of differences. Every difference must have an accountable owner, an understandable impact assessment and a direct path to resolution. A difference remains outstanding until a fresh, independent observation verifies resolution.

Unknown, incomplete or stale evidence must never produce a compliant verdict. A successful job alone cannot close a finding.

PostgreSQL holds intended access, workflow state and audit records. Linux enforces access. Inventory describes what exists on the host. Reconciliation compares the two and proposes changes to Linux. An unexpected host entry never becomes an approved grant through discovery.

```mermaid
flowchart LR
  Browser -->|HTTPS| Nginx
  Nginx --> SPA[Management and portal UI]
  Nginx -->|/backend| API[FastAPI]
  API --> DB[(PostgreSQL)]
  Scheduler --> DB
  Worker --> DB
  Helper[Privileged host helper] --> DB
  Worker --> Folders[Directories and ACLs]
  Helper --> Accounts[Accounts, groups and public keys]
  Helper -->|Local socket| Reaper[Session reaper]
  Client[SFTP client] -->|SSH| SSHD[OpenSSH internal-sftp]
  SSHD --> Folders
  SSHD --> Accounts
```

## Three kinds of identity

- The installation superuser delegates administration of registered roots. An administrator can select among assigned roots. An end user has one customer root and explicit entitlements to target accounts.
- A target account is a local Linux identity. SFTP roles map to access groups. Named ACLs give those groups rights on directories. The registered root defines the SSH jail. An assigned folder does not change the jail boundary.
- Service identities have separate credentials and responsibilities. Database roles limit access to stored records. Linux service permissions and SELinux limit what each process can do on the host.

## From request to enforcement

1. The web application calls the API through the same HTTPS origin. The API authenticates the session and checks permissions and customer scope before dispatching to application services.
2. Services persist desired state through repositories. Read-only services can collect inventory through the Linux executor. The API never runs provisioning commands.
3. Reconciliation produces ordered actions. Reviewers can approve a complete onboarding request or review actions individually. The optional expiry policy covers specific scheduled removals.
4. A worker claims work per root, verifies current state and applies directory or ACL actions. It hands account, group and public key operations to the host helper. The reaper handles established managed sessions.
5. Check the recorded outcome and fresh inventory. A crash can leave a Linux change without a committed outcome. Investigate before retrying. The scheduler scans for drift and processes configured expiry phases.

## Where decisions take effect

PostgreSQL records who should have access. Linux enforces the access an SFTP client actually receives. These states can differ while work is pending, after an interruption or following a manual change on the host. The manager keeps both views so an administrator can distinguish an approved request from a working connection.

### Two paths through the host

| Client | Route | What happens |
| --- | --- | --- |
| Administrator | HTTPS → nginx → management UI | Plans access, reviews changes and investigates differences. |
| End user | HTTPS → nginx → portal | Enrolls a personal key for an assigned target and sees connection details. |
| Transfer client | SSH → OpenSSH → internal-sftp | Authenticates as a Linux account and operates on files inside its jail. |

The browser interfaces share port 443, one origin and one network admission policy. nginx serves the management application at `/` and the portal at `/portal`. It forwards `/backend/` to FastAPI on loopback. The API checks the authenticated session, its scope and permissions. State-changing browser requests also require protection against cross-site request forgery.

File contents travel through OpenSSH on port 22. They never pass through the management API. The server name shown in the portal identifies the transfer destination. Signing out of the portal does not end an SSH connection.

### Deployment boundary

The evaluated configuration uses one dedicated Rocky Linux 9.9 x86_64 host, enforcing SELinux, PostgreSQL 16, two disjoint customer roots and one controlled client network. Root separation is enforced within a shared host. A privileged host operator can affect both customers.

Separate management ingress would require additional proxy routing, session and origin controls. Hiding an administrative menu cannot provide network isolation.

## Who can act for a customer

A **root** is a registered customer file tree and an administrative boundary. The installation superuser delegates administration of registered roots. Routine customer work uses a delegated identity. An administrator can hold different roles in different roots. An end user belongs to one root.

### Administrative authority

| Role in the selected root | Responsibility |
| --- | --- |
| Platform administrator | Manages resources, ownership and policies. Can review eligible changes submitted by others. |
| Access manager | Plans access changes and investigates results. Cannot approve changes. |
| Approval operator | Reviews eligible work with the context needed to decide. Has limited inventory access. |
| Read-only auditor | Inspects inventory, findings and audit evidence without changing access. |

Changing an administrator's authority invalidates existing sessions. Switching roots changes the working context. The interface clears prior selections and the server checks scope again on each operation. A saved link cannot carry authority from one customer to another.

### Responsibility for resources

An owner identifies the team responsible for a resource. It is separate from the Linux file owner and from the person who submitted a request. Joining an administrative team grants no SFTP permissions.

Where teams govern changes, an administrator must have authority over the resources connected by the operation. For example, responsibility for a target alone may be insufficient to connect it to another team's role. A transfer of ownership records a reason and the current revision and requires independent review by an eligible platform administrator. It leaves file ownership unchanged.

Findings follow the current responsible team. When responsibility cannot be assigned to an active team, root administrators receive the work. Starting an investigation records who took it up without transferring ownership.

## From an access request to a folder

Suppose an end user needs to upload invoices. Four relationships explain the result.

1. An **entitlement** lets the portal identity enroll a key for a particular target account.
2. The **target account** is the Linux identity used by the SFTP client.
3. An **access role** groups target accounts through Linux group membership.
4. A **grant** connects that role to a folder and specifies the permitted access.

The administrator follows this chain in Access overview. Two users with keys for the same target share its Linux permissions. Use separate targets when permissions, attribution or disconnection must be independent.

### Planning and review

The guided request collects new or existing resources, a reason and the intended access. Preview shows the proposed changes. A revision and a digest bind submission to the reviewed plan. Registration can create desired records before Linux work finishes. The request keeps new access dependent on completion of its prerequisites.

An eligible administrator other than the submitter can review an untouched request together. Partly decided work requires review of outstanding actions. Rejection stops outstanding work. It does not undo actions already applied.

Before dispatch, execution checks the plan, dependencies and current authority of the participants. Changed roles, ownership or policy can invalidate a decision. A stale plan needs renewed review or replacement.

### What read/write means

The worker applies access control lists (ACLs) to managed directories. An access ACL governs the directory itself. A default ACL influences newly created children. Other grants, group membership, the ACL mask and traversal permissions affect the result.

Removing one grant can leave another valid path. Existing descendants can retain inherited entries. Folder retirement preserves directories and customer files. Disablement precedes removal of managed accounts, roles and folders.

## Personal keys and shared sessions

Two policies answer different questions. **Provisioning** determines where the key pair originates. **Enrollment** determines whether public-key installation needs an administrator's decision.

### Provisioning choices

- **Generate and download.** The service creates a 3072-bit RSA key pair. It seals the private file for one-time pickup using a separate wrapping secret. The portal may ask the user to confirm their password. The downloaded OpenSSH file has no passphrase, so an unattended client can use it. Protect it with local file permissions. A lost download requires rotation.
- **Import a public key.** The user keeps the private key. The portal accepts a single supported public key, Ed25519 or RSA with 3072–8192 bits and exponent 65537. It rejects private keys, certificates and authorized-key options.
- **User choice.** The portal offers either method for the assigned target.

The service uses a fingerprint to reserve key material across identities and roots. Rotation or deletion does not free a reservation for reuse. A provisioning policy change governs future enrollment. Existing access requires an explicit withdrawal when it must end.

Automatic enrollment permits eligible installation without a separate human review. Review-required enrollment leaves installation pending. Neither method bypasses the entitlement check. A downloaded file alone proves nothing about public-key installation.

### Revocation has two effects

Removing the public key blocks fresh authentication with that key. An established transfer can continue until its session ends. The confined session helper identifies managed sessions by target identity and jail. Terminating them can interrupt every transfer using that account. A different valid key can reconnect.

If enforcement stalls, an operator can contain the entire target by expiring the account and terminating its managed sessions. Confirm both denial of new connections and termination of existing ones before reporting containment. Review recovery before restoring access.

## How the host applies and checks changes

### Execution boundaries

The API records work through application services. It does not run Linux commands. PostgreSQL holds desired records, decisions, queued actions and audit events. The application connects over TLS with server identity verification. Separate database roles limit the operations available to each service.

A worker takes eligible jobs for its root. It handles directory and ACL operations and delegates privileged account, group and public-key changes to a host helper. The helper uses a local socket to request disconnection from a separate session reaper. Service profiles limit the actions enabled for each root. An approved operation can still be refused by the host profile.

OpenSSH confines transfers to the configured jail. SELinux gives managed sessions a distinct domain, `sftpm_session_t`. This lets the reaper target managed sessions without treating ordinary administrative SSH sessions as transfer sessions. Per-user systemd manager masks restrict background activity outside the intended session lifecycle.

### What the administrator sees

**Control center** brings observed differences, blocked enforcement, approaching deadlines, gaps in coverage and pending decisions together. A certificate nearing expiry calls for renewal. A missing authorized key calls for comparison with the current entitlement. An unreviewed job needs a decision. Only some of these items are differences in host state.

**Resource health** compares each expected property with its last observation. Expand the evidence to see the source, collection time and validity. A resource can have several failing checks. An unsuccessful read can leave an earlier difference open and also create a coverage gap.

A scheduler collects observations independently of execution. A fresh check reads state without adopting unexpected Linux settings. Refreshing a display alone cannot make old evidence current. The health matrix covers the properties inspected. It cannot certify every path through an arbitrary file tree.

## Resolving a finding and recovering safely

A finding identifies the customer root, resource, property and rule. Repeated observations update the same occurrence. When a verified problem returns, its new occurrence retains a link to the earlier history. Coverage problems remain distinguishable from measured differences.

### Example — a managed folder is missing

| Stage | Evidence and decision |
| --- | --- |
| Review | Open the finding from the resource's review badge. Confirm the path, owner, expected state and last successful observation. |
| Reconcile | Compare the proposed repair with the current requirement. Record the reason. A changed expectation can invalidate the proposal. |
| Approve | A different eligible administrator checks the impact and authorizes the plan. |
| Execute | Follow the recorded job and its individual actions. Successful creation confirms that the operation ran. |
| Verify | Obtain a fresh independent observation. Check the directory and its permissions before relying on access. |

A temporary exception records a reviewed reason and expiry and stays visible. It does not correct Linux. Disappearance from inventory alone cannot close a finding. For a retired account, the verifier checks supporting retirement records and evidence of absence before resolving eligible historical checks.

### Evidence and recovery

Access, configuration and administrative audit views separate changes to access from policy and delegation decisions. Follow identifiers from a request to its decisions, job results and subsequent observations. These records do not constitute a complete log of file transfers.

A Linux write can succeed before a database commit fails. Inspect the host and job history before retrying. Recreating a directory cannot recover its former contents.

Keep recovery secrets separate from encrypted backups. Before readmitting a restored system, reconcile later withdrawals and key reservations against retained records. Keep uncertain access disabled. Verify controls with both allowed and denied connections. Recovery on the same host does not establish recovery after loss of that host.
