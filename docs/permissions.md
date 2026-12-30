# Administrative permission matrix

**Scope** — This release defines and tests the four predefined roles. Root membership alone does not grant management rights. No role grants Linux or SFTP membership.

## Decisions

| Within one assigned root | Platform admin | Access manager | Approval operator | Read-only auditor |
|---|---|---|---|---|
| View end users, entitlements, targets, roles, folders, grants and Access Overview | Yes | Yes | Yes | Yes |
| Read job evidence and effective access | Yes | Yes | Yes | Yes |
| Create end users, edit their display name, manage lifecycle and entitlements | Yes | Yes | No | No |
| Create, submit or cancel own onboarding drafts | Yes | Yes | No | No |
| Reset an end-user password or change onboarding defaults | Yes | No | No | No |
| Manage targets, access roles, membership, folders and grants through their lifecycle | Yes | Yes | No | No |
| Change an existing target's root folder | Yes | No | No | No |
| Register or change inbound or service keys directly | Yes | No | No | No |
| Read inventory, drift and reconciliation plans | Yes | Yes | No | Yes |
| Request filesystem verification and create jobs | Yes | Yes | No | No |
| Decide requests and review untouched actions | Yes | No | Yes | No |
| Reapprove, including after withdrawal, refusal or failure | Yes | No | No | No |
| Read root audit events | Yes | No | No | Yes |

The superuser remains the only administrator provisioner. Approval operators receive root-wide read access to the data needed by Access Overview, including personal credential metadata. Access managers can read root inventory because supported account lifecycle and role retirement workflows require it. They can create an identity with an initial temporary password and grant access. Restricting password resets alone does not establish independent approval. Review team membership and separation of duties before granting access.

## Enforcement

The [permission catalog](../src/sftp_access_manager/rbac/permissions.py), [system grants](../src/sftp_access_manager/rbac/bootstrap.py) and [route registry](../src/sftp_access_manager/api/rbac_route_inventory.py) define the machine-readable contract. The [route inventory](rbac_route_inventory.md) covers individual methods, identity-only routes, public routes and represented scopes. List endpoints can filter inaccessible records. A successful empty list does not imply access to another root.

- The profile PATCH accepts only a display name or null to clear it. It cannot change a username, password, enrollment policy, account state, ownership or assignment. It records the actor, subject and changed field.
- Onboarding and overview use distinct permission bundles. Configuring root defaults additionally requires root.configure. Scheduling an expiring grant during submission requires grant.disable. Editing a target root requires user.change_root and checking a selected folder. Enabling an account with a different expiry requires user.expiry.
- Initial approval requires job.approve. Changes to a prior approval require both job.approve and job.reapprove over the same persisted scopes. An approval endpoint cannot replay a failed or previously approved action. Existing hash, lifecycle, ordered execution and worker checks remain in force. A full request decision applies only to untouched actions.
- Separate policy paths govern personal key issuance, self-revocation and expiry. These do not confer administrative permissions.

## Upgrade and verification

Back up the application database before upgrading. Inspect assignments to all predefined roles, including any created outside the supported UI. Stop old API and worker instances and drain work before migrating. Use the migration identity to upgrade to `0017_admin_permissions` and deploy matching clients and services. Never run old and new authorizers concurrently.

The migration reconciles predefined system role grants to a frozen snapshot. It preserves role IDs, root scopes, assignments and custom role links. The retired human.manage permission may remain stored but cannot authorize a route. Review custom assignments explicitly. New installations seed the same matrix. Downgrading an installed role catalog requires restoring the corresponding backup and runtime together.

Run the tests in `tests/rbac` and `tests/unit/test_migrations.py` and the PostgreSQL validation before rollout. Confirm actual role assignments, denied direct calls, both roots and the management session after migration. No live role change is required for the prototype.

## Permission reference

The table below is checked against the predefined grants by the regression suite.

| Permission | Platform | Access | Approval | Auditor |
|---|---|---|---|---|
| `access_role.assign_member` | Yes | Yes | - | - |
| `access_role.create` | Yes | Yes | - | - |
| `access_role.read` | Yes | Yes | Yes | Yes |
| `access_role.remove_member` | Yes | Yes | - | - |
| `access_role.update` | Yes | Yes | - | - |
| `administrative_role.assign` | Yes | - | - | - |
| `administrative_role.create` | Yes | - | - | - |
| `administrative_role.read` | Yes | - | - | - |
| `administrative_role.update` | Yes | - | - | - |
| `audit.read` | Yes | - | - | Yes |
| `authorized_key.create` | Yes | - | - | - |
| `authorized_key.read` | Yes | Yes | Yes | Yes |
| `authorized_key.update` | Yes | - | - | - |
| `drift.read` | Yes | Yes | - | Yes |
| `effective_access.read` | Yes | Yes | Yes | Yes |
| `entitlement.manage` | Yes | Yes | - | - |
| `entitlement.read` | Yes | Yes | Yes | Yes |
| `filesystem_access.verify` | Yes | Yes | - | - |
| `folder.create` | Yes | Yes | - | - |
| `folder.read` | Yes | Yes | Yes | Yes |
| `folder.update` | Yes | Yes | - | - |
| `grant.create` | Yes | Yes | - | - |
| `grant.delete` | Yes | Yes | - | - |
| `grant.disable` | Yes | Yes | - | - |
| `grant.enable` | Yes | Yes | - | - |
| `grant.read` | Yes | Yes | Yes | Yes |
| `grant.update` | Yes | Yes | - | - |
| `human.create` | Yes | Yes | - | - |
| `human.lifecycle` | Yes | Yes | - | - |
| `human.read` | Yes | Yes | Yes | Yes |
| `human.reset_password` | Yes | - | - | - |
| `human.update` | Yes | Yes | - | - |
| `inventory.read` | Yes | Yes | - | Yes |
| `job.approve` | Yes | - | Yes | - |
| `job.create` | Yes | Yes | - | - |
| `job.read` | Yes | Yes | Yes | Yes |
| `job.reapprove` | Yes | - | - | - |
| `principal.create` | Yes | Yes | - | - |
| `principal.read` | Yes | Yes | Yes | Yes |
| `principal.update` | Yes | - | - | - |
| `reconcile_plan.read` | Yes | Yes | - | Yes |
| `root.configure` | Yes | - | - | - |
| `service_identity_key.create` | Yes | - | - | - |
| `service_identity_key.read` | Yes | Yes | - | Yes |
| `service_identity_key.update` | Yes | - | - | - |
| `user.cancel` | Yes | Yes | - | - |
| `user.change_root` | Yes | - | - | - |
| `user.delete` | Yes | Yes | - | - |
| `user.disable` | Yes | Yes | - | - |
| `user.enable` | Yes | Yes | - | - |
| `user.expiry` | Yes | Yes | - | - |
| `user.suspend` | Yes | Yes | - | - |
| `user.update` | Yes | Yes | - | - |
