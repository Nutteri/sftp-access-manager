"""Exercise seeded roles via real management sessions, independently of navigation."""
from pathlib import Path

from alembic import command
import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.api.rbac_route_inventory import OVERVIEW_PERMISSIONS, REQUEST_PERMISSIONS
from sftp_access_manager.database.models import AdministrativeRole, AdministrativeRoleAssignment, JobAction
from sftp_access_manager.rbac.bootstrap import (
    ACCESS_MANAGER, APPROVAL_OPERATOR, PLATFORM_ADMIN, READ_ONLY_AUDITOR, SYSTEM_ROLE_PERMISSIONS,
)
from tests.unit.test_access_requests import ALICE, BASE, draft
from tests.unit.test_admin_management_api import TEMP, factory
from tests.unit.test_migrations import migration_config
from tests.unit.test_people import PEOPLE, setup_admin
from tests.unit.test_provisioning import inventory

Factory = sessionmaker[Session]


def assign(factory: Factory, name: str) -> None:
    with factory.begin() as db:
        role = db.scalars(select(AdministrativeRole).where(AdministrativeRole.name == name)).one()
        assignment, = [a for a in db.scalars(select(AdministrativeRoleAssignment))
                       if a.scope.scope_value == "/sftp/a" and a.is_active]
        assignment.role = role


@pytest.mark.parametrize("role", list(SYSTEM_ROLE_PERMISSIONS))
def test_role_routes(factory: Factory, role: str) -> None:
    _, client, _, roots = setup_admin(factory)
    person = client.post(PEOPLE, json=dict(username="employee", password=TEMP)).json()["id"]
    path = PEOPLE + "/" + person
    assign(factory, role)
    manage = role in (PLATFORM_ADMIN, ACCESS_MANAGER)
    platform = role == PLATFORM_ADMIN
    assert client.get(PEOPLE).status_code == 200
    assert client.get("/access-overview").status_code == 200
    assert client.post("/resource-health/refresh").status_code == (200 if manage else 403)
    assert client.get("/policies").status_code == (403 if role == APPROVAL_OPERATOR else 200)
    assert client.get("/system-health").status_code == (200 if role in (PLATFORM_ADMIN, READ_ONLY_AUDITOR) else 403)
    assert client.get(BASE + "/options").status_code == (200 if manage else 403)
    assert client.post(BASE, json={"intent": ALICE}).status_code == (201 if manage else 403)
    defaults = {"version": 0, "defaults": {"parent": "/drop"}}
    assert client.put(BASE + "/defaults", json=defaults).status_code == (200 if platform else 403)
    assert client.post(path + "/reset", json={"password": TEMP + " changed"}).status_code == (204 if platform else 403)
    assert client.post(path + "/reset-restrictions", json={"reason":"Identity confirmed"}).status_code == (204 if platform else 403)
    policy = dict(enrollment_policy="manual", policy_revision=1, reason="Review new keys")
    assert client.post(path + "/enrollment-policy", json=policy).status_code == (200 if manage else 403)
    assert client.patch(path, json={"display_name": "Employee"}).status_code == (204 if manage else 403)
    assert client.get(PEOPLE).json()[0]["display_name"] == ("Employee" if manage else None)
    assert client.post(PEOPLE, json=dict(username="second", password=TEMP)).status_code == (201 if manage else 403)
    assert client.post(path+"/lifecycle/disable", json={"confirm": "employee"}).status_code == (200 if manage else 403)
    assert client.get("/audit-events").status_code == (200 if role in (PLATFORM_ADMIN, READ_ONLY_AUDITOR) else 403)
    client.headers["X-SFTP-Root"] = roots[1]
    assert client.get(PEOPLE).json() == []
    assert client.patch(path, json={"display_name": "Other"}).status_code == 404
    assert client.put(BASE+"/defaults", json=defaults).status_code == 200


def test_separate_submission_approval_and_retry(factory: Factory, inventory: None) -> None:
    owner, client, _, roots = setup_admin(factory)
    assert client.put(BASE+"/defaults", json={"version": 0, "defaults": {"owner": "owner", "group": "team"}}).is_success
    assign(factory, ACCESS_MANAGER)
    path = draft(client, ALICE)
    plan = client.post(path+"/preview", json={"version": 1}).json()
    result = client.post(path+"/submit", json=dict(version=1, digest=plan["digest"], password=TEMP))
    assert result.status_code == 202, result.text
    job = "/jobs/" + result.json()["provisioning_job_id"]
    review = job + "/request-approval"
    assert client.get(review).status_code == 403
    assign(factory, APPROVAL_OPERATOR)
    evidence = client.get(review).json()
    decision = dict(decision="approve", reason="Checked this request",
                    action_count=len(evidence["actions"]), digest=evidence["digest"])
    assign(factory, READ_ONLY_AUDITOR)
    assert client.post(review, json=decision).status_code == 403
    assign(factory, ACCESS_MANAGER)
    assert client.post(review, json=decision).status_code == 403
    from tests.unit.test_admin_management_api import activate, browser
    from tests.unit.test_people import ADMINS
    created = owner.post(ADMINS, json=dict(username="reviewer", password=TEMP, root_ids=[roots[0]],
                         assignments=[dict(root_id=roots[0], role=APPROVAL_OPERATOR)])).json()
    client = browser(factory)
    activate(client, "reviewer")
    assert client.post(review, json=decision).status_code == 200
    first = client.get(job + "/actions").json()["actions"][0]
    approved = job + "/actions/" + first["id"]
    assert client.post(approved + "/approve", json={"reason": "Overwrite"}).status_code == 409
    assert client.post(approved + "/reapprove", json={"reason": "Overwrite"}).status_code == 403
    with factory.begin() as db:
        action = db.scalars(select(JobAction).order_by(JobAction.action_index)).first()
        assert action is not None
        action.apply_status = "failed"
        url = job + "/actions/" + action.id
    reason = {"reason": "Verified safe retry"}
    assert client.post(url+"/approve", json=reason).status_code == 409
    assert client.post(url+"/reapprove", json=reason).status_code == 403
    from tests.unit.test_admin_management_api import login, PASSWORD
    assert owner.put(ADMINS+"/"+created["id"]+"/roots", json=dict(root_ids=[roots[0]], version=created["version"],
                     assignments=[dict(root_id=roots[0], role=PLATFORM_ADMIN)])).is_success
    login(client, "reviewer", PASSWORD)
    assert client.post(url+"/reapprove", json=reason).status_code == 200


def test_matrix_invariants() -> None:
    for name, rights in SYSTEM_ROLE_PERMISSIONS.items():
        assert set(OVERVIEW_PERMISSIONS) <= rights
        assert (set(REQUEST_PERMISSIONS) <= rights) == (name in (PLATFORM_ADMIN, ACCESS_MANAGER))
        assert ("job.approve" in rights) == (name in (PLATFORM_ADMIN, APPROVAL_OPERATOR))
        for right in ("root.configure", "human.reset_password", "job.reapprove", "user.change_root",
                      "authorized_key.create", "authorized_key.update"):
            assert (right in rights) == (name == PLATFORM_ADMIN)
        if name in (APPROVAL_OPERATOR, READ_ONLY_AUDITOR):
            assert all(p.endswith(".read") or p == "job.approve" for p in rights)


def test_upgrade_matches_fresh_roles_and_preserves_custom(tmp_path: Path) -> None:
    file = tmp_path / "roles.db"
    config = migration_config(file)
    command.upgrade(config, "0016_onboarding_jobs")
    engine = create_engine(f"sqlite:///{file}")
    with engine.begin() as db:
        db.execute(text("INSERT INTO administrative_permissions (id,name,created_at) "
                        "VALUES ('old','human.manage',CURRENT_TIMESTAMP)"))
        for name in [*SYSTEM_ROLE_PERMISSIONS, "custom"]:
            db.execute(text("INSERT INTO administrative_roles (id,name,is_system_role,is_active,created_at,updated_at) "
                            "VALUES (:name,:name,:system,1,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)"),
                       {"name": name, "system": name != "custom"})
            db.execute(text("INSERT INTO administrative_role_permissions (id,role_id,permission_id,created_at) "
                            "VALUES (:name,:name,'old',CURRENT_TIMESTAMP)"), {"name": name})
    command.upgrade(config, "head")
    with engine.connect() as db:
        rows = set(db.execute(text("SELECT role_id, name FROM administrative_role_permissions rp "
                                   "JOIN administrative_permissions p ON rp.permission_id=p.id")))
        assert rows == {(role, perm) for role, grants in SYSTEM_ROLE_PERMISSIONS.items()
                        for perm in grants} | {("custom", "human.manage")}
    engine.dispose()


def test_published_permission_matrix_matches_runtime() -> None:
    document = (Path(__file__).resolve().parents[2] / "docs" / "permissions.md").read_text(encoding="utf-8")
    roles = (PLATFORM_ADMIN, ACCESS_MANAGER, APPROVAL_OPERATOR, READ_ONLY_AUDITOR)
    expected = {f"| `{perm}` | " + " | ".join(
        "Yes" if perm in SYSTEM_ROLE_PERMISSIONS[r] else "-" for r in roles
    ) + " |" for perm in SYSTEM_ROLE_PERMISSIONS[PLATFORM_ADMIN]}
    assert {line for line in document.splitlines() if line.startswith("| `")} == expected


def test_manager_cannot_change_identity_through_profile(factory: Factory) -> None:
    _, client, _, _ = setup_admin(factory)
    assign(factory, ACCESS_MANAGER)
    person = client.post(PEOPLE, json=dict(username="employee", password=TEMP)).json()["id"]
    path = PEOPLE + "/" + person
    for extra in ({"username": "other"}, {"password": TEMP}, {"enrollment_policy": "manual"}, {"is_active": False}):
        assert client.patch(path, json={"display_name": "Employee", **extra}).status_code == 422
    assert client.patch(path, json={"display_name": "  "}).status_code == 422
    assert client.get(PEOPLE).json()[0]["display_name"] is None
