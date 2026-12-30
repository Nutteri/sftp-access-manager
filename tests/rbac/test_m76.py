"""Delegation through production authentication, root selection and ownership guards."""
from tests.rbac.test_m71 import Factory
from tests.rbac.test_m72 import TEAMS, create_team
from tests.unit.test_admin_management_api import PASSWORD, TEMP, activate, browser, factory, login
from tests.unit.test_people import ADMINS, PEOPLE, setup_admin


def test_delegation(factory: Factory) -> None:
    owner, admin, identifier, roots = setup_admin(factory)
    a, b = roots
    team = create_team(admin, identifier)
    assert owner.get("/auth/session").json()["teams"][a][team] == "Operations"
    grants = [dict(root_id=a, role="access_manager", team_ids=[team]),
              dict(root_id=b, role="read_only_auditor", team_ids=[])]
    payload = dict(username="limited", password=TEMP, root_ids=roots, assignments=grants)
    result = owner.post(ADMINS, json=payload)
    assert result.status_code == 201, result.text
    data = result.json()
    path = ADMINS + "/" + data["id"] + "/roots"
    client = browser(factory)
    assert not activate(client, "limited")["teams"]
    client.headers["X-SFTP-Root"] = a
    assert client.put(path, json={"root_ids": roots}).status_code == 403
    assert client.post(PEOPLE, json=dict(username="inside", password=TEMP)).status_code == 201
    client.headers["X-SFTP-Root"] = b
    assert client.post(PEOPLE, json=dict(username="outside", password=TEMP)).status_code == 403
    assert owner.put(path, json={"root_ids": roots}).status_code == 422
    update = dict(root_ids=roots, version=data["version"], assignments=grants)
    for invalid in [dict(team_ids=[team]), dict(role="unknown"), dict(root_id=a)]:
        assert owner.put(path, json=update | dict(assignments=[grants[0], grants[1] | invalid])).status_code == 422
    assert owner.put(path, json=update).is_success
    assert client.get("/auth/session").is_success
    assert admin.put(TEAMS, json=dict(name="Operations", previous=[identifier, data["id"]],
                                      members=[identifier])).is_success
    assert client.get("/auth/session").status_code == 401
    assert owner.put(path, json=update).status_code == 409
    login(client, "limited", PASSWORD)
    client.headers["X-SFTP-Root"] = a
    assert client.post(PEOPLE, json=dict(username="removed", password=TEMP)).status_code == 403
    version = next(p["version"] for p in owner.get(ADMINS).json() if p["id"] == data["id"])
    change = dict(root_ids=[a], version=version, assignments=[dict(root_id=a, role="approval_operator")])
    assert owner.put(path, json=change).is_success
    assert client.get("/auth/session").status_code == 401
    assert owner.put(path, json=change).status_code == 409
    assert login(client, "limited", PASSWORD)["assignments"][0]["role"] == "approval_operator"
    client.headers["X-SFTP-Root"] = b
    assert client.get(PEOPLE).status_code == 403


def test_custom_role_is_preserved(factory: Factory) -> None:
    from sqlalchemy import select
    from sftp_access_manager.database.models import AdministrativeRole, AdministrativeRoleAssignment

    owner, _, identifier, roots = setup_admin(factory)
    with factory.begin() as db:
        assignment = db.scalars(select(AdministrativeRoleAssignment).where(
            AdministrativeRoleAssignment.principal_id == identifier)).first()
        assert assignment
        assignment.role = AdministrativeRole(name="legacy")
    record = owner.get(ADMINS).json()[0]
    assert record["version"] is None
    path = ADMINS + "/" + identifier + "/roots"
    assert owner.put(path, json={"root_ids": roots}).status_code == 422
    with factory() as db:
        assert {a.role.name for a in db.scalars(select(AdministrativeRoleAssignment).where(
            AdministrativeRoleAssignment.is_active.is_(True)))} == {"legacy", "platform_admin"}
