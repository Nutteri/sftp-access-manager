"""Health evidence, drift preservation and selected-root authorization."""
from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta

from sftp_access_manager.core.health import Check, FRESH_FOR, compare, record, summarize
from sftp_access_manager.linux.executor import CommandResult
from tests.rbac.test_m71 import APPROVAL_OPERATOR, Factory, assign
from tests.unit.test_admin_management_api import factory
from tests.unit.test_people import setup_admin

URL = "/resource-health"


class Inventory:
    fail = False
    acl = "rwx"

    def run(self, args: Sequence[str]) -> CommandResult:
        path = "/sftp/a/docs"
        annotation = "\t#effective:r-x" if self.acl == "rwx" else ""
        output = {
            "stat": path+"\tdirectory\towner\tteam\t750\t100\n",
            "getfacl": f"# file: {path}\nuser::rwx\ngroup::---\ngroup:sftp_reader:{self.acl}{annotation}\nmask::r-x\nother::---\n",
            "getent": "sftp_reader:x:1234:outside_customer\n",
        }[args[0]]
        if self.fail:
            return CommandResult(tuple(args), 1, "", "sensitive diagnostic", False)
        return CommandResult(tuple(args), 0, output, "", False)


def test_age_and_prior_difference() -> None:
    at = datetime.now(UTC)
    check = Check("account", "1", "demo", "Finance", "Account", "passwd", ("present",), "v1")
    assert compare(check, None, at).coverage == "missing"
    first = record(check, None, ("absent",), at)
    for partial in (True, False):
        failed = record(check, first, None, at, partial=partial)
        row = compare(check, failed, at)
        report = summarize("/srv/test", [row], at)
        assert report.incomplete == report.differences == 1
        assert row.coverage == ("partial" if partial else "failed")
    fixed = record(check, first, ("present",), at)
    assert compare(check, fixed, at + FRESH_FOR).coverage == "stale"
    assert compare(check, fixed, at - timedelta(seconds=1)).coverage == "stale"
    assert compare(replace(check, version="v2"), fixed, at).coverage == "policy_changed"
    assert summarize("/srv/test", [compare(check, fixed, at)], at).status == "compliant"


def test_matrix(factory: Factory) -> None:
    owner, client, _, roots = setup_admin(factory)
    inventory = Inventory()
    client.app.state.inventory_executor = inventory
    assert owner.get(URL).status_code == 403
    assert client.get(URL).json()["status"] == "empty"
    role = client.post("/roles", json=dict(name="reader", linux_group="sftp_reader")).json()["id"]
    folder = client.post("/folders", json=dict(path="/sftp/a/docs", owner="sender", group="upload", mode=448)).json()["id"]
    assert client.get(URL).json()["status"] == "incomplete"
    result = client.post(URL+"/refresh")
    assert result.status_code == 200, result.text
    assert "outside_customer" not in result.text
    first = result.json()["checks"][0]
    assert first["property"] == "Access ACL" and first["difference"]
    assert first["evidence"]["observed"] == ["reader rwx (masked to r-x)"]
    inventory.fail = True
    failed = client.post(URL+"/refresh")
    assert "sensitive diagnostic" not in failed.text
    assert failed.json()["differences"] == 1
    assert client.get(URL).json()["checks"][0]["coverage"] == "failed"
    assert client.post("/permission-grants",json=dict(role_id=role,folder_id=folder,permission="read")).is_success
    inventory.fail = False
    inventory.acl = "r-x"
    result = client.post(URL+"/refresh").json()
    assert [r["property"] for r in result["checks"] if r["difference"]] == ["Default ACL"]
    client.headers["X-SFTP-Root"] = roots[1]
    assert client.get(URL).json()["checks"] == []
    client.headers["X-SFTP-Root"] = roots[0]
    assign(factory, APPROVAL_OPERATOR)
    assert client.get(URL).status_code == 403
    assert client.post(URL+"/refresh").status_code == 403


class AccountInventory:
    result = "missing"

    def run(self, args: Sequence[str]) -> CommandResult:
        if args[:2] == ("getent", "passwd"):
            output = "shared:x:2222:1234::/sftp/a/shared:/bin/false\n"
        elif args[:2] == ("getent", "group"):
            output = "sftp_reader:x:1234:\n"
        elif args[0] == "stat":
            if self.result in ("missing", "denied"):
                message = "No such file or directory" if self.result == "missing" else "Permission denied"
                return CommandResult(tuple(args), 1, "", "stat: file: " + message, False)
            output = args[-1]+"\tregular file\tshared\tteam\t600\t100\n"
        else:
            assert args[0] == "cat"
            output = "ssh-ed25519 AAAA sensitive-note\n"
            if self.result == "partial":
                output += "invalid secret-looking-line\n"
        return CommandResult(tuple(args), 0, output, "", False)


def test_personal_key_evidence(factory: Factory) -> None:
    from sftp_access_manager.database.models import InboundAuthorizedKey
    from tests.unit.test_admin_management_api import TEMP
    from tests.unit.test_people import PEOPLE
    _, client, _, _ = setup_admin(factory)
    inventory = AccountInventory()
    client.app.state.inventory_executor = inventory
    account = client.post("/users", json=dict(username="shared")).json()["id"]
    person = client.post(PEOPLE, json=dict(username="employee", password=TEMP)).json()["id"]
    grant = client.post(f"{PEOPLE}/{person}/entitlements", json=dict(target_id=account)).json()["id"]
    assert client.post("/roles", json=dict(name="reader", linux_group="sftp_reader")).is_success
    with factory.begin() as db:
        db.add(InboundAuthorizedKey(user_id=account, entitlement_id=grant,
                                    public_key="ssh-ed25519 AAAA", fingerprint="test"))
    for state, coverage, different in (("missing","fresh",True), ("denied","failed",True),
                                       ("partial","partial",True), ("present","fresh",False)):
        inventory.result = state
        response = client.post(URL+"/refresh")
        assert response.is_success
        assert all(value not in response.text for value in ("sensitive-note","secret-looking-line","ssh-ed25519"))
        rows = {r["property"]:r for r in response.json()["checks"]}
        assert rows["Roles"]["difference"] and rows["Assigned accounts"]["difference"]
        for prop in ("Authorized keys","Keys for shared"):
            assert rows[prop]["coverage"] == coverage, rows[prop]
            assert rows[prop]["difference"] == different
