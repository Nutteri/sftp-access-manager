"""POSIX directory access checks and read-only inventory boundaries."""

from collections.abc import Sequence

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from sftp_access_manager.core.filesystem_access import FilesystemVerification, matches
from sftp_access_manager.database.base import Base
from sftp_access_manager.database.models import Folder, PermissionGrant, Role, User
from sftp_access_manager.linux.access_inventory import DirectoryACL, Identity, parse_access_acl
from sftp_access_manager.linux.executor import CommandResult
from sftp_access_manager.linux.inventory import LinuxInventoryError


class DirectoryHost:
    def __init__(self) -> None:
        self.commands: list[tuple[str, ...]] = []
        self.parent_mode = 0o755
        self.mode = 0o770
        self.owner = 2000
        self.group = 900
        self.acl = "user::rwx\ngroup::---\ngroup:111:rwx\nmask::rwx\nother::---"
        self.symlink = False

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        self.commands.append(command)
        if command[:2] == ("getent", "passwd"):
            output = "alice:x:1001:101:Alice:/home/alice:/bin/false"
        elif command[:2] == ("getent", "initgroups"):
            output = "alice 101 111 112"
        elif command[:2] == ("getent", "group"):
            output = f"external:x:{args[-1]}:alice"
        elif command[0] == "stat":
            is_target = args[-1] == "/sftp/shared"
            mode = self.mode if is_target else self.parent_mode
            kind = 0o120000 if self.symlink and args[-1] == "/sftp" else 0o40000
            output = f"{kind | mode:x}:{self.owner if is_target else 0}:{self.group}:1:2:timestamp"
        elif command[0] == "getfacl":
            output = self.acl if args[-1] == "/sftp/shared" else (
                "user::rwx\ngroup::r-x\nother::r-x" if self.parent_mode == 0o755 else "user::rwx\ngroup::---\nother::---"
            )
        else:
            raise AssertionError(command)
        return CommandResult(command, 0, output, "", False)


def test_mask_precedence_and_zero_group_entry_suppress_other() -> None:
    acl = parse_access_acl(
        "user::rwx\nuser:321:rw-\ngroup::---\ngroup:111:rwx\nmask::r-x\nother::rwx\ndefault:group:111:rwx", 0o757,
    )
    folder = DirectoryACL("/sftp/shared", 123, 101, 0o757, acl)
    assert matches(folder, Identity(123, 101, frozenset({101, 111})))[0].bits == 7
    assert matches(folder, Identity(321, 101, frozenset({101, 111})))[0].bits == 4
    assert [m.bits for m in matches(folder, Identity(222, 101, frozenset({101, 111})))] == [0, 5]
    assert matches(folder, Identity(222, 101, frozenset({101})))[0].bits == 0
    assert matches(folder, Identity(222, 222, frozenset({222})))[0].source == "other"


@pytest.mark.parametrize("acl", [
    "user::rwx\ngroup::---", "user::rwx\ngroup::---\nother::---\ngroup:100:rwx",
    "user::rwx\ngroup::---\nother::---\nother::rwx", "user::rwx\ngroup::r-x\nother::---",
])
def test_incomplete_or_inconsistent_acl_is_rejected(acl: str) -> None:
    with pytest.raises(LinuxInventoryError):
        parse_access_acl(acl, 0o700)


@pytest.mark.parametrize("scenario,expected", [
    ("external", ["unexpected_access"] * 3),
    ("read", ["compliant", "compliant", "unexpected_access"]),
    ("blocked", ["missing_access"] * 3),
    ("split", ["compliant", "missing_access", "missing_access"]),
    ("symlink", ["indeterminate"] * 3),
    ("outside", ["indeterminate"] * 3),
    ("listing", ["compliant", "unexpected_access", "compliant"]),
    ("disabled", ["unexpected_access"] * 3),
])
def test_operations(scenario: str, expected: list[str]) -> None:
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    host = DirectoryHost()
    with Session(engine) as session:
        folder = Folder(path="/other/shared" if scenario == "outside" else "/sftp/shared",
                        owner="alice", group="upload", mode=0o750)
        role = Role(name="upload", linux_group="sftp_upload")
        user = User(username="alice", roles=[role], enabled=scenario != "disabled")
        session.add_all([folder, user])
        if scenario not in ("external", "listing"):
            session.add(PermissionGrant(role=role, folder=folder, permission="read" if scenario == "read" else "write"))
        session.commit()
        if scenario == "blocked":
            host.parent_mode = 0o700
        if scenario == "split":
            host.acl = "user::rwx\ngroup::---\ngroup:111:-w-\ngroup:112:--x\nmask::rwx\nother::---"
        if scenario == "symlink":
            host.symlink = True
        if scenario == "listing":
            host.mode = 0o704
            host.acl = "user::rwx\ngroup::---\nother::r--"
        report = FilesystemVerification(session, host, ("/sftp",)).verify(user, folder, actor="admin")
        assert [op.status for op in report.operations] == expected
        if scenario == "external":
            assert "supplementary, unmanaged" in report.operations[0].explanation
        if scenario == "blocked":
            assert "Traversal blocked" in report.operations[0].explanation
        if scenario == "symlink":
            assert not any(cmd[-1] == folder.path for cmd in host.commands)
        if scenario == "outside":
            assert not any(cmd[0] in ("stat", "getfacl") for cmd in host.commands)
