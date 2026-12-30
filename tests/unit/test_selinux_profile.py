from collections.abc import Sequence
from hashlib import sha256
from pathlib import Path
import re
from unittest.mock import Mock

import pytest

from sftp_access_manager.core.selinux_profile import MODULE_SHA, PORT_TYPE, mappings
from sftp_access_manager.linux import selinux_profile as policy
from sftp_access_manager.linux.executor import CommandResult
from sftp_access_manager.runtime import selinux

ROOTS = ("/srv/sftp/customer-a", "/srv/sftp/customer-b")


class Machine:
    def __init__(self) -> None:
        self.module = ""
        self.port = ""
        self.contexts: dict[str, str] = {}
        self.writes: list[tuple[str, ...]] = []
        self.mode = "Enforcing"
        self.broad = False

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        if args[0] == "getenforce":
            output = self.mode
        elif args[0] == "sestatus":
            output = "Loaded policy name: targeted"
        elif args[0] == "getsebool":
            output = args[1] + (" --> on" if self.broad else " --> off")
        elif command == ("semodule", "-lfull", "-m"):
            output = "400 sftpm_api cil sha256:" + self.module if self.module else ""
        elif command == ("semodule", "-l"):
            output = "sftpm_api" if self.module else ""
        elif command == ("semanage", "port", "-l", "-C", "-n"):
            output = self.port
        elif command == ("semanage", "port", "-l", "-n"):
            output = "soundd_port_t tcp 8000, 9433\nunreserved_port_t tcp 1024-32767"
        elif command == ("semanage", "fcontext", "-l", "-C", "-n"):
            output = "\n".join(f"{p} all files system_u:object_r:{t}:s0" for p, t in self.contexts.items())
        elif args[:2] == ("matchpathcon", "-n"):
            output = "\n".join("system_u:object_r:" + self.label(path) + ":s0" for path in args[2:])
        else:
            self.writes.append(command)
            if args[0] == "semodule":
                self.module = MODULE_SHA if "-i" in args else ""
            elif args[:2] == ("semanage", "port"):
                assert self.module
                self.port = "" if "-d" in args else PORT_TYPE + " tcp 8000"
            elif args[:2] == ("semanage", "fcontext"):
                if "-d" in args:
                    del self.contexts[args[-1]]
                else:
                    self.contexts[args[-1]] = args[-2]
            else:
                raise AssertionError(command)
            output = ""
        return CommandResult(command, 0, output, "", False)

    def label(self, path: str) -> str:
        if path.startswith("/var/www/"):
            return "httpd_sys_content_t"
        return next((t for p, t in self.contexts.items() if re.fullmatch(p, path)), "var_t")

    def review(self, rollback: bool = False) -> selinux.Plan:
        return selinux.plan(policy.inspect(self, ROOTS), ROOTS, selinux.ownership(), rollback)


@pytest.fixture
def machine(monkeypatch: pytest.MonkeyPatch) -> Machine:
    receipt: list[str] = []

    def write(path: str, data: str, *, mode: int) -> None:
        assert path == selinux.RECORD and mode == 0o600
        receipt.append(data)

    monkeypatch.setattr(policy, "protected_digest", Mock(return_value=MODULE_SHA))
    monkeypatch.setattr(policy, "_exists", Mock(return_value=False))
    monkeypatch.setattr(selinux, "protected_path", lambda path, **kw: Mock(st_gid=0, st_mode=0o600)
                        if path == selinux.RECORD and receipt else None)
    monkeypatch.setattr(selinux, "protected_text", lambda path: receipt[-1])
    monkeypatch.setattr(selinux, "atomic_write_text_file", write)
    return Machine()


def test_module_package_and_root_guard() -> None:
    assert sha256(Path("deploy/selinux/sftpm_api.cil").read_bytes()).hexdigest() == MODULE_SHA
    with pytest.raises(ValueError):
        mappings(("/srv/a", "/srv/a/sub"), set())
    assert "/srv" not in {r.expression for r in mappings(("/srv/a",), set())}


def test_apply_repeat_and_reverse_only_owned_rules(machine: Machine) -> None:
    machine.contexts["/srv/sftp"] = "home_root_t"
    initial = machine.review()
    with pytest.raises(ValueError, match="Stale"):
        selinux.apply(machine, ROOTS, initial.digest, True)
    assert not machine.writes
    selinux.apply(machine, ROOTS, initial.digest, False)
    selinux.verify(machine, ROOTS)
    assert machine.label(ROOTS[0] + "/one/file") == "user_home_t"
    assert machine.label(ROOTS[0] + "-other") == "var_t"
    assert not machine.review().changes
    assert machine.writes == [op.install for op in initial.changes]
    selinux.apply(machine, ROOTS, machine.review(True).digest, True)
    assert machine.writes[-2][1:3] == ("port", "-d")
    assert machine.writes[-1] == ("semodule", "-X", "400", "-r", "sftpm_api")
    assert machine.contexts == {"/srv/sftp": "home_root_t"}
    assert not selinux.ownership()


def test_preserve_manual_grouped_site(machine: Machine) -> None:
    machine.module = MODULE_SHA
    machine.port = PORT_TYPE + " tcp 8000"
    group = "/srv/sftp/customer-(a|b)"
    machine.contexts = {m.expression: m.label for m in mappings(ROOTS, {group, group + "/.+"})}
    selinux.verify(machine, ROOTS)
    assert not machine.review(True).changes
    assert not machine.writes


@pytest.mark.parametrize("conflict", ["module", "port", "context", "overlap", "mode", "boolean"])
def test_conflict_blocks_every_write(machine: Machine, conflict: str) -> None:
    digest = machine.review().digest
    if conflict == "module":
        machine.module = "unknown"
    elif conflict == "port":
        machine.port = "other_port_t tcp 7999-8001"
    elif conflict == "context":
        machine.contexts[ROOTS[0]] = "etc_t"
    elif conflict == "overlap":
        machine.contexts["/srv/sftp/.*"] = "etc_t"
    elif conflict == "mode":
        machine.mode = "Permissive"
    else:
        machine.broad = True
    with pytest.raises(ValueError):
        selinux.apply(machine, ROOTS, digest, False)
    assert not machine.writes


def test_site_changes_invalidate_plan(machine: Machine) -> None:
    digest = machine.review().digest
    machine.contexts["/srv/unrelated"] = "var_t"
    with pytest.raises(ValueError, match="Stale"):
        selinux.apply(machine, ROOTS, digest, False)
    assert not machine.writes
