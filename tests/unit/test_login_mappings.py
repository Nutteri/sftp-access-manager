from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.core.models import ActionKind, PlannedAction
from sftp_access_manager.linux import deprovision, host_accounts, login
from sftp_access_manager.runtime import login_guard, login_mappings as cli

ROOT = HostRoot("/srv/sftp/a")
ENTRY = "%" + ROOT.group + ":sftpm_u:s0"
ROW = "%" + ROOT.group + " sftpm_u s0 *"
PAM = "\n".join((*login.guard(ROOT), "session required pam_selinux.so close",
                 "session required pam_selinux.so open env_params"))


@pytest.fixture
def files(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    data = {
        "/etc/group": ROOT.group + ":x:2200:\nother:x:2222:alice",
        "/etc/passwd": "alice:x:1100:2200::/:/sbin/nologin",
        login.SEUSERS: ENTRY,
        login.PAM: PAM,
        login.BASE + "contexts/users/sftpm_u": login.TRANSITION,
    }
    monkeypatch.setattr(login, "manager_masked", Mock(return_value=True))
    monkeypatch.setattr(login, "require_login_enforcement", Mock())
    monkeypatch.setattr(login, "protected_path", Mock(return_value=None))
    monkeypatch.setattr(login, "protected_text", data.__getitem__)
    monkeypatch.setattr(cli, "protected_text", data.__getitem__)
    return data


@pytest.mark.parametrize("mapping", [
    "", ENTRY + "\n" + ENTRY, ENTRY + "\nalice:sftpm_u:s0",
    ENTRY + "\n%other:unconfined_u:s0", ENTRY.replace("s0", "s1"),
    ENTRY.replace("sftpm_u", "unconfined_u"),
])
def test_reject_ambiguous_mappings(files: dict[str, str], mapping: str) -> None:
    files[login.SEUSERS] = mapping
    with pytest.raises(ValueError):
        login.require_login(ROOT, "alice")


@pytest.mark.parametrize("stack", ["", "account sufficient pam_permit.so\n" + PAM, PAM + "\n" + PAM,
                                  PAM.replace("required", "optional"), PAM.replace(ROOT.path, "/srv/sftp/b")])
def test_stack(files: dict[str, str], stack: str) -> None:
    files[login.PAM] = stack
    with pytest.raises(ValueError):
        login.require_login(ROOT, "alice")


def test_local_group_and_service_override(files: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    login.require_login(ROOT, "alice")
    login.require_login(ROOT, "newuser", creating=True)
    with pytest.raises(ValueError):
        login.require_login(ROOT, "newuser")
    monkeypatch.setattr(login, "protected_path", Mock(return_value=True))
    with pytest.raises(ValueError, match="override"):
        login.require_login(ROOT, "alice")
    files["/etc/group"] = ROOT.group + ":x:2200:mallory"
    with pytest.raises(ValueError, match="dedicated"):
        login.require_login(ROOT, "alice")


def test_activation_blocked_before_mutation(files: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    files[login.SEUSERS] = ""
    executor = Mock()
    monkeypatch.setattr(host_accounts, "account", Mock(return_value=None))
    with pytest.raises(ValueError):
        host_accounts.provision_user(executor, ROOT, "newuser")
    monkeypatch.setattr(host_accounts, "account", Mock(return_value=SimpleNamespace(uid=1100)))
    with pytest.raises(ValueError):
        host_accounts.manage_key(executor, ROOT, "alice", target=None, keys=())
    monkeypatch.setattr(deprovision, "_check_identity", Mock(return_value=True))
    for stage in (ActionKind.ENABLE_USER, ActionKind.SET_USER_EXPIRY):
        with pytest.raises(ValueError):
            deprovision.apply_deprovision(PlannedAction(stage, "activate", {"uid": 1100, "username": "alice"}),
                                          executor, host_root=ROOT)
    executor.run.assert_not_called()


def test_pam_requires_effective_context(files: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(login_guard.sys, "argv", ["guard", ROOT.path])
    monkeypatch.setattr(login_guard, "pam_login_user", lambda: "alice")
    resolve = Mock()
    monkeypatch.setattr(login_guard, "verify_kernel_login", resolve)
    assert login_guard.main() == 0
    resolve.side_effect = PermissionError()
    assert login_guard.main() == 1


def test_receipt_and_digest(files: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    executor = Mock()
    owned: set[str] = set()
    monkeypatch.setattr(cli, "ownership", lambda: frozenset(owned))
    monkeypatch.setattr(cli, "group_id", Mock(return_value=2200))
    monkeypatch.setattr(cli, "verify_kernel_login", Mock())
    responses = {
        ("getenforce",): "Enforcing", ("semodule", "-l"): "sftpm_login",
        ("semodule", "-lfull", "-m"): "400 sftpm_login cil sha256:" + cli.LOGIN_SHA256,
        ("semanage", "permissive", "-l"): "",
        ("semanage", "login", "-l", "-n"): ROW,
        ("semanage", "login", "-l", "-n", "-C"): ROW,
    }
    monkeypatch.setattr(cli, "checked", lambda ex, args: responses[args])
    assert not cli.review(executor, (ROOT,), True).commands
    owned.add(ROOT.group)
    with pytest.raises(ValueError, match="populated"):
        cli.review(executor, (ROOT,), True)
    files["/etc/passwd"] = ""
    plan = cli.review(executor, (ROOT,), True)
    assert plan.commands == (("semanage", "login", "-N", "-d", "%" + ROOT.group),)
    files[login.PAM] += "\n# site change"
    with pytest.raises(ValueError, match="Stale"):
        cli.apply(executor, (ROOT,), True, plan.digest)
    files[login.SEUSERS] = ""
    responses["semanage", "login", "-l", "-n"] = ""
    with pytest.raises(ValueError, match="Owned"):
        cli.review(executor, (ROOT,), False)
    owned.clear()
    assert cli.review(executor, (ROOT,), False).commands == (
        ("semanage", "login", "-N", "-a", "-s", "sftpm_u", "-r", "s0", "%" + ROOT.group),
    )


def test_empty_root_staging(files: dict[str, str]) -> None:
    files["/etc/passwd"] = ""
    login.check_root_login(ROOT)
    files[login.SEUSERS] = ""
    with pytest.raises(ValueError):
        login.check_root_login(ROOT)
    files[login.PAM] = ""
    login.check_root_login(ROOT)
    files[login.SEUSERS] = ENTRY
    with pytest.raises(ValueError):
        login.check_root_login(ROOT)
