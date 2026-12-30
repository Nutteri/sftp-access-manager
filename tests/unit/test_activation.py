from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from sftp_access_manager.core.execution_policy import ExecutionCapability as Cap
from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.linux import executor, login
from sftp_access_manager.runtime import activation as rollout
from sftp_access_manager.runtime import activation_files as files, activation_plan as plans
from sftp_access_manager.runtime import user_managers as managers
from sftp_access_manager.runtime.install_plan import Site, profiles

ROOT = HostRoot("/srv/sftp/a")
SITE = Site(database_host="localhost", database_admin="deployment", management_host="manager.test",
            portal_host="portal.test", roots=(ROOT.path,), worker_root=ROOT.path)


@pytest.fixture
def template(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    data = {path: artifact.content for path, artifact in profiles(SITE, ()).items()}

    def read(path: str) -> str:
        if path in data:
            return data[path]
        return "[Service]\n"

    def change(path: str, after: str, *, replace: bool = False) -> files.Change:
        return files.Change(path, read(path) if replace else None, after, 0o600 if path.endswith(".json") else 0o644)

    monkeypatch.setattr(plans, "protected_text", read)
    monkeypatch.setattr(plans, "change", change)
    return data


def test_active_scope(template: dict[str, str]) -> None:
    plan = plans.active(SITE, (Cap.AUTHORIZED_KEYS_REMOVE,), True)
    assert '"process_expiry": true' in plan[-1].after
    assert plan[-2].after == plan[-3].after
    assert "ReadWritePaths=" not in files.snapshot("activate", plan, {}, "site")
    acl = plans.active(SITE, (Cap.ACL_MODIFY_ACCESS,), False)
    assert "ReadWritePaths=/srv/sftp/a" in next(c.after for c in acl if c.path == files.dropin("worker"))
    template["/etc/sftp-manager/host/profile.json"] = template["/etc/sftp-manager/host/profile.json"].replace(
        ROOT.path, "/srv/sftp/b")
    with pytest.raises(ValueError):
        plans.active(SITE, (Cap.USER_CREATE,), False)


@pytest.mark.parametrize("caps", [(), (Cap.USER_CREATE,), (Cap.USER_CREATE, Cap.USER_CREATE)])
def test_no_implicit_expiry_or_capabilities(template: dict[str, str], caps: tuple[Cap, ...]) -> None:
    with pytest.raises(ValueError):
        plans.active(SITE, caps, True)


@pytest.mark.parametrize("load,state,pid,unit", [
    ("loaded", "active", "42", "static"), ("masked", "inactive", "0", "masked-runtime"),
    ("masked", "failed", "0", "masked"), ("masked", "inactive", "7", "masked"),
    ("masked", "inactive", "0", "masked"),
])
def test_manager_gate(monkeypatch: pytest.MonkeyPatch, load: str, state: str, pid: str, unit: str) -> None:
    monkeypatch.setattr(managers, "manager_masked", Mock(return_value=True))
    monkeypatch.setattr(managers, "protected_path", Mock(return_value=None))
    monkeypatch.setattr(managers, "checked", Mock(side_effect=[
        "alice:x:1100:1200::/:/sbin/nologin",
        f"LoadState={load}\nActiveState={state}\nMainPID={pid}\nUnitFileState={unit}",
    ]))
    if (load, state, pid, unit) == ("masked", "inactive", "0", "masked"):
        assert managers.verify_manager(Mock(), 1100, "alice")
    else:
        with pytest.raises(ValueError):
            managers.verify_manager(Mock(), 1100, "alice")


def test_no_mask_no_admission(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(login, "verify_stack", Mock())
    monkeypatch.setattr(login, "check_target", Mock())
    monkeypatch.setattr(login, "local_targets", Mock(return_value=(1200, ("alice",))))
    monkeypatch.setattr(login, "protected_text", Mock(return_value="alice:x:1100:1200::/:/sbin/nologin"))
    monkeypatch.setattr(login, "manager_masked", Mock(return_value=False))
    with pytest.raises(PermissionError):
        login.require_login(ROOT, "alice")


def test_stale_manager_plan_never_runs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(managers, "review", Mock(return_value=("new", [("mask", 1100, "alice")])))
    run = Mock()
    with pytest.raises(ValueError, match="Stale"):
        managers.apply(run, (ROOT,), "old")
    run.run.assert_not_called()


def test_refuse_operator_drift_before_overwrite(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(files, "current", Mock(return_value="new operator value"))
    write = Mock()
    monkeypatch.setattr(files, "atomic_write_text_file", write)
    with pytest.raises(ValueError, match="changed"):
        files.publish(Mock(), (files.Change(files.PAM, "before", "after", 0o644),), undo=True)
    write.assert_not_called()


def test_failed_commission_recovers_receipt(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rollout, "stop", Mock())
    monkeypatch.setattr(rollout, "atomic_write_text_file", Mock())
    monkeypatch.setattr(rollout, "checked", Mock(side_effect=RuntimeError("policy failed")))
    monkeypatch.setattr(files, "current", Mock(return_value="receipt"))
    rollback = Mock()
    monkeypatch.setattr(rollout, "undo", rollback)
    runner = Mock()
    with pytest.raises(RuntimeError, match="policy failed"):
        rollout.commission(runner, "activate", SITE, "receipt", ())
    rollback.assert_called_once_with(runner, "activate", "receipt", SITE)


def test_mask_is_exact(monkeypatch: pytest.MonkeyPatch) -> None:
    import stat
    monkeypatch.setattr(executor, "protected_path", Mock())
    with monkeypatch.context() as scoped:
        scoped.setattr(executor.os, "lstat", Mock(return_value=SimpleNamespace(
            st_mode=stat.S_IFLNK, st_uid=0, st_gid=0)))
        link = Mock(side_effect=["/dev/null", "/tmp/dev/null"])
        scoped.setattr(executor.os, "readlink", link)
        assert executor.manager_masked(1100)
        with pytest.raises(PermissionError):
            executor.manager_masked(1100)
        assert link.call_args_list == [call("/etc/systemd/system/user@1100.service")] * 2


@pytest.mark.parametrize("path", [
    "/etc/sftp-manager/host/database-password",
    "/etc/sftp-manager/api/portal-key",
    "/etc/systemd/system/sftp-manager-worker.service",
    "/etc/selinux/targeted/contexts/users/user_u",
    "/etc/systemd/system/../system/sftp-manager-reaper.socket",
    "/etc/pam.d/sshd",
])
def test_rollback_cannot_remove_other_files(path: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(executor, "protected_text", Mock(return_value="matches"))
    unlink = Mock()
    monkeypatch.setattr(executor.os, "unlink", unlink)
    with pytest.raises(PermissionError):
        executor.withdraw_deployment_file(path, "matches")
    unlink.assert_not_called()


def test_rollback_exact_file_and_content(monkeypatch: pytest.MonkeyPatch) -> None:
    path = files.SYSTEM + files.SOCKET
    monkeypatch.setattr(executor, "protected_text", Mock(return_value="verified"))
    monkeypatch.setattr(executor, "fsync_directory", Mock())
    unlink = Mock()
    monkeypatch.setattr(executor.os, "unlink", unlink)
    with pytest.raises(PermissionError):
        executor.withdraw_deployment_file(path, "changed")
    executor.withdraw_deployment_file(path, "verified")
    unlink.assert_called_once_with(path)


def test_timer_refusal_restores_original_state(monkeypatch: pytest.MonkeyPatch) -> None:
    service = Mock(side_effect=["inactive", "active", "", "activating", ""])
    monkeypatch.setattr(rollout, "system", service)
    runner = Mock()
    with pytest.raises(ValueError, match="Drain"):
        rollout.stop(runner)
    service.assert_called_with(runner, "start", rollout.SCHEDULE)


def test_manager_qualification_required_before_publication(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rollout, "protected_text", Mock(return_value=SITE.model_dump_json()))
    monkeypatch.setattr(files, "current", Mock(return_value=None))
    monkeypatch.setattr(rollout, "checked", Mock(return_value="Enforcing"))
    monkeypatch.setattr(rollout, "verify", Mock())
    monkeypatch.setattr(rollout, "installed", Mock(return_value=[]))
    monkeypatch.setattr(rollout, "protected_digest", Mock(side_effect=rollout.MODULES["activate"].values()))
    monkeypatch.setattr(rollout, "verify_topology", Mock())
    monkeypatch.setattr(rollout, "check_files", Mock())
    monkeypatch.setattr(rollout.login_mappings, "protected_text", Mock(return_value=SITE.model_dump_json()))
    monkeypatch.setattr(managers, "review", Mock(return_value=("digest", [("mask", 1100, "alice")])))
    commission = Mock()
    monkeypatch.setattr(rollout, "commission", commission)
    with pytest.raises(ValueError, match="manager"):
        rollout.run(Mock(), "activate", "any", (Cap.USER_CREATE,))
    commission.assert_not_called()


def test_upgrade_rejects_wrong_archive(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(files, "current", Mock(return_value=None))
    monkeypatch.setattr(files, "read", Mock(return_value=("old", (), {"sftpm_login": "old-hash"})))
    monkeypatch.setattr(rollout, "verify", Mock())
    monkeypatch.setattr(rollout, "protected_digest", Mock(return_value="different"))
    runner = Mock()
    with pytest.raises(ValueError, match="archive"):
        rollout.upgrade(runner, "token")
    runner.run.assert_not_called()


def test_multi_root_activation(template: dict[str, str]) -> None:
    other = HostRoot("/srv/sftp/b")
    site = SITE.model_copy(update={"roots": (other.path, ROOT.path)})
    for role in ("worker", "host", "scheduler"):
        template[plans.DEPLOY + "/systemd/sftp-manager-" + role + ".service"] = (
            "[Service]\nLoadCredential=profile.json:/etc/sftp-manager/" + role + "/profile.json\n")
    caps = (Cap.ACL_MODIFY_ACCESS,)
    assert not rollout.units(plans.active(site, caps, False))
    changes = plans.active(site, caps, False, all_roots=True)
    names = rollout.units(changes)
    assert len(names) == 5 and len(rollout.persistent(names)) == 3
    assert all("@" + other.group in name for name in names)
    data = {c.path: c.after for c in changes}
    assert "InaccessiblePaths=" + other.path + " " + other.keys in data[files.dropin("worker")]
    for role in ("host", "worker", "scheduler"):
        unit = data[files.SYSTEM + role + "@" + other.group + ".service"]
        path = "/etc/sftp-manager/" + role + "/" + other.group + ".json"
        assert path in unit and other.path in data[path] and ROOT.path not in data[path]
        assert "InaccessiblePaths=" + ROOT.path + " " + ROOT.keys in unit
        if role == "worker":
            assert "ReadWritePaths=" + other.path in unit
        if role == "host":
            assert "ReadWritePaths=/etc " + other.keys in unit
    files.snapshot("activate", changes, {}, site.model_dump_json())
    with pytest.raises(ValueError):
        files.snapshot("activate", changes[:-1], {}, site.model_dump_json())
    with pytest.raises(ValueError):
        files.snapshot("activate", changes, {}, SITE.model_dump_json())


def test_instance_mount_identity() -> None:
    path = "/run/credentials/sftp-manager-worker@" + ROOT.group + ".service"
    assert executor.credential_instance("worker", path, "active") == ROOT.group
    for role, directory, domain in (("worker", path, "inventory"), ("host", path, "active"),
                                    ("api", path.replace("worker", "api"), "active"),
                                    ("worker", path.replace(ROOT.group, "../a"), "active")):
        with pytest.raises(RuntimeError):
            executor.credential_instance(role, directory, domain)


def test_duplicate_customer_gid(monkeypatch: pytest.MonkeyPatch) -> None:
    groups = ROOT.group + ":x:1200:\nother:x:1200:\n"
    monkeypatch.setattr(login, "protected_text", Mock(return_value=groups))
    with pytest.raises(ValueError, match="dedicated"):
        login.local_targets(ROOT)


def test_missing_peer_mount_blocks_activation(monkeypatch: pytest.MonkeyPatch, template: dict[str, str]) -> None:
    site = SITE.model_copy(update={"roots": (ROOT.path, "/srv/sftp/b")})
    changes = plans.active(site, (Cap.AUTHORIZED_KEYS_REMOVE,), False)
    monkeypatch.setattr(rollout, "system", Mock(return_value=""))
    with pytest.raises(ValueError, match="filesystem boundary"):
        rollout.verify_boundaries(Mock(), site, changes)


def test_automatic_expiry_activation(template: dict[str, str]) -> None:
    caps = (Cap.AUTHORIZED_KEYS_REMOVE, Cap.ACL_REMOVE_ACCESS, Cap.ACL_REMOVE_DEFAULT)
    with pytest.raises(ValueError):
        plans.active(SITE, caps, False, enforce_expiry=True)
    with pytest.raises(ValueError):
        plans.active(SITE, caps[:1], True, enforce_expiry=True)
    for enabled in (False, True):
        plan = plans.active(SITE, caps, True, enforce_expiry=enabled)
        for item in plan[-3:]:
            assert '"enforce_expiry": ' + str(enabled).lower() in item.after


@pytest.mark.parametrize("gid", [991, 992, 1200, 0, 65534])
def test_installer_primary_group_range(gid: int, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(login, "protected_text", Mock(side_effect=[f"{ROOT.group}:x:{gid}:", ""]))
    if gid in {0, 65534}:
        with pytest.raises(ValueError):
            login.local_targets(ROOT)
    else:
        assert login.local_targets(ROOT) == (gid, ())


def test_qualification_units_are_scoped(template: dict[str, str]) -> None:
    plan = plans.active(SITE, (Cap.USER_CREATE,), False)
    units = {item.path: item.after for item in plan}
    assert rollout.qualification(plan) == ("sftp-manager-qualification.path",)
    assert "PathExistsGlob=" + ROOT.keys + "/.manager-reques[t]" in units[files.SYSTEM + "qualification.path"]
    service = units[files.SYSTEM + "qualification.service"]
    assert "SFTPM_MANAGER_OPERATIONS=verify,create\n" in service
    assert "SFTPM_MANAGER_ROOTS=" + ROOT.group in service
    assert files.snapshot("activate", plan, {}, SITE.model_dump_json())
    assert not rollout.qualification(plans.active(SITE, (Cap.GROUP_CREATE,), False))
