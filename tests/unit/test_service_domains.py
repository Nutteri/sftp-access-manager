from hashlib import sha256
from pathlib import Path
from unittest.mock import Mock

import pytest

from sftp_access_manager.core.service_domains import ROLES, check_domain, check_inventory, context
from sftp_access_manager.runtime import service_domains as domains


def test_packaged_module() -> None:
    policy = Path("deploy/selinux/sftpm_services.cil").read_bytes()
    assert sha256(policy).hexdigest() == domains.SHA256
    assert b"unconfined" not in policy and b"typepermissive" not in policy
    assert b"typetransition" not in policy


@pytest.mark.parametrize("role", ROLES)
def test_bound_role(role: str) -> None:
    lines = Path(f"deploy/selinux/inventory/{role}.conf").read_text().splitlines()
    assert "SELinuxContext=" + context(role) in lines
    assert "Environment=SFTPM_DOMAIN_PROFILE=inventory" in lines
    check_domain(role, "inventory", context(role), "1")
    check_inventory(role, "{}")
    with pytest.raises(PermissionError):
        check_domain(role, "inventory", context(role), "0")
    with pytest.raises(PermissionError):
        check_domain(role, "inventory", "system_u:system_r:unconfined_service_t:s0", "1")


@pytest.mark.parametrize("key", ["real_execution_enabled", "process_expiry", "queue_repairs"])
def test_mutations_blocked(key: str) -> None:
    with pytest.raises(PermissionError):
        check_inventory("host", '{"' + key + '":true}')


def test_running_domain_required(monkeypatch: pytest.MonkeyPatch) -> None:
    props = ("User=sftpm-worker\nNoNewPrivileges=yes\nMainPID=23\nResult=success\n"
             "Environment=SFTPM_DOMAIN_PROFILE=inventory SYSTEMD_BYPASS_USERDB=1 SYSTEMD_NSS_DYNAMIC_BYPASS=1\n"
             "SELinuxContext=" + context("worker"))
    monkeypatch.setattr(domains, "checked", Mock(return_value=props))
    monkeypatch.setattr(domains, "protected_text", Mock(return_value="{}"))
    monkeypatch.setattr(domains, "service_process_context", Mock(return_value=context("worker")))
    domains.verify_unit(Mock(), "worker")
    monkeypatch.setattr(domains, "service_process_context", Mock(return_value=context("api")))
    with pytest.raises(ValueError):
        domains.verify_unit(Mock(), "worker")


@pytest.mark.parametrize("role", ROLES)
def test_active_profile(role: str) -> None:
    policy = Path("deploy/selinux/sftpm_active.cil").read_bytes()
    assert sha256(policy).hexdigest() == domains.ACTIVE_SHA256
    assert b"security_t (file (write" not in policy
    assert b"typepermissive" not in policy
    config = Path(f"deploy/selinux/active/{role}.conf").read_text().splitlines()
    assert "SELinuxContext=" + context(role, "active") in config
    assert "Environment=SFTPM_DOMAIN_PROFILE=active" in config
    check_domain(role, "active", context(role, "active"), "1")
    if role in {"host", "worker"}:
        with pytest.raises(PermissionError):
            check_domain(role, "inventory", context(role, "active"), "1")


def test_session_audit_socket_is_relay_only() -> None:
    policy = Path("deploy/selinux/sftpm_login.cil").read_bytes()
    assert sha256(policy).hexdigest() == domains.LOGIN_SHA256
    assert [line for line in policy.splitlines() if b"audit" in line] == [
        b"(allow sftpm_session_t self (netlink_audit_socket (create read write nlmsg_relay)))"]
    assert b"dontaudit" not in policy


def test_active_label_check(monkeypatch: pytest.MonkeyPatch) -> None:
    from sftp_access_manager.linux import runtime_labels

    monkeypatch.setenv("SFTPM_DOMAIN_PROFILE", "active")
    read = Mock(return_value="system_u:object_r:ssh_home_t:s0")
    monkeypatch.setattr(runtime_labels, "checked", read)
    actual = Mock(return_value="unconfined_u:object_r:ssh_home_t:s0")
    monkeypatch.setattr(runtime_labels, "actual_label", actual)
    runtime_labels.verify_label(Mock(), "/keys", "ssh_home_t")
    assert read.call_args.args[1] == ("matchpathcon", "-n", "/keys")
    for wrong in ("system_u:object_r:var_t:s0", "system_u:object_r:ssh_home_t:s0:c1"):
        actual.return_value = wrong
        with pytest.raises(ValueError):
            runtime_labels.verify_label(Mock(), "/keys", "ssh_home_t")


def test_active_verifier_requires_both_policy_modules(monkeypatch: pytest.MonkeyPatch) -> None:
    policies = {name: sha256(Path(f"deploy/selinux/{name}.cil").read_bytes()).hexdigest()
                for name in ("sftpm_services", "sftpm_active", "sftpm_login", "sftpm_reaper")}
    assert policies["sftpm_reaper"] == domains.REAPER_SHA256
    monkeypatch.setattr(domains, "verify_topology", Mock())
    monkeypatch.setattr(domains, "verify_site", Mock())
    monkeypatch.setattr(domains, "verify_reaper_socket", Mock())
    enabled = set(policies)

    def output(executor: object, command: tuple[str, ...]) -> str:
        return {("systemctl", "is-active", "sftp-manager-reaper.socket"): "active",
                ("getenforce",): "Enforcing", ("semodule", "-l"): "\n".join(enabled),
                ("semodule", "-lfull", "-m"): "\n".join(
                    f"400 {name} cil sha256:{digest}" for name, digest in policies.items()),
                ("semanage", "permissive", "-l"): ""}[command]

    monkeypatch.setattr(domains, "checked", output)
    monkeypatch.setattr(domains, "protected_digest", lambda path: policies[Path(path).stem])
    profile = '{"database_host":"localhost","managed_root":"/srv/sftp/a"'
    worker = profile + ',"managed_host":true,"real_execution_enabled":true,"capabilities":["group_create"]}'
    monkeypatch.setattr(domains, "protected_text", lambda p: profile + "}" if "scheduler" in p else worker)
    units = Mock()
    monkeypatch.setattr(domains, "verify_unit", units)
    domains.verify(Mock(), "active")
    assert units.call_count == 4
    with pytest.raises(ValueError):
        domains.verify(Mock(), "inventory")
    policies["sftpm_session"] = "retired"
    with pytest.raises(ValueError, match="Incompatible"):
        domains.verify(Mock(), "active")
    del policies["sftpm_session"]
    enabled.remove("sftpm_reaper")
    with pytest.raises(ValueError):
        domains.verify(Mock(), "active")


@pytest.mark.parametrize("bounds", ["cap_chown cap_kill", "cap_sys_ptrace", "", "cap_chown cap_setgid"])
def test_host_process_capabilities(monkeypatch: pytest.MonkeyPatch, bounds: str) -> None:
    props = "\n".join((
        "User=root", "SELinuxContext=" + context("host", "active"), "NoNewPrivileges=yes",
        "Environment=SFTPM_DOMAIN_PROFILE=active SYSTEMD_BYPASS_USERDB=1 SYSTEMD_NSS_DYNAMIC_BYPASS=1",
        "Result=success", "MainPID=0", "ActiveState=inactive",
    ))
    monkeypatch.setattr(domains, "checked", Mock(side_effect=[props, bounds]))
    if bounds == "cap_chown cap_setgid":
        domains.verify_unit(Mock(), "host", "active")
    else:
        with pytest.raises(ValueError, match="capabilities"):
            domains.verify_unit(Mock(), "host", "active")
