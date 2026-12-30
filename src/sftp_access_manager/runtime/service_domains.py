"""Verify service domains without altering policy."""
import argparse
from time import sleep
from sftp_access_manager.core.service_domains import ROLES, check_inventory, context
from sftp_access_manager.linux.executor import (
    CommandExecutor, RealCommandExecutor, installation_environment, protected_digest, protected_text,
    service_process_context, verify_reaper_socket,
)
from sftp_access_manager.linux.sshd import checked
from sftp_access_manager.runtime.install_plan import DEPLOY, ETC
from sftp_access_manager.runtime.login_mappings import LOGIN_SHA256, verify_site
from sftp_access_manager.runtime.profiles import WorkerProfile
from sftp_access_manager.runtime.scheduler import Schedule
from sftp_access_manager.runtime.session_topology import COMMANDS as TOPOLOGY_COMMANDS, verify_topology

ACTIVE_SHA256 = "334c956398995531bd316cea7d7ec24f6c86069c0cde0300a0528ef4e118c8f4"
REAPER_SHA256 = "c778abe7aa268f52c4b8c2b7337273e7effedf845c0763dd32b1fb07b9007906"

SHA256 = "3f4fcf5bc86351ab1d036a9d3318d3ca907de9a4cece594cb99a3b3eda22bb4c"


def verify_unit(executor: CommandExecutor, role: str, profile: str = "inventory", *, instance: str = "") -> None:
    for attempt in range(12):
        if _sample(executor, role, profile, instance):
            return
        if attempt < 11:
            sleep(0.1)
    raise ValueError("Unstable service state for " + role)


def _sample(executor: CommandExecutor, role: str, profile: str, instance: str) -> bool:
    expected = context(role, profile)
    unit = "sftp-manager-" + role + instance + ".service"
    props = checked(executor, ("systemctl", "show", unit,
                              "-p", "User,SELinuxContext,NoNewPrivileges,Environment,Result,MainPID,ActiveState"))
    values = dict(line.split("=", 1) for line in props.splitlines() if "=" in line)
    if (values.get("User") != ("root" if role == "host" else "sftpm-" + role)
            or values.get("SELinuxContext") != expected or values.get("NoNewPrivileges") != "yes"
            or values.get("Result") != "success"
            or not {"SFTPM_DOMAIN_PROFILE=" + profile, "SYSTEMD_BYPASS_USERDB=1",
                    "SYSTEMD_NSS_DYNAMIC_BYPASS=1"} <= set(values.get("Environment", "").split())):
        raise ValueError("Unexpected systemd configuration for " + role)
    if role == "host" and profile == "active":
        bounds = checked(executor, ("systemctl", "show", unit, "-p", "CapabilityBoundingSet", "--value"))
        if not bounds.strip() or {"cap_kill", "cap_sys_ptrace"}.intersection(bounds.lower().split()):
            raise ValueError("Unexpected provisioning capabilities")
    pid = int(values["MainPID"])
    oneshot = role in {"scheduler", "host"}
    state = values.get("ActiveState")
    if pid:
        try:
            actual = service_process_context(pid)
        except (FileNotFoundError, ProcessLookupError):
            if oneshot:
                return False
            raise
        if actual != expected:
            # systemd can expose the forked child before it executes the confined image.
            if oneshot and state == "activating" and actual == "system_u:system_r:init_t:s0":
                return False
            raise ValueError("Unexpected running domain for " + role)
    elif oneshot and state in {"activating", "deactivating"}:
        return False
    elif not oneshot or state != "inactive":
        raise ValueError("Unexpected service state for " + role)
    if profile == "inventory":
        check_inventory(role, protected_text(ETC + "/" + role + "/profile.json"))
    return True


def verify(executor: CommandExecutor, profile: str = "inventory") -> None:
    if checked(executor, ("getenforce",)).strip() != "Enforcing":
        raise ValueError("Enforcing SELinux required")
    modules = {"sftpm_services": SHA256}
    if profile == "active":
        modules.update(sftpm_active=ACTIVE_SHA256, sftpm_login=LOGIN_SHA256, sftpm_reaper=REAPER_SHA256)
    rows = checked(executor, ("semodule", "-lfull", "-m")).splitlines()
    enabled = checked(executor, ("semodule", "-l")).split()
    for name, digest in modules.items():
        matches = [line.split() for line in rows if line.split()[1:2] == [name]]
        if (protected_digest(DEPLOY + "/selinux/" + name + ".cil") != digest
                or matches != [["400", name, "cil", "sha256:" + digest]] or name not in enabled):
            raise ValueError("Unexpected or disabled service policy " + name)
    installed = {row.split()[1] for row in rows if len(row.split()) >= 2}
    if "sftpm_session" in installed | set(enabled) or (
            profile == "inventory" and {"sftpm_active", "sftpm_reaper"}.intersection(enabled)):
        raise ValueError("Incompatible session policy")
    permissive = checked(executor, ("semanage", "permissive", "-l")).split()
    if profile == "active":
        verify_topology(executor)
        verify_site(executor)
        verify_reaper_socket()
        if checked(executor, ("systemctl", "is-active", "sftp-manager-reaper.socket")).strip() != "active":
            raise ValueError("Session reaper socket unavailable")
        if {"sftpm_sshd_check_t", "useradd_t", "groupadd_t",
                "sftpm_reaper_t", "sftpm_session_t"}.intersection(permissive):
            raise ValueError("Expected enforcing active policy")
        worker, host = (WorkerProfile.model_validate_json(protected_text(ETC + "/" + role + "/profile.json"))
                        for role in ("worker", "host"))
        schedule = Schedule.model_validate_json(protected_text(ETC + "/scheduler/profile.json"))
        if (not worker.managed_host or not worker.real_execution_enabled or worker != host
                or schedule.enforce_expiry != worker.enforce_expiry or schedule.managed_root != worker.managed_root):
            raise ValueError("Active service profiles must agree")
    for role in ROLES:
        if context(role, profile).split(":")[2] in permissive:
            raise ValueError("Permissive service domain")
        verify_unit(executor, role, profile)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--active", action="store_true")
    args = parser.parse_args()
    installation_environment()
    verify(RealCommandExecutor(enable_real_execution=True, host_environment=True,
                               allowed_commands=TOPOLOGY_COMMANDS | frozenset({"getenforce", "semodule", "semanage", "systemctl", "getent"})),
           "active" if args.active else "inventory")
    print("Service domains verified. Inactive oneshots checked by configuration only.")
