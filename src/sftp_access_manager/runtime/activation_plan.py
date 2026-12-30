"""Build the active execution profile from the protected inventory installation."""
from sftp_access_manager.core.execution_policy import ExecutionCapability
from sftp_access_manager.core.host_layout import host_roots
from sftp_access_manager.core.service_domains import ROLES, check_inventory
from sftp_access_manager.linux.executor import protected_text
from sftp_access_manager.linux.login import PAM, TRANSITION, guard
from sftp_access_manager.runtime.activation_files import (
    Change, CONTEXT, SOCKET, SYSTEM, TEMPLATE, change, dropin,
)
from sftp_access_manager.runtime.install_plan import DEPLOY, ETC, Site
from sftp_access_manager.runtime.profiles import DatabaseProfile, WorkerProfile
from sftp_access_manager.runtime import root_instances as instances
from sftp_access_manager.runtime.scheduler import Schedule
from sftp_access_manager.worker.runtime_policy import WRITABLE_CAPABILITIES


def inventory() -> tuple[Change, ...]:
    return tuple(change(dropin(role), protected_text(DEPLOY + "/selinux/inventory/" + role + ".conf"))
                 for role in ROLES)


def prepare(site: Site) -> tuple[Change, ...]:
    transition = protected_text(DEPLOY + "/selinux/login/sftpm_u")
    if transition.strip() != TRANSITION:
        raise ValueError("Unexpected session transition")
    pam = protected_text(PAM)
    if "sftp_access_manager.runtime.login_guard" in pam or not pam.startswith("#%PAM-1.0\n"):
        raise ValueError("Review existing SSH PAM configuration")
    rules = "\n".join(line for root in host_roots(list(site.roots)) for line in guard(root))
    return (change(CONTEXT, transition), change(PAM, pam.replace("\n", "\n" + rules + "\n", 1), replace=True))


def active(site: Site, capabilities: tuple[ExecutionCapability, ...], expiry: bool, *,
           all_roots: bool = False, enforce_expiry: bool = False) -> tuple[Change, ...]:
    if not capabilities or len(set(capabilities)) != len(capabilities):
        raise ValueError("Select distinct execution capabilities explicitly")
    if enforce_expiry and not expiry:
        raise ValueError("Enable expiry processing first")
    if expiry and ExecutionCapability.AUTHORIZED_KEYS_REMOVE not in capabilities:
        raise ValueError("Expiry processing requires key removal")
    changes = [change(SYSTEM + unit, protected_text(DEPLOY + "/systemd/sftp-manager-" + unit))
               for unit in (SOCKET, TEMPLATE)]
    roots = host_roots(list(site.roots))
    primary = next(root for root in roots if root.path == site.worker_root)
    if set(capabilities).intersection({ExecutionCapability.USER_CREATE, ExecutionCapability.USER_DELETE,
                                       ExecutionCapability.AUTHORIZED_KEYS_SYNC, ExecutionCapability.GROUP_DELETE}):
        scoped = roots if all_roots else (primary,)
        # Match exactly one filename while watching its parent. Direct file watches
        # require init_t to read ssh_home_t request files under enforcing SELinux.
        watches = "".join("PathExistsGlob=" + root.keys + "/.manager-reques[t]\n" for root in scoped)
        path_unit = "[Path]\n" + watches + "\n[Install]\nWantedBy=multi-user.target\n"
        service = protected_text(DEPLOY + "/systemd/sftp-manager-qualification.service")
        service += "\nReadWritePaths=" + " ".join(root.keys for root in scoped) + "\n"
        service += "Environment=SFTPM_MANAGER_ROOTS=" + ",".join(root.group for root in scoped) + "\n"
        operations = [verb for verb, cap in (("create", ExecutionCapability.USER_CREATE),
                                              ("release", ExecutionCapability.USER_DELETE),
                                              ("reserve_gid", ExecutionCapability.GROUP_DELETE)) if cap in capabilities]
        service += "Environment=SFTPM_MANAGER_OPERATIONS=" + ",".join(["verify", *operations]) + "\n"
        changes.extend([change(SYSTEM + "qualification.service", service),
                        change(SYSTEM + "qualification.path", path_unit)])
    writable = bool(set(capabilities) & WRITABLE_CAPABILITIES)
    extra: list[Change] = []
    for role in ROLES:
        path = dropin(role)
        if protected_text(path) != protected_text(DEPLOY + "/selinux/inventory/" + role + ".conf"):
            raise ValueError("Unexpected inventory override")
        content = protected_text(DEPLOY + "/selinux/active/" + role + ".conf")
        if role in instances.SERVICES:
            content += instances.sandbox(role, primary, roots, writable)
        changes.append(change(path, content, replace=True))
    for role in ("worker", "host", "scheduler"):
        path = ETC + "/" + role + "/profile.json"
        raw = protected_text(path)
        check_inventory(role, raw)
        profile: WorkerProfile | Schedule
        if role == "scheduler":
            schedule = Schedule.model_validate_json(raw)
            profile = schedule.model_copy(update={"process_expiry": expiry, "enforce_expiry": enforce_expiry})
        else:
            worker = WorkerProfile.model_validate_json(raw)
            if not worker.managed_host:
                raise ValueError("Expected managed host profiles")
            profile = WorkerProfile.model_validate({**worker.model_dump(), "real_execution_enabled": True,
                                                     "capabilities": capabilities, "enforce_expiry": enforce_expiry})
        if profile.managed_root != site.worker_root or any(
                getattr(profile, key) != getattr(site, key) for key in DatabaseProfile.model_fields):
            raise ValueError("Unexpected root or database scope")
        changes.append(change(path, profile.model_dump_json(indent=2) + "\n", replace=True))
        for root in instances.secondary(site) if all_roots else ():
            scoped = profile.model_copy(update={"managed_root": root.path})
            extra.append(change(ETC + "/" + role + "/" + root.group + ".json", scoped.model_dump_json(indent=2) + "\n"))
            template = DEPLOY + "/systemd/sftp-manager-" + role
            unit = SYSTEM + role + "@" + root.group
            override = protected_text(DEPLOY + "/selinux/active/" + role + ".conf")
            override += instances.sandbox(role, root, roots, writable)
            extra.append(change(unit + ".service", instances.service(
                role, root, protected_text(template + ".service"), override)))
            if role != "worker":
                extra.append(change(unit + ".timer", protected_text(template + ".timer")))
    if changes[-3].after != changes[-2].after:
        raise ValueError("Worker and host profiles must agree")
    return tuple(changes + extra)
