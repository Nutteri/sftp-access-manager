"""Reviewed commissioning, active execution and return to inventory."""
import argparse
from hashlib import sha256
import json
from pathlib import PurePosixPath

from sftp_access_manager.core.execution_policy import ExecutionCapability
from sftp_access_manager.core.host_layout import host_roots
from sftp_access_manager.core.service_domains import ROLES
from sftp_access_manager.linux.executor import (
    CommandExecutor, RealCommandExecutor, atomic_write_text_file, host_lock, installation_environment,
    check_new_reaper_socket, label_new_reaper_socket, protected_digest, protected_text,
    provision_directory, withdraw_deployment_file,
)
from sftp_access_manager.linux.login import SEUSERS, local_targets, verify_stack
from sftp_access_manager.linux.sshd import checked, validate
from sftp_access_manager.runtime import activation_files as files, activation_plan, login_mappings, user_managers
from sftp_access_manager.runtime.worker_readiness import verify_workers
from sftp_access_manager.runtime.install_plan import DEPLOY, ETC, Site
from sftp_access_manager.runtime.service_domains import (
    ACTIVE_SHA256, LOGIN_SHA256, REAPER_SHA256, SHA256, verify, verify_unit,
)
from sftp_access_manager.runtime.session_topology import COMMANDS as TOPOLOGY, verify_topology

COMMANDS = TOPOLOGY | {"getenforce", "semodule", "semanage", "getent", "restorecon",
                       "systemd-analyze", "/usr/sbin/sshd"}
MODULES = {"inventory": {"sftpm_services": SHA256}, "prepare": {"sftpm_login": LOGIN_SHA256},
           "activate": {"sftpm_reaper": REAPER_SHA256, "sftpm_active": ACTIVE_SHA256}}
SOCKET = "sftp-manager-reaper.socket"
FCONTEXT = r"/var/run/sftp-manager-reaper\.sock"
SCHEDULE = "sftp-manager-scheduler.timer"
SITE = ETC + "/site.json"
TIMER = "sftp-manager-host.timer"
QUALIFICATION = "sftp-manager-qualification.path"


def qualification(changes: tuple[files.Change, ...]) -> tuple[str, ...]:
    return (QUALIFICATION,) if any(c.path == files.SYSTEM + "qualification.path" for c in changes) else ()



def system(executor: CommandExecutor, *args: str) -> str:
    return checked(executor, ("systemctl", *args)).strip()


def module_path(name: str) -> str:
    return DEPLOY + "/selinux/" + name + ".cil"


def installed(executor: CommandExecutor, expected: dict[str, str]) -> list[str]:
    matches = []
    for line in checked(executor, ("semodule", "-lfull", "-m")).splitlines():
        row = line.split()
        if len(row) < 2:
            continue
        name = row[1]
        if name == "sftpm_session":
            raise ValueError("Retired policy installed")
        if name in expected:
            if row != ["400", name, "cil", "sha256:" + expected[name]] or name in matches:
                raise ValueError("Unexpected policy revision or priority " + name)
            matches.append(name)
    return matches


def socket_mapping(executor: CommandExecutor) -> bool:
    rows = checked(executor, ("semanage", "fcontext", "-l", "-C", "-n"))
    matches = [line.split() for line in rows.splitlines() if line.split()[:1] == [FCONTEXT]]
    if matches and (len(matches) != 1 or matches[0][1:-1] != ["socket"]
                    or matches[0][-1] != "system_u:object_r:sftpm_reaper_socket_t:s0"):
        raise ValueError("Conflicting reaper socket mapping")
    return bool(matches)


def units(changes: tuple[files.Change, ...]) -> tuple[str, ...]:
    return tuple(PurePosixPath(c.path).name for c in changes
                 if c.path.startswith(files.SYSTEM) and "@" in c.path and c.path != files.SYSTEM + files.TEMPLATE)


def persistent(names: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(name for name in names if name.endswith(".timer") or "-worker@" in name)


def verify_boundaries(executor: CommandExecutor, site: Site, changes: tuple[files.Change, ...]) -> None:
    roots = host_roots(list(site.roots))
    if len(roots) == 1:
        return
    contents = {item.path: item.after for item in changes}
    for root in roots:
        primary = root.path == site.worker_root
        if not primary and not units(changes):
            continue
        peers = {path for peer in roots if peer != root for path in (peer.path, peer.keys)}
        for role in ("worker", "host", "scheduler"):
            suffix = "" if primary else "@" + root.group
            stem = role + suffix + ".service"
            unit = "sftp-manager-" + stem
            config = contents[files.dropin(role) if primary else files.SYSTEM + stem]
            writable = {"/etc", root.keys} if role == "host" else set()
            if role == "worker" and "ReadWritePaths=" + root.path in config.splitlines():
                writable.add(root.path)
            hidden = system(executor, "show", unit, "-p", "InaccessiblePaths", "--value")
            writes = system(executor, "show", unit, "-p", "ReadWritePaths", "--value")
            if not peers <= set(hidden.split()) or set(writes.split()) != writable:
                raise ValueError("Unexpected filesystem boundary for " + unit)
            if role != "worker":
                timer = unit.removesuffix(".service") + ".timer"
                if system(executor, "show", timer, "-p", "Unit", "--value") != unit:
                    raise ValueError("Incorrect timer target " + timer)


def verify_instances(executor: CommandExecutor, names: tuple[str, ...]) -> None:
    for name in names:
        if name.endswith(".service"):
            role, group = name.removeprefix("sftp-manager-").removesuffix(".service").split("@")
            verify_unit(executor, role, "active", instance="@" + group)
        if name in persistent(names):
            if system(executor, "is-enabled", name) != "enabled" or system(executor, "is-active", name) != "active":
                raise ValueError("Inactive or non-persistent instance " + name)


def stop(executor: CommandExecutor, names: tuple[str, ...] = ()) -> None:
    timers = (TIMER, SCHEDULE, *(name for name in names if name.endswith(".timer")))
    running = [timer for timer in timers
               if system(executor, "show", timer, "-p", "ActiveState", "--value") == "active"]
    system(executor, "stop", *timers)
    for timer in timers:
        if system(executor, "show", timer.removesuffix(".timer") + ".service", "-p", "ActiveState", "--value") != "inactive":
            if running:
                system(executor, "start", *running)
            raise ValueError("Drain outstanding oneshots first")
    system(executor, "stop", "sftp-manager-worker.service", "sftp-manager-api.service",
           *(name for name in names if "-worker@" in name))


def start(executor: CommandExecutor) -> None:
    system(executor, "daemon-reload")
    system(executor, "start", "sftp-manager-api.service", "sftp-manager-worker.service")


def check_files(phase: str) -> None:
    _, changes, modules = files.read(phase)
    if modules != MODULES[phase] or any(files.current(c.path, c.mode) != c.after for c in changes):
        raise ValueError("Deployment receipt does not match release or host")


def undo(executor: CommandExecutor, phase: str, raw: str, site: Site) -> None:
    saved, changes, modules = files.read(phase)
    if saved != raw or set(modules) != set(MODULES[phase]):
        raise ValueError("Unexpected rollback record")
    for item in changes:
        if files.current(item.path, item.mode) not in (item.before, item.after):
            raise ValueError("Operator changes require manual review " + item.path)
    names = installed(executor, modules)
    if phase == "prepare":
        for root in host_roots(list(site.roots)):
            if local_targets(root)[1] or "%" + root.group + ":" in protected_text(SEUSERS):
                raise ValueError("Retire targets and withdraw mappings before removing login protection")
    else:
        existing = tuple(name for name in units(changes)
                         if files.current("/etc/systemd/system/" + name, 0o644) is not None)
        if existing:
            system(executor, "daemon-reload")
        stop(executor, existing)
        if persistent(existing):
            system(executor, "disable", *persistent(existing))
    if phase == "activate":
        if qualification(changes) and files.current(files.SYSTEM + "qualification.path", 0o644):
            system(executor, "disable", "--now", QUALIFICATION)
            system(executor, "stop", "sftp-manager-qualification.service")
        system(executor, "disable", TIMER)
        if files.current(files.SYSTEM + files.SOCKET, 0o644) is not None:
            system(executor, "daemon-reload")
            system(executor, "disable", "--now", SOCKET)
        if socket_mapping(executor):
            checked(executor, ("semanage", "fcontext", "-d", "-f", "s", FCONTEXT))
    files.publish(executor, changes, undo=True)
    if names:
        args = tuple(part for name in names for part in ("-r", name))
        checked(executor, ("semodule", "-X", "400", *args))
    if phase != "prepare":
        start(executor)
    if phase == "activate":
        verify(executor)
    if phase != "prepare":
        system(executor, "start", SCHEDULE)
    withdraw_deployment_file(files.receipt(phase), saved)


def commission(executor: CommandExecutor, phase: str, site: Site, raw: str,
               changes: tuple[files.Change, ...]) -> None:
    if phase != "prepare":
        stop(executor)
    try:
        atomic_write_text_file(files.receipt(phase), raw, mode=0o600)
        modules = MODULES[phase]
        args = tuple(part for name in modules for part in ("-i", module_path(name)))
        checked(executor, ("semodule", "-X", "400", *args))
        if set(installed(executor, modules)) != set(modules):
            raise ValueError("Policy readback failed")
        if phase == "inventory":
            for role in ROLES:
                provision_directory(str(PurePosixPath(files.dropin(role)).parent), 0, 0o755)
        if phase == "activate":
            checked(executor, ("semanage", "fcontext", "-a", "-f", "s", "-t",
                               "sftpm_reaper_socket_t", FCONTEXT))
        files.publish(executor, changes)
        check_files(phase)
        if phase == "prepare":
            validate(executor)
            for root in host_roots(list(site.roots)):
                verify_stack(root)
            return
        if phase == "activate":
            system(executor, "daemon-reload")
            checked(executor, ("systemd-analyze", "verify", files.SYSTEM + files.SOCKET,
                               files.SYSTEM + files.TEMPLATE,
                               *(item.path for item in changes if item.path.startswith(files.SYSTEM + "qualification.")),
                               *("/etc/systemd/system/" + name for name in units(changes))))
            verify_boundaries(executor, site, changes)
            system(executor, "enable", "--now", SOCKET, *qualification(changes))
            if qualification(changes) and system(executor, "is-active", QUALIFICATION) != "active":
                raise ValueError("Manager qualification unavailable")
            label_new_reaper_socket(executor)
            login_mappings.verify_site(executor)
        start(executor)
        verify(executor, "active" if phase == "activate" else "inventory")
        if phase == "activate":
            names = units(changes)
            system(executor, "enable", "--now", TIMER, *persistent(names))
            verify_instances(executor, names)
        verify_workers(executor, site, all_roots=bool(units(changes)))
        system(executor, "start", SCHEDULE)
    except Exception:
        if files.current(files.receipt(phase), 0o600) == raw:
            undo(executor, phase, raw, site)
        elif phase != "prepare":
            start(executor)
            system(executor, "start", SCHEDULE)
        raise


def upgrade(executor: CommandExecutor, digest: str | None) -> None:
    """Replace a pinned login module only while execution is in inventory mode."""
    if files.current(files.receipt("activate"), 0o600):
        raise ValueError("Roll back execution before changing login policy")
    verify(executor)
    raw, changes, previous = files.read("prepare")
    name = "sftpm_login"
    archive = ETC + "/previous/" + name + ".cil"
    if (set(previous) != {name} or protected_digest(archive) != previous[name]
            or protected_digest(module_path(name)) != LOGIN_SHA256
            or any(files.current(c.path, c.mode) != c.after for c in changes)):
        raise ValueError("Expected unchanged files and a matching archived policy")
    if installed(executor, previous) != [name] or previous[name] == LOGIN_SHA256:
        raise ValueError("Expected a different installed login policy")
    updated = files.snapshot("prepare", changes, MODULES["prepare"], protected_text(SITE))
    token = sha256((raw + updated).encode()).hexdigest()
    print("Login policy", previous[name], "to", LOGIN_SHA256, "digest", token)
    if digest is None:
        return
    if token != digest:
        raise ValueError("Stale upgrade plan")
    try:
        checked(executor, ("semodule", "-X", "400", "-i", module_path(name)))
        if installed(executor, MODULES["prepare"]) != [name]:
            raise RuntimeError("Login upgrade verification failed")
        atomic_write_text_file(files.receipt("prepare"), updated, mode=0o600)
        check_files("prepare")
    except Exception:
        if protected_digest(archive) != previous[name]:
            raise ValueError("Restore verified previous policy first") from None
        checked(executor, ("semodule", "-X", "400", "-i", archive))
        if installed(executor, previous) != [name]:
            raise RuntimeError("Previous policy recovery failed") from None
        atomic_write_text_file(files.receipt("prepare"), raw, mode=0o600)
        raise


def run(executor: CommandExecutor, phase: str, digest: str | None,
        capabilities: tuple[ExecutionCapability, ...] = (), expiry: bool = False, all_roots: bool = False,
        enforce_expiry: bool = False) -> None:
    site_text = protected_text(SITE)
    site = Site.model_validate_json(site_text)
    roots = host_roots(list(site.roots))
    if phase != "activate" and (capabilities or expiry or all_roots or enforce_expiry):
        raise ValueError("Select execution options only for activation")
    if phase == "upgrade":
        upgrade(executor, digest)
        return
    if phase == "verify":
        if digest is not None:
            raise ValueError("Verification is read-only")
        check_files("prepare")
        check_files("activate")
        verify(executor, "active")
        if not socket_mapping(executor):
            raise ValueError("Missing persistent socket label")
        for unit in (SOCKET, TIMER, SCHEDULE, *qualification(files.read("activate")[1])):
            if system(executor, "is-enabled", unit) != "enabled" or system(executor, "is-active", unit) != "active":
                raise ValueError("Inactive or non-persistent unit " + unit)
        deployed = files.read("activate")[1]
        verify_boundaries(executor, site, deployed)
        verify_instances(executor, units(deployed))
        verify_workers(executor, site, all_roots=bool(units(deployed)))
        print("Verified active deployment")
        return
    if phase == "managers":
        token, actions = user_managers.review(executor, roots)
        for action in actions:
            print(json.dumps(action))
        print("Manager digest", token)
        if digest is not None:
            user_managers.apply(executor, roots, digest)
            user_managers.require_qualified(executor, roots)
        return
    if phase in ("rollback", "withdraw"):
        target = "activate" if phase == "rollback" else "prepare"
        if target == "prepare" and files.current(files.receipt("activate"), 0o600):
            raise ValueError("Roll back execution first")
        saved, restore, _ = files.read(target)
        token = sha256((phase + saved).encode()).hexdigest()
        print("Restore", *(item.path for item in restore), "digest", token)
        if digest is not None:
            if token != digest:
                raise ValueError("Stale rollback plan")
            undo(executor, target, saved, site)
        return
    if checked(executor, ("getenforce",)).strip() != "Enforcing":
        raise ValueError("SELinux enforcing required")
    if files.current(files.receipt(phase), 0o600) is not None:
        raise ValueError("Existing phase receipt requires verification or recovery")
    if phase != "inventory":
        verify(executor)
    if installed(executor, MODULES[phase]):
        raise ValueError("Refusing to adopt installed policy")
    for name, expected in MODULES[phase].items():
        if protected_digest(module_path(name)) != expected:
            raise ValueError("Unexpected release policy " + name)
    if phase == "inventory":
        changes = activation_plan.inventory()
    elif phase == "prepare":
        validate(executor)
        changes = activation_plan.prepare(site)
    else:
        verify_topology(executor)
        check_files("prepare")
        login_mappings.verify_site(executor)
        check_new_reaper_socket()
        if socket_mapping(executor):
            raise ValueError("Refusing to adopt existing socket mapping")
        changes = activation_plan.active(site, capabilities, expiry, all_roots=all_roots,
                                         enforce_expiry=enforce_expiry)
        for name in units(changes):
            if system(executor, "show", name, "-p", "LoadState", "--value") != "not-found":
                raise ValueError("Refusing to adopt existing instance " + name)
    if phase != "prepare":
        if (system(executor, "is-enabled", SCHEDULE) != "enabled"
                or system(executor, "show", TIMER, "-p", "UnitFileState", "--value") != "disabled"
                or system(executor, "show", TIMER, "-p", "ActiveState", "--value") != "inactive"
                or system(executor, "is-active", SCHEDULE) != "active"):
            raise ValueError("Expected commissioning timer baseline")
    raw = files.snapshot(phase, changes, MODULES[phase], site_text)
    token = sha256(raw.encode()).hexdigest()
    print("Modules", *MODULES[phase], "files", *(item.path for item in changes))
    if phase == "activate":
        print("Worker roots", site.roots if all_roots else (site.worker_root,), "capabilities", *capabilities, "expiry", expiry, "enforce expiry", enforce_expiry)
    print("Deployment digest", token)
    if digest is not None:
        if token != digest:
            raise ValueError("Stale deployment plan")
        commission(executor, phase, site, raw, changes)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=(*MODULES, "upgrade", "managers", "verify", "rollback", "withdraw"))
    parser.add_argument("--apply", metavar="DIGEST")
    parser.add_argument("--capability", action="append", type=ExecutionCapability, default=[])
    parser.add_argument("--expiry", action="store_true")
    parser.add_argument("--all-roots", action="store_true")
    parser.add_argument("--enforce-expiry", action="store_true")
    args = parser.parse_args()
    installation_environment()
    executor = RealCommandExecutor(enable_real_execution=True, host_environment=True,
                                   allowed_commands=COMMANDS, timeout_seconds=240)
    with host_lock():
        run(executor, args.phase, args.apply, tuple(sorted(args.capability)), args.expiry, args.all_roots, args.enforce_expiry)


if __name__ == "__main__":
    main()
