"""Operator-only SELinux inspection and fixed, nonrecursive host operations."""
from dataclasses import dataclass
import re

from sftp_access_manager.core.selinux_profile import MODULE, MODULE_SHA, PORT_TYPE, WEB, mappings
from sftp_access_manager.linux.executor import CommandExecutor, protected_digest, protected_path
from sftp_access_manager.linux.sshd import checked

MODULE_FILE = "/opt/sftp-manager/release/deploy/selinux/sftpm_api.cil"
COMMANDS = frozenset({"getenforce", "sestatus", "getsebool", "matchpathcon", "restorecon", "semanage", "semodule"})


@dataclass(frozen=True)
class Operation:
    name: str
    install: tuple[str, ...]
    remove: tuple[str, ...]
    paths: tuple[str, ...] = ()


@dataclass(frozen=True)
class Inventory:
    operations: tuple[Operation, ...]
    present: frozenset[str]
    evidence: tuple[str, ...]


def port_types(output: str) -> set[str]:
    result: set[str] = set()
    for line in output.splitlines():
        fields = line.split(maxsplit=2)
        if not fields or fields[1:2] != ["tcp"]:
            continue
        if len(fields) != 3:
            raise ValueError("Invalid SELinux port listing")
        for token in fields[2].split(","):
            limits = token.strip().split("-")
            if len(limits) > 2 or not all(v.isdecimal() for v in limits):
                raise ValueError("Invalid SELinux port interval")
            if int(limits[0]) <= 8000 <= int(limits[-1]):
                result.add(fields[0])
    return result


def _types(executor: CommandExecutor, paths: tuple[str, ...]) -> tuple[str, ...]:
    rows = checked(executor, ("matchpathcon", "-n", *paths)).splitlines()
    if len(rows) != len(paths) or any(len(row.split(":")) < 4 for row in rows):
        raise ValueError("Incomplete file context lookup")
    return tuple(row.split(":")[2] for row in rows)


def _exists(path: str) -> bool:
    try:
        return protected_path(path, directory=not path.endswith((".pem", ".html")), missing=True) is not None
    except FileNotFoundError:
        return False


def inspect(executor: CommandExecutor, roots: tuple[str, ...]) -> Inventory:
    if checked(executor, ("getenforce",)).strip() != "Enforcing":
        raise ValueError("SELinux must be enforcing")
    status = checked(executor, ("sestatus",))
    if not re.search(r"^Loaded policy name:\s+targeted\s*$", status, re.MULTILINE):
        raise ValueError("Expected the targeted SELinux policy")
    for boolean in ("httpd_can_network_connect", "httpd_can_network_relay"):
        if checked(executor, ("getsebool", boolean)).strip() != boolean + " --> off":
            raise ValueError("Review broad nginx policy before deployment: " + boolean)
    if protected_digest(MODULE_FILE) != MODULE_SHA:
        raise ValueError("Unexpected nginx policy package")
    modules = [line.split() for line in checked(executor, ("semodule", "-lfull", "-m")).splitlines()
               if line.split()[1:2] == [MODULE]]
    if modules and modules != [["400", MODULE, "cil", "sha256:" + MODULE_SHA]]:
        raise ValueError("Conflicting or disabled sftpm_api policy module")
    if modules and MODULE not in checked(executor, ("semodule", "-l")).split():
        raise ValueError("Disabled sftpm_api policy module")
    ports = checked(executor, ("semanage", "port", "-l", "-C", "-n"))
    owners = port_types(ports)
    if owners and (owners != {PORT_TYPE} or not modules):
        raise ValueError("Conflicting local policy for TCP 8000")
    for line in ports.splitlines():
        if line.split()[:1] == [PORT_TYPE] and line.split() != [PORT_TYPE, "tcp", "8000"]:
            raise ValueError("Dedicated API port type is shared")
    base = checked(executor, ("semanage", "port", "-l", "-n"))
    if (port_types(base) - {PORT_TYPE, "unreserved_port_t"} != {"soundd_port_t"}
            or not any(line.split()[:2] == ["soundd_port_t", "tcp"] and "8000" in line.replace(",", " ").split()[2:]
                       for line in base.splitlines())):
        raise ValueError("Review base policy for TCP 8000")
    ops = [
        Operation(MODULE, ("semodule", "-X", "400", "-i", MODULE_FILE),
                  ("semodule", "-X", "400", "-r", MODULE)),
        Operation("tcp/8000", ("semanage", "port", "-m", "-t", PORT_TYPE, "-p", "tcp", "8000"),
                  ("semanage", "port", "-d", "-p", "tcp", "8000")),
    ]
    present: set[str] = set()
    if modules:
        present.add(MODULE)
    if owners:
        present.add("tcp/8000")
    local = checked(executor, ("semanage", "fcontext", "-l", "-C", "-n"))
    rows = [line.split() for line in local.splitlines() if line.strip()]
    evidence = [MODULE_SHA, ports, local]
    for rule in mappings(roots, {row[0] for row in rows}):
        matching = [row for row in rows if row[0] == rule.expression]
        if matching and matching != [[rule.expression, "all", "files", "system_u:object_r:" + rule.label + ":s0"]]:
            raise ValueError("Conflicting local context: " + rule.expression)
        types = _types(executor, rule.probes)
        evidence.extend(types)
        if matching:
            if set(types) != {rule.label}:
                raise ValueError("Overridden context: " + rule.expression)
            present.add(rule.expression)
        else:
            for row in rows:
                if row[0].startswith("/") and any(re.fullmatch(row[0], p) for p in rule.probes):
                    raise ValueError("Review overlapping local policy: " + row[0])
        existing = tuple(path for path in rule.paths if _exists(path))
        for path in existing:
            checked(executor, ("matchpathcon", "-V", path))
        ops.append(Operation(rule.expression, ("semanage", "fcontext", "-a", "-t", rule.label, rule.expression),
                             ("semanage", "fcontext", "-d", rule.expression), existing))
    web = (WEB, WEB + "/index.html")
    if set(_types(executor, web)) != {"httpd_sys_content_t"}:
        raise ValueError("Unexpected nginx content policy")
    for path in web:
        if _exists(path):
            checked(executor, ("matchpathcon", "-V", path))
    return Inventory(tuple(ops), frozenset(present), tuple(evidence))


def restore_labels(executor: CommandExecutor, operation: Operation) -> None:
    for path in operation.paths:
        if not _exists(path):
            raise ValueError("Deployment path disappeared")
        checked(executor, ("restorecon", path))
        checked(executor, ("matchpathcon", "-V", path))
