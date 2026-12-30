"""Local group identity checks for the privileged host helper."""
from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.linux.executor import request_manager
from sftp_access_manager.linux.gid_reservations import available, reservations
from sftp_access_manager.core.validators import validate_linux_group_name
from sftp_access_manager.linux.executor import CommandExecutor, CommandFailedError
from sftp_access_manager.linux.sshd import checked


def lookup(executor: CommandExecutor, group: str) -> int | None:
    if not validate_linux_group_name(group).startswith("sftp_"):
        raise ValueError("Only reserved access groups can be retired")
    records: list[str | None] = []
    for command in (("getent", "group", group), ("getent", "-s", "files", "group", group)):
        try:
            records.append(checked(executor, command))
        except CommandFailedError as exc:
            if exc.result.returncode != 2 or exc.result.stdout or exc.result.dry_run:
                raise
            records.append(None)
    if records[0] != records[1]:
        raise ValueError("Local and effective group records disagree")
    if records[0] is None:
        return None
    fields = records[0].rstrip("\n").split(":")
    if len(fields) != 4 or fields[0] != group or fields[3] or not 1000 <= int(fields[2]) < 65534:
        raise ValueError("Expected an empty non-system local access group")
    return int(fields[2])


def retire_group(executor: CommandExecutor, group: str, expected_gid: int | None, *, root: HostRoot) -> None:
    """Never adopt an existing group. An absent group is safe on a reviewed retry."""
    gid = lookup(executor, group)
    groups = checked(executor, ("getent", "-s", "files", "group")).splitlines()
    if not groups or any(len(row.split(":")) != 4 for row in groups):
        raise ValueError("Incomplete local group inventory")
    matches = [row for row in groups if row.split(":")[0] == group or row.split(":")[2] == str(expected_gid)]
    owner = root.group + ":" + group
    if gid is None and not matches:
        if expected_gid is not None and (reservations().get(expected_gid) != owner
                                         or not available(executor, expected_gid)):
            raise ValueError("Missing or reassigned group reservation")
        return
    if gid is None or gid != expected_gid or len(matches) != 1:
        raise ValueError("Unverified ownership, changed or duplicate group ID")
    users = checked(executor, ("getent", "passwd")).splitlines()
    if not users or any(len(row.split(":")) != 7 or row.split(":")[3] == str(gid) for row in users):
        raise ValueError("Primary group dependency or incomplete account inventory")
    request_manager(root, group, gid, "reserve_gid")
    if reservations().get(gid) != owner or lookup(executor, group) != gid:
        raise ValueError("Group changed before retirement")
    checked(executor, ("groupdel", "--", group))
    if lookup(executor, group) is not None or not available(executor, gid):
        raise ValueError("Group still present after removal")
