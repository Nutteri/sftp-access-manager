"""Identity shared by the read-only probe and confined session helper."""
from sftp_access_manager.core.host_layout import HostRoot

CONTEXT = "sftpm_u:sftpm_r:sftpm_session_t:s0"


def verify_identity(context: str, fields: dict[str, str], gid: int) -> None:
    if context != CONTEXT or fields.get("Gid", "").split() != [str(gid)] * 4:
        raise ValueError("Unexpected session identity")
    for key in ("CapEff", "CapPrm", "CapAmb", "CapInh"):
        if fields.get(key) != "0000000000000000":
            raise ValueError("Expected complete capability drop")


def verify_mapping(root: HostRoot, username: str, mappings: str) -> None:
    group = "%" + root.group
    relevant = [line.strip() for line in mappings.splitlines()
                if line.strip().partition(":")[0] in {username, group}]
    if relevant != [group + ":sftpm_u:s0"]:
        raise ValueError("Expected one dedicated login group and no user override")
