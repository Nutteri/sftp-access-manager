"""Worker-only mapping of reviewed actions to command names."""
from collections.abc import Sequence

from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.linux.runtime_labels import verify_data

from sftp_access_manager.core.execution_policy import ACTION_CAPABILITIES, ExecutionCapability as Cap
from sftp_access_manager.linux.executor import (
    AUTHORIZED_KEYS_SYNC_COMMAND_ALLOWLIST,
    READ_ONLY_COMMAND_ALLOWLIST,
    CommandResult,
    RealCommandExecutor,
    validate_authorized_keys_cat_command,
)

COMMANDS: dict[Cap, frozenset[str]] = {
    Cap.FILESYSTEM_CREATE_DIRECTORY: frozenset({"mkdir"}),
    Cap.FOLDER_RETIRE: frozenset(),
    Cap.GROUP_DELETE: frozenset({"groupdel"}),
    Cap.GROUP_CREATE: frozenset({"groupadd"}),
    Cap.GROUP_MEMBERSHIP_MODIFY: frozenset({"id", "usermod"}),
    Cap.GROUP_MEMBERSHIP_REMOVE: frozenset({"id", "gpasswd"}),
    Cap.USER_CREATE: frozenset({"useradd"}),
    Cap.USER_DELETE: frozenset({"userdel"}),
    Cap.USER_DISABLE: frozenset({"usermod"}),
    Cap.USER_ENABLE: frozenset({"usermod"}),
    Cap.USER_SUSPEND: frozenset({"usermod"}),
    Cap.USER_EXPIRY: frozenset({"usermod"}),
    Cap.ACL_MODIFY_ACCESS: frozenset({"setfacl"}),
    Cap.ACL_MODIFY_DEFAULT: frozenset({"setfacl"}),
    Cap.ACL_REMOVE_ACCESS: frozenset({"setfacl"}),
    Cap.ACL_REMOVE_DEFAULT: frozenset({"setfacl"}),
    Cap.AUTHORIZED_KEYS_SYNC: AUTHORIZED_KEYS_SYNC_COMMAND_ALLOWLIST,
    Cap.AUTHORIZED_KEYS_REMOVE: AUTHORIZED_KEYS_SYNC_COMMAND_ALLOWLIST - {"mkdir"},
}


HOST_CAPABILITIES = frozenset({
    Cap.USER_CREATE, Cap.USER_DELETE, Cap.USER_DISABLE, Cap.USER_ENABLE, Cap.USER_SUSPEND, Cap.USER_EXPIRY,
    Cap.GROUP_DELETE, Cap.GROUP_CREATE, Cap.GROUP_MEMBERSHIP_MODIFY, Cap.GROUP_MEMBERSHIP_REMOVE,
    Cap.AUTHORIZED_KEYS_SYNC, Cap.AUTHORIZED_KEYS_REMOVE,
})

WRITABLE_CAPABILITIES = COMMANDS.keys() - HOST_CAPABILITIES - {Cap.FOLDER_RETIRE}

HOST_KINDS = frozenset(kind.value for kind, cap in ACTION_CAPABILITIES.items() if cap in HOST_CAPABILITIES)


class ScopedWorkerExecutor(RealCommandExecutor):
    def __init__(self, root: str, capabilities: frozenset[Cap], *, managed_host: bool = False) -> None:
        self.root = root
        self.host = HostRoot(root) if managed_host else None
        self.labels = RealCommandExecutor(enable_real_execution=bool(capabilities),
                                          allowed_commands=frozenset({"getenforce", "matchpathcon"}),
                                          host_environment=True)
        commands = READ_ONLY_COMMAND_ALLOWLIST.union(*(COMMANDS[c] for c in capabilities))
        super().__init__(enable_real_execution=bool(capabilities), allowed_commands=commands)

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        if command and command[0] == "cat":
            validate_authorized_keys_cat_command(command, managed_roots=(self.root,))
        if self.host and command and command[0] in {"mkdir", "setfacl"} and command[0] in self.allowed_commands:
            if self._directory is None:
                raise ValueError("Managed writes require directory review")
            verify_data(self.labels, self.host, command[-1], creating=False)
            result = super().run(command)
            verify_data(self.labels, self.host, command[-1], creating=False)
            return result
        return super().run(command)
