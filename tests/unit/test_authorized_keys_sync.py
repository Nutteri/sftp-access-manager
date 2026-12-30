"""Managed authorized_keys synchronization primitive tests."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

import pytest

from sftp_access_manager.linux.authorized_keys import (
    AUTHORIZED_KEYS_DIRECTORY_MODE,
    AUTHORIZED_KEYS_FILE_MODE,
    AuthorizedKeysManagementError,
    ensure_authorized_keys,
    remove_authorized_key,
)
from sftp_access_manager.linux.executor import (
    CommandFailedError,
    CommandResult,
    atomic_write_text_file,
)

PUBLIC_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEm2authorizedkeymaterial123456"
SECOND_PUBLIC_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEm2authorizedkeymaterialabcdef"


class AuthorizedKeysFakeExecutor:
    """Small stateful executor for authorized_keys primitive tests."""

    enable_real_execution = True

    def __init__(self, *, home: Path, username: str = "alice", uid: int = 1000, gid: int = 1000) -> None:
        self.home = home
        self.username = username
        self.uid = uid
        self.gid = gid
        self.commands: list[tuple[str, ...]] = []
        self.metadata: dict[str, dict[str, object]] = {}

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        self.commands.append(command)
        if command == ("getent", "passwd", self.username):
            return ok(command, f"{self.username}:x:{self.uid}:{self.gid}::{self.home}:/sbin/nologin\n")
        if command[0] == "stat":
            return self._stat(command, command[-1])
        if command[0] == "mkdir":
            path = command[-1]
            Path(path).mkdir(parents=True, exist_ok=True)
            self.metadata[path] = {"file_type": "directory", "owner": "root", "group": "root", "mode": 0o755}
            return ok(command)
        if command[0] == "chown":
            owner, group = command[1].split(":", maxsplit=1)
            meta = self._ensure_metadata(command[2])
            meta["owner"] = owner
            meta["group"] = group
            return ok(command)
        if command[0] == "chmod":
            meta = self._ensure_metadata(command[2])
            meta["mode"] = int(command[1], 8)
            return ok(command)
        if command[0] == "cat":
            path = Path(command[1])
            if not path.exists():
                raise failed(command)
            return ok(command, path.read_text(encoding="utf-8"))
        raise AssertionError(f"unexpected command: {command}")

    def _stat(self, command: tuple[str, ...], path: str) -> CommandResult:
        if path not in self.metadata:
            if not Path(path).exists():
                raise failed(command)
            self._ensure_metadata(path)
        meta = self.metadata[path]
        size = Path(path).stat().st_size if Path(path).exists() and Path(path).is_file() else 0
        return ok(
            command,
            f"{path}\t{meta['file_type']}\t{meta['owner']}\t{meta['group']}\t{meta['mode']:03o}\t{size}\n",
        )

    def _ensure_metadata(self, path: str) -> dict[str, object]:
        existing = self.metadata.get(path)
        if existing is not None:
            return existing
        file_type = "directory" if Path(path).is_dir() else "regular file"
        metadata = {"file_type": file_type, "owner": "root", "group": "root", "mode": 0o644}
        self.metadata[path] = metadata
        return metadata


class WrongOwnerExecutor(AuthorizedKeysFakeExecutor):
    """Executor that refuses to report final ownership as changed."""

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        if command[0] == "chown" and len(command) == 3 and command[2].endswith("authorized_keys"):
            self.commands.append(command)
            self._ensure_metadata(command[2])
            return ok(command)
        return super().run(args)


def ok(command: tuple[str, ...], stdout: str = "") -> CommandResult:
    return CommandResult(args=command, returncode=0, stdout=stdout, stderr="", dry_run=False)


def failed(command: tuple[str, ...]) -> CommandFailedError:
    return CommandFailedError(CommandResult(args=command, returncode=1, stdout="", stderr="not found", dry_run=False))


def desired_key(public_key: str = PUBLIC_KEY) -> dict[str, str]:
    return {"public_key": public_key, "fingerprint": "SHA256:test", "label": "client"}


def test_valid_key_is_written_atomically_with_metadata(tmp_path: Path) -> None:
    managed_root = tmp_path / "sftp"
    home = managed_root / "alice"
    executor = AuthorizedKeysFakeExecutor(home=home)

    result = ensure_authorized_keys(
        "alice",
        [desired_key()],
        executor=executor,
        managed_roots=[str(managed_root)],
        target_path="managed-account://alice/authorized_keys",
    )

    authorized_keys = home / ".ssh" / "authorized_keys"
    assert result.changed is True
    assert result.atomic_update is not None
    assert result.atomic_update.path == str(authorized_keys)
    assert authorized_keys.read_text(encoding="utf-8") == f"{PUBLIC_KEY}\n"
    assert not list((home / ".ssh").glob(".authorized_keys.*.tmp"))
    assert executor.metadata[str(home / ".ssh")]["mode"] == AUTHORIZED_KEYS_DIRECTORY_MODE
    assert executor.metadata[str(authorized_keys)]["mode"] == AUTHORIZED_KEYS_FILE_MODE
    assert executor.metadata[str(authorized_keys)]["owner"] == "alice"


def test_invalid_desired_key_is_rejected_without_write(tmp_path: Path) -> None:
    managed_root = tmp_path / "sftp"
    home = managed_root / "alice"
    executor = AuthorizedKeysFakeExecutor(home=home)

    with pytest.raises(AuthorizedKeysManagementError, match="malformed SSH public key"):
        ensure_authorized_keys(
            "alice",
            [{"public_key": "not-a-key", "fingerprint": "SHA256:test"}],
            executor=executor,
            managed_roots=[str(managed_root)],
        )

    assert not (home / ".ssh" / "authorized_keys").exists()


def test_atomic_write_text_file_replaces_content_and_cleans_temp(tmp_path: Path) -> None:
    target = tmp_path / "authorized_keys"
    target.write_text("old\n", encoding="utf-8")

    result = atomic_write_text_file(str(target), "new\n", mode=0o600)

    assert result.bytes_written == 4
    assert target.read_text(encoding="utf-8") == "new\n"
    assert not list(tmp_path.glob(".authorized_keys.*.tmp"))


def test_existing_unmanaged_keys_are_preserved(tmp_path: Path) -> None:
    managed_root = tmp_path / "sftp"
    home = managed_root / "alice"
    ssh_dir = home / ".ssh"
    ssh_dir.mkdir(parents=True)
    authorized_keys = ssh_dir / "authorized_keys"
    authorized_keys.write_text(f"{SECOND_PUBLIC_KEY} unmanaged\n", encoding="utf-8")
    executor = AuthorizedKeysFakeExecutor(home=home)
    executor.metadata[str(ssh_dir)] = {"file_type": "directory", "owner": "alice", "group": "1000", "mode": 0o700}
    executor.metadata[str(authorized_keys)] = {"file_type": "regular file", "owner": "alice", "group": "1000", "mode": 0o600}

    ensure_authorized_keys("alice", [desired_key()], executor=executor, managed_roots=[str(managed_root)])

    assert authorized_keys.read_text(encoding="utf-8") == f"{SECOND_PUBLIC_KEY} unmanaged\n{PUBLIC_KEY}\n"


def test_malformed_existing_keys_fail_closed(tmp_path: Path) -> None:
    managed_root = tmp_path / "sftp"
    home = managed_root / "alice"
    ssh_dir = home / ".ssh"
    ssh_dir.mkdir(parents=True)
    authorized_keys = ssh_dir / "authorized_keys"
    authorized_keys.write_text("not-a-key\n", encoding="utf-8")
    executor = AuthorizedKeysFakeExecutor(home=home)
    executor.metadata[str(ssh_dir)] = {"file_type": "directory", "owner": "alice", "group": "1000", "mode": 0o700}
    executor.metadata[str(authorized_keys)] = {"file_type": "regular file", "owner": "alice", "group": "1000", "mode": 0o600}

    with pytest.raises(AuthorizedKeysManagementError, match="malformed lines"):
        ensure_authorized_keys("alice", [desired_key()], executor=executor, managed_roots=[str(managed_root)])

    assert authorized_keys.read_text(encoding="utf-8") == "not-a-key\n"


def test_ownership_verification_failure_blocks_success(tmp_path: Path) -> None:
    managed_root = tmp_path / "sftp"
    home = managed_root / "alice"
    executor = WrongOwnerExecutor(home=home)

    with pytest.raises(AuthorizedKeysManagementError, match="owner is not alice"):
        ensure_authorized_keys("alice", [desired_key()], executor=executor, managed_roots=[str(managed_root)])


def test_repeat_execution_is_idempotent(tmp_path: Path) -> None:
    managed_root = tmp_path / "sftp"
    home = managed_root / "alice"
    executor = AuthorizedKeysFakeExecutor(home=home)

    first = ensure_authorized_keys("alice", [desired_key()], executor=executor, managed_roots=[str(managed_root)])
    second = ensure_authorized_keys("alice", [desired_key()], executor=executor, managed_roots=[str(managed_root)])

    assert first.changed is True
    assert second.changed is False
    assert second.atomic_update is None
    assert (home / ".ssh" / "authorized_keys").read_text(encoding="utf-8") == f"{PUBLIC_KEY}\n"


def test_remove_authorized_key_removes_only_target_and_preserves_other_keys(tmp_path: Path) -> None:
    managed_root = tmp_path / "sftp"
    home = managed_root / "alice"
    ssh_dir = home / ".ssh"
    ssh_dir.mkdir(parents=True)
    authorized_keys = ssh_dir / "authorized_keys"
    authorized_keys.write_text(
        f"{PUBLIC_KEY} disabled\n{SECOND_PUBLIC_KEY} unmanaged\n",
        encoding="utf-8",
    )
    executor = AuthorizedKeysFakeExecutor(home=home)
    executor.metadata[str(ssh_dir)] = {"file_type": "directory", "owner": "alice", "group": "1000", "mode": 0o700}
    executor.metadata[str(authorized_keys)] = {"file_type": "regular file", "owner": "alice", "group": "1000", "mode": 0o600}

    result = remove_authorized_key(
        "alice",
        PUBLIC_KEY,
        executor=executor,
        managed_roots=[str(managed_root)],
        target_path="managed-account://alice/authorized_keys",
    )

    assert result.changed is True
    assert result.already_absent is False
    assert result.atomic_update is not None
    assert authorized_keys.read_text(encoding="utf-8") == f"{SECOND_PUBLIC_KEY} unmanaged\n"
    assert executor.metadata[str(authorized_keys)]["owner"] == "alice"
    assert executor.metadata[str(authorized_keys)]["mode"] == AUTHORIZED_KEYS_FILE_MODE


def test_remove_authorized_key_is_idempotent_when_key_absent(tmp_path: Path) -> None:
    managed_root = tmp_path / "sftp"
    home = managed_root / "alice"
    ssh_dir = home / ".ssh"
    ssh_dir.mkdir(parents=True)
    authorized_keys = ssh_dir / "authorized_keys"
    authorized_keys.write_text(f"{SECOND_PUBLIC_KEY} unmanaged\n", encoding="utf-8")
    executor = AuthorizedKeysFakeExecutor(home=home)
    executor.metadata[str(ssh_dir)] = {"file_type": "directory", "owner": "alice", "group": "1000", "mode": 0o700}
    executor.metadata[str(authorized_keys)] = {"file_type": "regular file", "owner": "alice", "group": "1000", "mode": 0o600}

    result = remove_authorized_key("alice", PUBLIC_KEY, executor=executor, managed_roots=[str(managed_root)])

    assert result.changed is False
    assert result.already_absent is True
    assert result.atomic_update is None
    assert authorized_keys.read_text(encoding="utf-8") == f"{SECOND_PUBLIC_KEY} unmanaged\n"


def test_remove_authorized_key_rejects_invalid_key_without_write(tmp_path: Path) -> None:
    managed_root = tmp_path / "sftp"
    home = managed_root / "alice"
    ssh_dir = home / ".ssh"
    ssh_dir.mkdir(parents=True)
    authorized_keys = ssh_dir / "authorized_keys"
    authorized_keys.write_text(f"{PUBLIC_KEY}\n", encoding="utf-8")
    executor = AuthorizedKeysFakeExecutor(home=home)
    executor.metadata[str(ssh_dir)] = {"file_type": "directory", "owner": "alice", "group": "1000", "mode": 0o700}
    executor.metadata[str(authorized_keys)] = {"file_type": "regular file", "owner": "alice", "group": "1000", "mode": 0o600}

    with pytest.raises(AuthorizedKeysManagementError, match="malformed SSH public key"):
        remove_authorized_key("alice", "not-a-key", executor=executor, managed_roots=[str(managed_root)])

    assert authorized_keys.read_text(encoding="utf-8") == f"{PUBLIC_KEY}\n"


def test_remove_authorized_key_fails_closed_on_malformed_existing_content(tmp_path: Path) -> None:
    managed_root = tmp_path / "sftp"
    home = managed_root / "alice"
    ssh_dir = home / ".ssh"
    ssh_dir.mkdir(parents=True)
    authorized_keys = ssh_dir / "authorized_keys"
    authorized_keys.write_text(f"{PUBLIC_KEY}\nnot-a-key\n", encoding="utf-8")
    executor = AuthorizedKeysFakeExecutor(home=home)
    executor.metadata[str(ssh_dir)] = {"file_type": "directory", "owner": "alice", "group": "1000", "mode": 0o700}
    executor.metadata[str(authorized_keys)] = {"file_type": "regular file", "owner": "alice", "group": "1000", "mode": 0o600}

    with pytest.raises(AuthorizedKeysManagementError, match="malformed lines"):
        remove_authorized_key("alice", PUBLIC_KEY, executor=executor, managed_roots=[str(managed_root)])

    assert authorized_keys.read_text(encoding="utf-8") == f"{PUBLIC_KEY}\nnot-a-key\n"
