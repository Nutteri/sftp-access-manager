"""Standard library platform adapter available before the application is installed."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
from typing import Iterator

ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8", "HOME": "/root"}
BASE = Path("/opt/sftp-manager")
RELEASE = BASE / "release"
STATE = Path("/var/lib/sftpm-install")
ETC = Path("/etc/sftp-manager")
PY = str(BASE / "venv/bin/python")
BIN = frozenset("""rpm dnf systemctl systemd-run getenforce getsebool sestatus timedatectl
ss ssh-keygen sshd getent nginx curl findmnt getfacl openssl restorecon update-ca-trust
postgresql-setup runuser psql pg_isready loginctl cp mv matchpathcon""".split())


class Stop(RuntimeError):
    """Only operator-safe messages should reach this exception."""


def command(*args: str, data: bytes | None = None, interactive: bool = False,
            accepted: tuple[int, ...] = (0,), timeout: int = 300) -> str:
    name = args[0]
    if name not in BIN and name not in (PY, "/usr/bin/python3.12"):
        raise Stop("Unsupported operator command")
    if any(not isinstance(a, str) or "\0" in a or "\n" in a for a in args):
        raise Stop("Invalid argument")
    try:
        argv = list(args)
        if name == "sshd":
            argv[0] = "/usr/sbin/sshd"
        result = subprocess.run(argv, input=data, stdin=None if interactive or data is not None else subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=None if interactive else subprocess.PIPE,
                                env=ENV, cwd="/", timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise Stop(name + " failed to start or timed out") from None
    if result.returncode not in accepted:
        raise Stop(name + " failed (exit " + str(result.returncode) + "). Inspect the local service journal.")
    return result.stdout.decode("utf-8", "replace").strip()


def protected(path: Path, *, private: bool = False, directory: bool = False) -> None:
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise Stop("Use an existing canonical path without links")
    for p in (path, *path.parents):
        info = p.lstat()
        if info.st_uid or info.st_mode & 0o022:
            raise Stop("Unsafe ownership or permissions on " + str(p))
    if directory:
        if not path.is_dir():
            raise Stop("Expected a directory")
    elif not path.is_file() or path.stat().st_nlink != 1:
        raise Stop("Expected a regular file with one link")
    if private and path.stat().st_mode & 0o077:
        raise Stop("Restrict private input to its owner")


def directory(path: Path, mode: int = 0o755) -> None:
    if not path.exists():
        protected(path.parent, directory=True)
        path.mkdir(mode=mode)
        path.chmod(mode)
    protected(path, directory=True, private=mode == 0o700)


def save(path: Path, content: str | bytes, mode: int = 0o600, *, replace: bool = False) -> None:
    protected(path.parent, directory=True)
    if path.exists():
        protected(path)
        if not replace:
            raise Stop("Refusing to overwrite " + str(path))
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        temp = Path(handle.name)
        handle.write(content if isinstance(content, bytes) else content.encode())
        handle.flush()
        os.fchmod(handle.fileno(), mode)
        os.fsync(handle.fileno())
    try:
        if replace:
            os.replace(temp, path)
        else:
            os.link(temp, path)
        fd = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        temp.unlink(missing_ok=True)


@contextmanager
def lock(name: str) -> Iterator[None]:
    import fcntl
    protected(STATE, directory=True, private=True)
    fd = os.open(STATE / name, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX if name == "recovery.lock" else fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def unpack(raw: bytes, expected: str) -> dict[str, bytes]:
    if sha(raw) != expected:
        raise Stop("Application does not match the reviewed release")
    files: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as bundle:
        for entry in bundle:
            name = Path(entry.name)
            if (not entry.isfile() or not entry.name.startswith("release/") or ".." in name.parts
                    or str(name) != entry.name or "\\" in entry.name):
                raise Stop("Unsafe release entry")
            rel = str(name.relative_to("release"))
            stream = bundle.extractfile(entry)
            if rel in files or stream is None:
                raise Stop("Invalid release member")
            files[rel] = stream.read()
    inventory = json.loads(files["contents.json"])
    if (inventory["version"] != "0.2.0rc12"
            or inventory["sha256"] != {n: sha(v) for n, v in files.items() if n != "contents.json"}):
        raise Stop("Application inventory mismatch")
    return files


def check_release(files: dict[str, bytes]) -> None:
    protected(RELEASE, directory=True)
    seen = set()
    for path in RELEASE.rglob("*"):
        protected(path, directory=path.is_dir())
        if path.is_file():
            key = str(path.relative_to(RELEASE))
            if files.get(key) != path.read_bytes():
                raise Stop("Modified release tree")
            seen.add(key)
    if seen != set(files):
        raise Stop("Incomplete release tree")


def publish(files: dict[str, bytes]) -> None:
    directory(BASE)
    if RELEASE.exists():
        check_release(files)
        return
    with tempfile.TemporaryDirectory(dir=BASE) as td:
        root = Path(td) / "release"
        root.mkdir()
        for name, data in files.items():
            dest = root / name
            if root not in dest.resolve().parents:
                raise Stop("Invalid destination")
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            dest.chmod(0o644)
        for folder in (root, *root.rglob("*")):
            if folder.is_dir():
                folder.chmod(0o755)
        root.rename(RELEASE)
    command("restorecon", "-R", str(RELEASE))
    check_release(files)


def available(name: str) -> bool:
    return shutil.which(name, path=ENV["PATH"]) is not None


def executable(name: str) -> str:
    found = shutil.which(name, path=ENV["PATH"]) if name in BIN else None
    if not found:
        raise Stop("Missing platform command")
    path = Path(found).resolve(strict=True)
    protected(path)
    return str(path)


def finish_guard(marker: Path, destination: Path) -> None:
    protected(marker, private=True)
    if marker.parent != STATE or destination.parent != STATE or destination.exists():
        raise Stop("Unexpected recovery marker")
    marker.rename(destination)
