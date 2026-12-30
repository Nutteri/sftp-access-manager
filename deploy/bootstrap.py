"""Offline bootstrap for the fixed, operator-verified release directory."""
import argparse
from hashlib import sha256
import re
import sys

BASE = "/opt/sftp-manager"
SOURCE = BASE + "/release"
WHEELS = SOURCE + "/wheels"
VENV = BASE + "/venv"
PYTHON = VENV + "/bin/python"
sys.path.insert(0, SOURCE + "/src")

from sftp_access_manager.linux.executor import (
    RealCommandExecutor, atomic_write_text_file, installation_environment, protected_digest,
    protected_files, protected_path, protected_text,
)


def restore_runtime(runner: RealCommandExecutor) -> None:
    protected_path(VENV, directory=True)
    protected_path(PYTHON, directory=False)
    runner.run(("restorecon", "-R", VENV))
    runner.run(("matchpathcon", "-V", PYTHON, VENV + "/lib"))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", metavar="DIGEST")
    args = parser.parse_args()
    installation_environment()
    wheels = protected_files(WHEELS)
    if (not all(re.fullmatch(r"[a-zA-Z0-9._+-]+\.whl", name) for name in wheels)
            or sum(name.startswith("sftp_access_manager-") for name in wheels) != 1):
        parser.error("Provide one application wheel and only its dependency wheels")
    manifest = "\n".join(protected_digest(WHEELS + "/" + name) + " " + name for name in wheels)
    digest = sha256(manifest.encode()).hexdigest()
    if args.apply is None:
        print(manifest, "Wheel digest " + digest, sep="\n")
        return
    if args.apply != digest:
        parser.error("Stale wheel selection")
    runner = RealCommandExecutor(enable_real_execution=True, host_environment=True, timeout_seconds=300,
                                 allowed_commands=frozenset({"/usr/bin/python3.12", PYTHON, "restorecon", "matchpathcon"}))
    marker = VENV + "/.sftpm-release"
    existing = protected_path(VENV, directory=True, missing=True)
    if existing:
        if protected_text(marker) != digest:
            parser.error("A different or incomplete environment exists. Review it before retrying.")
    else:
        runner.run(("/usr/bin/python3.12", "-I", "-m", "venv", "--copies", VENV))
        runner.run((PYTHON, "-I", "-m", "pip", "--isolated", "install", "--no-index",
                    "--no-cache-dir", "--only-binary=:all:", "--no-deps",
                    *(WHEELS + "/" + name for name in wheels)))
    restore_runtime(runner)
    runner.run((PYTHON, "-I", "-m", "pip", "check"))
    runner.run((PYTHON, "-IB", "-m", "sftp_access_manager.runtime.install", "--help"))
    if not existing:
        atomic_write_text_file(marker, digest, mode=0o600)
    print("Runtime ready", digest)


if __name__ == "__main__":
    main()
