"""Supervised clean installation on a dedicated Rocky Linux 9.9 host."""
from __future__ import annotations

import argparse
from dataclasses import asdict
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys

KIT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(KIT))

from installer import guard, stages
from installer.linux.executor import STATE, Stop, command, directory, lock, protected, save, sha, unpack
from installer.platform_setup import certificates
from installer.readiness import Check, checks
from installer.site import APP, ARCHIVES, CAPABILITIES, VERSION, Site, load, wizard

SIGNERS = Path("/root/sftpm-allowed-signers")
REPORT = STATE / "installation-report.json"
CONFIG = STATE / "inputs.json"


def bundle(rehearsal: bool) -> tuple[str, dict[str, bytes]]:
    name, owner, namespace = (
        ("release.tar.gz", "rehearsal", "sftp-manager-rc11-rehearsal") if rehearsal
        else ("application.tar.gz", "release", "sftp-manager-application-v1"))
    manifest, signature = KIT / "SHA256SUMS", KIT / "SHA256SUMS.sig"
    for path in (SIGNERS, manifest, signature, KIT / name):
        protected(path)
    body = manifest.read_bytes()
    command("ssh-keygen", "-Y", "verify", "-f", str(SIGNERS), "-I", owner, "-n", namespace,
            "-s", str(signature), data=body)
    raw = (KIT / name).read_bytes()
    token = sha(raw)
    if (ARCHIVES.get(token) != ("frozen" if rehearsal else "distribution")
            or body.decode().splitlines().count(token + "  " + name) != 1):
        raise Stop("Signed application digest does not match the reviewed release")
    return token, unpack(raw, token)


def checkpoint(site: Site, token: str, done: list[str], pending: str = "") -> None:
    data = {"installer": VERSION, "application": APP, "archive": token, "input": sha(site.encode().encode()),
            "completed": done, "in_progress": pending, "updated_utc": datetime.now(timezone.utc).isoformat()}
    save(REPORT, json.dumps(data, indent=2) + "\n", replace=True)


def previous(site: Site, token: str) -> list[str]:
    protected(REPORT, private=True)
    data = json.loads(REPORT.read_text())
    done = data["completed"]
    if (data["installer"] != VERSION or data["archive"] != token or data["application"] != APP
            or data["input"] != sha(site.encode().encode()) or done != list(stages.ORDER[:len(done)])):
        raise Stop("Release, site or checkpoint changed")
    if data["in_progress"] and data["in_progress"] not in ("packages", "verification"):
        raise Stop("Interrupted change. Inspect the installation report and host before manual recovery.")
    return done


def deploy(site: Site, token: str, files: dict[str, bytes], resume: bool, verify: bool) -> None:
    if verify or resume:
        done = previous(site, token)
        stages.confirm_prior(site, files, done)
        if verify or len(done) == len(stages.ORDER):
            if done != list(stages.ORDER):
                raise Stop("Incomplete installation")
            stages.verify(site)
            print("Verified", APP)
            return
    else:
        save(CONFIG, site.encode())
        done = []
        checkpoint(site, token, done)
    for stage in stages.ORDER[len(done):]:
        print("Next stage", stage, flush=True)
        if stage in ("database", "migration", "ssh", "inventory", "pam", "activation"):
            if input("Enter to continue or PAUSE to leave a safe checkpoint: ") != "":
                print("Paused. Use --resume with the same kit and signing mode.")
                return
        checkpoint(site, token, done, stage)
        stages.execute(stage, site, files)
        done.append(stage)
        checkpoint(site, token, done)
    stages.confirm_prior(site, files, done)
    print("Installation verified. Complete site acceptance before admitting users.")


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("--version", action="version", version="Installer " + VERSION + " for " + APP)
    modes = p.add_mutually_exclusive_group()
    for name in ("check", "plan", "install", "resume", "verify"):
        modes.add_argument("--" + name, dest="mode", action="store_const", const=name)
    modes.add_argument("--recover", choices=("ssh", "pam"), help=argparse.SUPPRESS)
    p.add_argument("--config", type=Path, help="Absolute path to protected site JSON")
    p.add_argument("--json", action="store_true", help="Machine-readable readiness checks")
    p.add_argument("--rehearsal", action="store_true", help="Accept only the frozen RC11 rehearsal signature")
    return p


def run(args: argparse.Namespace) -> int:
    if args.recover:
        guard.rollback(args.recover)
        return 0
    mode = args.mode
    if args.json and mode != "check":
        raise Stop("Use --json with --check")
    if not mode:
        mode = {"1": "check", "2": "plan", "3": "install", "4": "resume", "5": "verify"}.get(
            input("1 Check   2 Plan   3 Install   4 Resume   5 Verify   Enter to exit\n> "))
        if not mode:
            return 0
    fresh = mode not in ("resume", "verify")
    if not fresh and args.config:
        raise Stop("Resume and verification use saved inputs")
    if mode != "check" and (os.name != "posix" or os.geteuid()):
        raise Stop("Run as root on the target")
    site = load(CONFIG) if not fresh else (load(args.config) if args.config else None)
    if site is None and mode != "check":
        site = wizard()
    results = checks(site, fresh)
    if mode == "check":
        results.append(Check("Operator", "PASS" if os.name == "posix" and not os.geteuid() else "FAIL", "Run as root"))
    if site and fresh:
        for db in (True, False):
            certificates(site, db, preview=True)
    try:
        protected(KIT, directory=True)
        token, files = bundle(args.rehearsal)
        results.append(Check("Signed application", "PASS", token))
    except (OSError, Stop, ValueError):
        results.append(Check("Signed application", "FAIL", "Check protected kit, signer, namespace and archive"))
    if args.json:
        print(json.dumps([asdict(item) for item in results]))
    else:
        for row in results:
            print(row.status, row.name, "-", row.detail)
    if any(row.status == "FAIL" or (not fresh and row.status == "MISSING" and mode == "verify") for row in results):
        return 2
    if mode == "check":
        return 1 if any(row.status == "MISSING" for row in results) else 0
    if site is None:
        raise Stop("Missing site")
    if mode != "verify":
        print(site.runtime(), "HTTPS", site.https, "Database TLS", site.database_tls)
        print("Stages", *stages.ORDER)
        print("Both services use the HTTPS allowlist. Empty means loopback only.")
        print("Capabilities on all roots including expiry", *CAPABILITIES)
        print("This dedicated host will use local PostgreSQL 16, a dedicated nginx configuration, "
              "SELinux policies and supervised SSH/PAM commissioning.")
        if site.https == "generate":
            print("Install a new local HTTPS trust anchor on this host.")
        if mode == "plan":
            return 0
        if not sys.stdin.isatty() or not sys.stderr.isatty():
            raise Stop("Use an interactive terminal")
        guard.approve("CONSOLE-READY")
        guard.approve("INSTALL")
        if fresh:
            if STATE.exists():
                raise Stop("Use --resume")
            directory(STATE, 0o700)
    with lock("installer.lock"):
        deploy(site, token, files, mode == "resume", mode == "verify")
    return 0


def main() -> int:
    args = parser().parse_args()
    try:
        return run(args)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, EOFError, KeyboardInterrupt) as exc:
        detail = str(exc) if isinstance(exc, Stop) else "Check input, permissions and the latest checkpoint"
        if args.json:
            print(json.dumps([asdict(Check("Readiness", "FAIL", detail))]))
        else:
            print("Stopped.", detail, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
