"""Short-lived PAM account check. No database or service credentials."""
import sys

from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.linux.executor import pam_login_user, verify_kernel_login
from sftp_access_manager.linux.login import require_login


def main() -> int:
    try:
        path, = sys.argv[1:]
        user = pam_login_user()
        require_login(HostRoot(path), user)
        verify_kernel_login(user)
    except Exception:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
