from unittest.mock import Mock, patch

import pytest

from sftp_access_manager.linux import host


@pytest.mark.parametrize("new", [True, False])
@pytest.mark.parametrize("extra", ["", "\ndefault:other::---"])
def test_data_parent(new: bool, extra: str) -> None:
    root = Mock(path="/srv/sftp/example")
    acl = "user::rwx\nuser:sftpm-api:--x\nuser:sftpm-scheduler:--x\ngroup::--x\nmask::--x\nother::---"
    with (
        patch.object(host, "group_id", return_value=101),
        patch.object(host, "jail_access"),
        patch.object(host, "require_mapping"),
        patch.object(host, "verify_label") as label,
        patch.object(host, "data_parent_owner", side_effect=[new, False]) as owner,
        patch.object(host, "bootstrap_traversal") as traversal,
        patch.object(host, "checked", side_effect=["102", *([""] if new else []), acl + extra]) as run,
    ):
        if extra:
            with pytest.raises(ValueError, match="traversal"):
                host.prepare_data_parent(Mock(), root, create=new)
            label.assert_not_called()
        else:
            host.prepare_data_parent(Mock(), root, create=new)
            label.assert_called_once()
        assert owner.call_args.kwargs == {"create": False}
        commands = [call.args[1][0] for call in run.call_args_list]
        assert traversal.call_count == int(new)
        if new:
            assert traversal.call_args.args[1] == root and traversal.call_args.kwargs == {"data": True}
        assert commands == (["id", "restorecon", "getfacl"] if new else ["id", "getfacl"])
