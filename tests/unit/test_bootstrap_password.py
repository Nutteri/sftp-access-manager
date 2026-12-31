"""Bootstrap never selects credentials from repository defaults."""
from getpass import GetPassWarning
from secrets import token_urlsafe
from unittest.mock import patch

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from sftp_access_manager.database.base import Base
from sftp_access_manager.database.models import PasswordCredential
from sftp_access_manager.identity.auth import matches
from sftp_access_manager.identity.install import main


@pytest.mark.parametrize("flags", [[], ["--development"]])
def test_local_install_requires_input(flags: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    original, alternate = token_urlsafe(24), token_urlsafe(24)
    try:
        with patch("sys.argv", ["install", "--root", "/sftp/test", *flags]), patch(
            "sftp_access_manager.identity.install.build_engine_from_settings", return_value=engine
        ), patch("sftp_access_manager.identity.install.get_settings"), patch(
            "sftp_access_manager.identity.install.getpass",
            side_effect=[original, original, alternate, alternate],
        ) as prompt:
            main()
            main()
            assert prompt.call_count == 4
        with Session(engine) as db:
            credential = db.scalars(select(PasswordCredential)).one()
            assert credential.must_change and matches(credential, original)
            assert not matches(credential, alternate)
        output = capsys.readouterr()
        assert all(value not in output.out + output.err for value in (original, alternate))
    finally:
        engine.dispose()


@pytest.mark.parametrize("inputs", [[EOFError()], [GetPassWarning()], ["first", "different"]])
def test_abort_before_database_access(inputs: list[object]) -> None:
    with patch("sys.argv", ["install", "--root", "/sftp/test", "--development"]), patch(
        "sftp_access_manager.identity.install.build_engine_from_settings"
    ) as build, patch("sftp_access_manager.identity.install.getpass", side_effect=inputs), pytest.raises(SystemExit):
        main()
    build.assert_not_called()
