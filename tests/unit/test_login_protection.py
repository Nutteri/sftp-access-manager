"""Login availability, evidence bounds and recovery."""
from datetime import datetime, timedelta
from unittest.mock import patch

from sqlalchemy import select, func
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.database.models import AuditEvent, PasswordCredential, Principal
from sftp_access_manager.database.models.identity import LoginDenials
from sftp_access_manager.identity.auth import authenticate, now
from sftp_access_manager.identity.protection import Guard, canonical_source, denied, restrictions, totals
from tests.unit.test_admin_management_api import TEMP, PASSWORD, browser, factory, login
from tests.unit.test_people import setup_admin, ADMINS, PEOPLE


def test_progression_and_non_sliding_cooldown() -> None:
    g = Guard()
    at = datetime(2026, 1, 1)
    for count in range(1, 17):
        assert g.reserve("a", at)
        g.failure("a", at)
        delay = 900 if count >= 16 else 300 if count >= 11 else 60 if count >= 8 else 15 if count >= 5 else 0
        if delay:
            until = at + timedelta(seconds=delay)
            assert g.sources["a"].until == until
            assert not g.reserve("a", until - timedelta(seconds=1))
            assert g.sources["a"].until == until
            at = until
    assert g.reserve("a", at)
    assert not g.sources
    assert canonical_source("::ffff:192.0.2.1") == canonical_source("192.0.2.1")
    assert canonical_source("not-an-address") == "local"


def test_distributed_bound_and_recovery() -> None:
    g = Guard()
    at = datetime(2026, 1, 1)
    for i in range(20):
        assert g.reserve(str(i), at)
        events = g.failure(str(i), at)
    assert events == ["account"]
    assert not g.reserve("different", at + timedelta(seconds=59))
    assert g.reserve("different", at + timedelta(minutes=1))
    assert not g.reserve("different", at + timedelta(seconds=61))
    g.expire(at + timedelta(minutes=17))
    assert not g.sources and not g.ticket and not g.limited_until


def test_admitted_failures_do_not_renew_shared_deadline() -> None:
    g = Guard()
    start = datetime(2026, 1, 1)
    for i in range(20):
        assert g.reserve(str(i), start)
        g.failure(str(i), start)
    deadline = start + timedelta(minutes=15)
    for minute in range(1, 15):
        at = start + timedelta(minutes=minute, seconds=50)
        source = str(minute + 20) if minute < 10 else "same"
        assert g.reserve(source, at)
        assert "account" not in g.failure(source, at)
        assert g.limited_until == deadline
        assert not g.reserve("fresh", at + timedelta(seconds=1))
    assert not g.reserve("same", deadline)
    assert g.reserve("fresh", deadline)
    assert "account" not in g.failure("fresh", deadline)
    assert g.limited_until is None and len(g.failures) == 1
    for i in range(19):
        assert g.reserve(str(i), deadline)
        g.failure(str(i), deadline)
    assert g.limited_until == deadline + timedelta(minutes=15)


def test_sign_in_after_distributed_failures(factory: sessionmaker[Session]) -> None:
    from tests.integration.test_portal import setup
    setup(factory)
    start = now()
    for plane, name in (("management", "admin"), ("portal", "person")):
        with factory() as db:
            with patch("sftp_access_manager.identity.auth.matches", return_value=False):
                with patch("sftp_access_manager.identity.auth.now", return_value=start):
                    for i in range(20):
                        assert authenticate(db, name, "wrong", plane, f"192.0.2.{i+1}") is None
                        db.commit()
                with patch("sftp_access_manager.identity.auth.now", return_value=start + timedelta(seconds=890)):
                    assert authenticate(db, name, "wrong", plane, "192.0.2.21") is None
                    db.commit()
            with patch("sftp_access_manager.identity.auth.now", return_value=start + timedelta(minutes=15)):
                assert authenticate(db, name, PASSWORD, plane, "192.0.2.22")


def test_address_isolation_plane_and_legacy_expiry(factory: sessionmaker[Session]) -> None:
    with factory() as db:
        with patch("sftp_access_manager.identity.auth.matches", return_value=False):
            for _ in range(5):
                assert authenticate(db, "bootstrap", "wrong", "portal", "192.0.2.1") is None
            c = db.scalar(select(PasswordCredential))
            assert not c.login_guard
            for _ in range(5):
                assert authenticate(db, "bootstrap", "wrong", "management", "192.0.2.1") is None
            assert "192.0.2.1" not in str(c.login_guard)
        assert not authenticate(db, "bootstrap", TEMP, "management", "::ffff:192.0.2.1")
        assert authenticate(db, "bootstrap", TEMP, "management", "192.0.2.2")
        assert not restrictions(c, now())
        c.locked_until = now() + timedelta(seconds=30)
        db.commit()
        assert not authenticate(db, "bootstrap", TEMP, "management")
        with patch("sftp_access_manager.identity.auth.now", return_value=now()+timedelta(seconds=31)):
            assert authenticate(db, "bootstrap", TEMP, "management")


def test_fixed_windows_and_exact_totals(factory: sessionmaker[Session]) -> None:
    at = now()
    with factory() as db:
        with patch("sftp_access_manager.identity.auth.matches", return_value=False):
            for i in range(40):
                assert authenticate(db, "unknown" + str(i), "secret", "portal") is None
        assert db.scalar(select(func.count()).select_from(LoginDenials)) == 1
        assert db.scalar(select(func.count()).select_from(AuditEvent).where(AuditEvent.result=="denied")) == 0
        denied(db, "portal", "restricted", at + timedelta(minutes=16))
        event = db.scalar(select(AuditEvent).filter_by(action="login_denials"))
        assert event.details["total"] == 40 and "unknown" not in str(event.details)
        assert totals(db.get(LoginDenials, "portal"))["restricted"] == 1
        with patch("sftp_access_manager.identity.auth.VERIFY") as gate:
            gate.acquire.return_value = False
            assert not authenticate(db, "bootstrap", TEMP, "management")
            assert db.get(LoginDenials, "management").capacity == 1


def test_reset_is_scoped_and_preserves_sessions(factory: sessionmaker[Session]) -> None:
    owner, admin, identifier, roots = setup_admin(factory)
    person = admin.post(PEOPLE, json=dict(username="employee", password=TEMP)).json()["id"]
    portal = browser(factory)
    login(portal, "employee", TEMP, "portal")
    client = browser(factory)
    for name, plane in (("employee", "portal"), ("admin", "management")):
        with patch("sftp_access_manager.identity.auth.matches", return_value=False):
            for i in range(5):
                response = client.post("/auth/login", headers={"X-Forwarded-For":f"192.0.2.{i}"},
                    json=dict(username=name, password="wrong", plane=plane))
                assert response.status_code == 401 and response.json() == {"detail":"Invalid sign-in"}
    assert owner.get("/identity/login-evidence").status_code == 200
    assert admin.get("/identity/login-evidence").status_code == 403
    assert admin.get(PEOPLE).json()[0]["restrictions"].get("source")
    path = PEOPLE + "/" + person + "/reset-restrictions"
    reason = {"reason":"Verified user identity"}
    admin.headers["X-SFTP-Root"] = roots[1]
    assert admin.post(path, json=reason).status_code == 404
    admin.headers["X-SFTP-Root"] = roots[0]
    assert admin.post(path, json={"reason":"  "}).status_code == 422
    assert admin.post(path, json=reason).status_code == 204
    path = ADMINS + "/" + identifier + "/reset-restrictions"
    assert admin.post(path, json=reason).status_code == 403
    assert owner.post(path, json=reason).status_code == 204
    assert admin.get("/auth/session").status_code == portal.get("/auth/session").status_code == 200
    login(client, "employee", TEMP, "portal")
    login(client, "admin", PASSWORD)
    with factory() as db:
        assert len(list(db.scalars(select(AuditEvent).filter_by(action="login_restrictions_reset")))) == 2


def test_obsolete_verification_cannot_start_session(factory: sessionmaker[Session]) -> None:
    with factory() as db:
        def change(credential: PasswordCredential, password: str) -> bool:
            assert not db.in_transaction()
            with factory.begin() as writer:
                writer.scalar(select(Principal)).is_active = False
            return True

        with patch("sftp_access_manager.identity.auth.matches", side_effect=change):
            assert not authenticate(db, "bootstrap", TEMP, "management")


def test_idle_cleanup_preserves_totals(factory: sessionmaker[Session]) -> None:
    from sftp_access_manager.identity.protection import cleanup
    with factory() as db:
        assert not authenticate(db, "bootstrap", "wrong", "management")
    future = now() + timedelta(minutes=16)
    cleanup(factory, future)
    cleanup(factory, future)
    with factory() as db:
        assert db.scalar(select(PasswordCredential)).login_guard == {}
        assert totals(db.get(LoginDenials, "management"))["total"] == 0
        assert db.scalars(select(AuditEvent).filter_by(action="login_denials")).one().details["total"] == 1


def test_local_reset_preserves_disabled_state_and_password(factory: sessionmaker[Session]) -> None:
    from sftp_access_manager.identity.auth import reset_login
    with factory.begin() as db:
        actor = db.scalar(select(Principal))
        credential = db.get(PasswordCredential, actor.id)
        verifier = credential.verifier
        actor.is_active = False
        credential.locked_until = now()+timedelta(minutes=10)
        db.flush()
        reset_login(db, None, actor, "Verified local operator")
        assert not actor.is_active and credential.verifier == verifier
        assert credential.locked_until is None


def test_local_operator_command_only_clears_the_selected_guard(factory: sessionmaker[Session]) -> None:
    from sftp_access_manager.identity.install import main
    import json
    with factory.begin() as db:
        db.scalar(select(PasswordCredential)).locked_until = now() + timedelta(minutes=15)
    profile = json.dumps(dict(database_host="db.test", public_origin="https://app.test", portal_host="host.test"))
    with patch("sys.argv", ["install", "--username", "bootstrap", "--reset-restrictions",
                            "--reason", "Identity confirmed"]), patch(
            "sftp_access_manager.linux.executor.installation_environment") as check, patch(
            "sftp_access_manager.linux.executor.protected_text", side_effect=[profile, TEMP]), patch(
            "sftp_access_manager.database.connection.build_engine", return_value=factory.kw["bind"]) as build:
        main()
        check.assert_called_once()
        assert build.call_args.kwargs == {"require_ssl": True, "ssl_mode": "verify-full"}
    with factory() as db:
        assert db.scalar(select(PasswordCredential)).locked_until is None
        assert db.scalar(select(AuditEvent).filter_by(action="login_restrictions_reset")).details["local"]


def test_stale_reservation_cannot_complete_after_password_change(factory: sessionmaker[Session]) -> None:
    with factory() as db:
        def replace_verifier(credential: PasswordCredential, password: str) -> bool:
            with factory.begin() as writer:
                writer.scalar(select(PasswordCredential)).verifier = "changed"
            return True

        with patch("sftp_access_manager.identity.auth.matches", side_effect=replace_verifier):
            assert not authenticate(db, "bootstrap", TEMP, "management")
