"""Production ASGI factory. The development entry point remains separate."""
from fastapi import FastAPI
from pydantic import SecretStr

from sftp_access_manager.api.app import create_app
from sftp_access_manager.core.certificate_inventory import CertificateInventory
from sftp_access_manager.linux.executor import database_expiry, https_expiry, service_credentials
from sftp_access_manager.runtime.profiles import ApiProfile


def application() -> FastAPI:
    credentials = service_credentials("api")
    profile = ApiProfile.model_validate_json(credentials["profile.json"])
    settings = profile.settings(SecretStr(credentials["database-password"]),
                                SecretStr(credentials["portal-key"]))
    app = create_app(settings=settings)
    app.state.certificates = CertificateInventory(
        https_expiry, lambda: database_expiry(profile.database_host, profile.database_port),
    )
    return app
