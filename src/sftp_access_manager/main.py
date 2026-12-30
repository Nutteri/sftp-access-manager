"""FastAPI application entry point."""

from sftp_access_manager.api.app import create_app

app = create_app()
