"""Administrative overview of one registered SFTP root."""
from fastapi import Depends, FastAPI, HTTPException, Query, Response
from sqlalchemy.orm import Session

from sftp_access_manager.api.dependencies import get_current_principal, request_session
from sftp_access_manager.api.rbac_route_inventory import OVERVIEW_PERMISSIONS
from sftp_access_manager.core.access_overview import Overview, overview
from sftp_access_manager.database.models import Principal
from sftp_access_manager.database.repositories.access_overview import Filter, Subject


def register_overview(app: FastAPI) -> None:
    from sftp_access_manager.api.app import require_permission_scope

    @app.get("/access-overview")
    def access_overview(response: Response, search: str = Query("", max_length=255), state: Filter = "all",
                        offset: int = Query(0, ge=0), limit: int = Query(20, ge=1, le=50),
                        subject: Subject | None = None, resource_id: str | None = Query(None, min_length=1, max_length=64),
                        actor: Principal = Depends(get_current_principal), db: Session = request_session) -> Overview:
        for permission in OVERVIEW_PERMISSIONS:
            require_permission_scope(db, actor, permission, db.info["root_path"])
        response.headers["Cache-Control"] = "no-store"
        if (subject is None) != (resource_id is None):
            raise HTTPException(422, "Supply both subject and resource_id")
        return overview(db, app.state.settings, search, state, offset, limit,
                        (subject, resource_id) if subject and resource_id else None)
