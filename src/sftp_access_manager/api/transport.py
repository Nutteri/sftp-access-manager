"""Enforce the external HTTPS boundary behind a trusted local proxy."""
from urllib.parse import urlsplit

from fastapi import FastAPI, Request, Response
from starlette.middleware.base import RequestResponseEndpoint


def enforce_origin(app: FastAPI, origin: str) -> None:
    url = urlsplit(origin)
    if (url.scheme != "https" or not url.hostname or url.username is not None
            or origin != f"https://{url.netloc}" or url.port == 0
            or any(c.isspace() for c in origin)):
        raise ValueError("public_origin must be an HTTPS origin without a trailing slash")

    @app.middleware("http")
    async def boundary(request: Request, call_next: RequestResponseEndpoint) -> Response:
        source = request.headers.get("origin")
        if (request.scope["scheme"] != "https" or request.headers.get("host") != url.netloc
                or (source is not None and source != origin)
                or request.headers.get("sec-fetch-site") == "cross-site"
                or (request.method not in {"HEAD", "GET"} and source != origin)):
            return Response(status_code=403, headers={"Cache-Control": "no-store"})
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        return response
