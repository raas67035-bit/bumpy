from pathlib import Path

from fastapi import HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles


SITE = Path(__file__).resolve().parent.parent / "site" / "source"
ASSETS = SITE / "assets"


class ArchiveAssets(StaticFiles):
    async def get_response(self, path, scope):
        if path.startswith("assets/"):
            path = path[len("assets/"):]
        response = await super().get_response(path, scope)
        # The archive stores captured HTML documents with a .bin extension.
        if response.status_code == 200 and path.endswith(".bin"):
            response.headers["content-type"] = "text/html; charset=utf-8"
        return response


def page(name: str) -> FileResponse:
    return FileResponse(SITE / name, media_type="text/html")


def html_file(name: str) -> FileResponse:
    if not name.endswith(".html") or Path(name).name != name or not (SITE / name).is_file():
        raise HTTPException(404, "Page not found")
    return page(name)


def page_asset(name: str) -> FileResponse:
    return FileResponse(ASSETS / name)
