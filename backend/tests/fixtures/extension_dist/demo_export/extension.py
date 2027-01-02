"""A small, complete extension for interface "2"."""

from fastapi import APIRouter, Depends

from netmapper import extensions
from netmapper.auth import require_admin, require_csrf, require_permission

router = APIRouter()


@router.get("/ext/demo-export/items")
def items(user=Depends(require_permission("demo-export:run"))):
    return {"items": []}


@router.post("/admin/ext/demo-export/run")
def run(user=Depends(require_admin), _csrf=Depends(require_csrf)):
    return {"ok": True}


def nightly() -> str:
    return "ran"


class DemoExport(extensions.Extension):
    features = ("demo_export",)
    route_permissions = {
        "GET /ext/demo-export/items": "demo-export:run",
        "POST /admin/ext/demo-export/run": "admin",
    }

    def register(self, ctx):
        ctx.register_audit_export_format("demo", lambda rows: "", "text/plain", "d.txt")
        ctx.register_permissions(["demo-export:run"])

    def setup_app(self, ctx):
        ctx.include_router(router)

    def on_startup(self, ctx):
        ctx.add_job(nightly, "nightly", trigger="interval", hours=24)


extension = DemoExport()
