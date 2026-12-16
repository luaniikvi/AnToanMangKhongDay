"""Read-only UI metadata and allowlisted historical training images."""

import hashlib
from fastapi import APIRouter, Request
from starlette.responses import FileResponse

from ..config import PROJECT_ROOT
from ..core.awid_mapping import feature_mapping, mapping_checksum
from ..services.errors import ServiceError

router = APIRouter()
VISUALS = {"confusion-matrix": ("confusion_matrix.png", "Ma trận nhầm lẫn đã lưu"),
           "feature-importance": ("feature_importance.png", "Độ quan trọng đặc trưng đã lưu")}


def insights(engine):
    images = []
    for key, (filename, title) in VISUALS.items():
        path = PROJECT_ROOT / "saved_models" / filename
        available = path.is_file() and not path.is_symlink()
        images.append({"id": key, "title": title, "available": available,
                       "url": f"/api/model/visuals/{key}" if available else None,
                       "sha256": hashlib.sha256(path.read_bytes()).hexdigest() if available else None,
                       "bytes": path.stat().st_size if available else None,
                       "source": "saved_training_artifact; not independent/current-network evaluation"})
    return {"features": list(feature_mapping(engine.schema)), "mapping_checksum": mapping_checksum(),
            "visuals": images, "independent_capture_parity": "pending"}


@router.get("/api/model/insights")
async def model_insights(request: Request):
    runtime = request.app.state.runtime
    return await runtime.work(insights, runtime.engine)


@router.get("/api/model/visuals/{key}")
async def model_visual(key: str):
    if key not in VISUALS:
        raise ServiceError("not_found", "Model visual not found", 404)
    path = PROJECT_ROOT / "saved_models" / VISUALS[key][0]
    if not path.is_file() or path.is_symlink():
        raise ServiceError("artifact_missing", "Historical model image is unavailable", 404)
    return FileResponse(path, media_type="image/png", headers={"Cache-Control": "private, max-age=300"})
