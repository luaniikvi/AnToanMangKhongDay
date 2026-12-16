# PyInstaller onedir build. Run via scripts/package_windows.py.
import json
import sys
from pathlib import Path
from PyInstaller.utils.hooks import collect_data_files, collect_dynamic_libs, copy_metadata

root = Path(SPECPATH).parent
sys.path.insert(0, str(root))
from scripts.package_windows import BENCHMARK, DEMO, MODELS

assets = [
    "desktop/assets", "backend/app/static", "backend/app/database/schema.sql",
    "backend/app/core/data/awid2_schema.json",
    *MODELS,
    "saved_models/training_meta.json", "saved_models/confusion_matrix.png",
    "saved_models/feature_importance.png",
    DEMO,
]
datas = [(str(root / item), item if (root / item).is_dir() else str(Path(item).parent))
         for item in assets]
datas += collect_data_files("lightgbm", includes=["VERSION.txt"])
# Only carry public metrics and provenance. Original evaluation contains local paths.
benchmark = Path(BENCHMARK)
report = json.loads((root / benchmark).read_text(encoding="utf-8"))
public = {k: report[k] for k in ("status", "scope", "provenance_declaration",
          "independence_verified", "artifact_sha256_after", "metrics")}
summary = Path(workpath) / "evaluation.json"
summary.parent.mkdir(parents=True, exist_ok=True)
summary.write_text(json.dumps(public), encoding="utf-8")
datas.append((str(summary), str(benchmark.parent)))
for module in ("lightgbm", "scikit-learn", "uvicorn", "websockets", "fastapi"):
    datas += copy_metadata(module)
# Avoid scripts/desktop.py shadowing the desktop package in PyInstaller's import graph.
entry = Path(workpath) / "sentinel_entry.py"
entry.write_bytes((root / "scripts/desktop.py").read_bytes())
a = Analysis([str(entry)], pathex=[str(root)],
    datas=datas, binaries=collect_dynamic_libs("lightgbm"),
    hiddenimports=["desktop.qt_app", "backend.app.main",
        "uvicorn.lifespan.on", "uvicorn.loops.asyncio",
        "uvicorn.protocols.http.h11_impl", "uvicorn.protocols.websockets.websockets_sansio_impl",
        "websockets.sync.client", "sklearn.preprocessing._label", "sklearn.utils._cython_blas",
        "PySide6.QtSvg", "anyio._backends._asyncio"],
    excludes=["tkinter", "pytest", "matplotlib", "seaborn", "IPython", "sphinx"])
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="WiFi Sentinel AI",
          icon=str(root / "desktop/assets/sentinel.ico"), console=False, upx=False)
coll = COLLECT(exe, a.binaries, a.datas, name="WiFi Sentinel AI", upx=False)
