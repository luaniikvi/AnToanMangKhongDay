"""Build a fresh portable desktop ZIP with the project venv. Never zip a used installation."""

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from backend.app.config import DEMO_CSV

TOOLS = ROOT / "work/pack-tools"
APP = "WiFi Sentinel AI"
ZIP = "WiFi-Sentinel-AI-Windows-x64.zip"
DEMO = DEMO_CSV.relative_to(ROOT).as_posix()
# Pin the published benchmark. Other evaluations may contain local details.
BENCHMARK = "work/awid-test-search/20261212-145359/evaluation.json"
MODELS = ["saved_models/wifi_ids_lgbm.pkl", "saved_models/model_features.pkl"]


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def notices(folder):
    site = ROOT / ".venv/Lib/site-packages"
    folder.mkdir(exist_ok=True)
    for info in site.glob("*.dist-info"):
        if info.name.startswith(("pytest-", "pip-", "pluggy-", "iniconfig-")):
            continue
        for item in info.iterdir():
            if item.name.lower().startswith(("license", "copying", "notice")):
                target = folder / info.stem / item.name
                target.parent.mkdir(parents=True, exist_ok=True)
                if item.is_file():
                    shutil.copyfile(item, target)
                else:
                    shutil.copytree(item, target, dirs_exist_ok=True)
    shutil.copyfile(Path(sys.base_prefix) / "LICENSE.txt", folder / "Python.txt")
    for name in ("LGPL-3.0.txt", "GPL-3.0.txt"):
        shutil.copyfile(TOOLS / "notices" / name, folder / name)
    shutil.copyfile(
        next(TOOLS.glob("pyinstaller-*.dist-info/licenses/COPYING.txt")), folder / "PyInstaller.txt"
    )


def package(out, before):
    app = out / APP
    content = app / "_internal"
    for path in [*MODELS, DEMO, "backend/app/core/data/awid2_schema.json"]:
        if digest(ROOT / path) != digest(content / path):
            raise RuntimeError(f"Content mismatch: {path}")
    if before != [digest(ROOT / file) for file in MODELS]:
        raise RuntimeError("Model artifacts changed")
    for path in [
        "python313.dll",
        "lightgbm/bin/lib_lightgbm.dll",
        "PySide6/Qt6Widgets.dll",
        "PySide6/plugins/platforms/qwindows.dll",
        "desktop/assets/sentinel.ico",
        "backend/app/database/schema.sql",
    ]:
        if not (content / path).is_file():
            raise FileNotFoundError(path)
    if not (app / f"{APP}.exe").is_file() or (content / "runtime").exists():
        raise RuntimeError("Expected an unused, complete installation")
    # Windows may already have these in System32 on the build machine. LightGBM
    # and Qt still need them on a PC with no development tools installed.
    for dll in (
        "msvcp140.dll",
        "msvcp140_1.dll",
        "msvcp140_2.dll",
        "vcomp140.dll",
        "vcruntime140.dll",
        "vcruntime140_1.dll",
    ):
        if not (content / dll).exists():
            shutil.copyfile(ROOT / ".venv/Lib/site-packages/PySide6" / dll, content / dll)
    notices(content / "licenses")
    (app / "DOC-TRUOC.txt").write_text(
        (ROOT / "docs/WINDOWS_PORTABLE.txt").read_text(encoding="utf-8"), encoding="utf-8-sig"
    )
    entries = []
    for path in sorted(app.rglob("*")):
        name = path.relative_to(app)
        if path.is_symlink() or path.is_junction() or not path.resolve().is_relative_to(app.resolve()):
            raise RuntimeError(f"Link inside package: {name}")
        if path.is_dir():
            continue
        if path.suffix.lower() in {".sqlite", ".sqlite3", ".db", ".pcap", ".pcapng", ".log"} or (
            "work" in name.parts and name.as_posix() not in {"_internal/" + DEMO, "_internal/" + BENCHMARK}
        ):
            raise RuntimeError(f"Unexpected private data: {name}")
        entries.append(path)
    archive = out / ZIP
    with ZipFile(archive, "x", ZIP_DEFLATED, compresslevel=4) as z:
        for path in entries:
            z.write(path, path.relative_to(out))
    checksum = digest(archive)
    (out / (ZIP + ".sha256")).write_text(f"{checksum}  {ZIP}\n", encoding="ascii")
    print(archive, archive.stat().st_size, "bytes,", len(entries), "files,", checksum)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "dist/Windows-x64")
    parser.add_argument(
        "--archive-only", action="store_true", help="Use a clean, never launched PyInstaller build"
    )
    args = parser.parse_args()
    output = args.output.resolve()
    if not output.is_relative_to(ROOT / "dist") or (output / ZIP).exists():
        parser.error("Use a new directory below dist/")
    hashes = [digest(ROOT / file) for file in MODELS]
    if not args.archive_only:
        if (output / APP).exists():
            parser.error("Refusing to overwrite a previous build")
        temp = ROOT / "work/server-temp"
        temp.mkdir(parents=True, exist_ok=True)
        env = dict(
            os.environ,
            PYTHONPATH=str(TOOLS),
            PYTHONDONTWRITEBYTECODE="1",
            PYINSTALLER_CONFIG_DIR=str(ROOT / "work/pyinstaller-cache"),
            TEMP=str(temp),
            TMP=str(temp),
            TMPDIR=str(temp),
        )
        subprocess.run(
            [
                sys.executable,
                "-B",
                "-m",
                "PyInstaller",
                "--workpath",
                "work/win-portable",
                "--distpath",
                str(output),
                "scripts/windows.spec",
            ],
            env=env,
            cwd=ROOT,
            check=True,
        )
    package(output, hashes)
