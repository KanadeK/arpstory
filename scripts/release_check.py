from __future__ import annotations

import compileall
import os
import subprocess
import sys
import tempfile
import zipapp
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"


def run(command: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    print("$", " ".join(command))
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(SRC) + os.pathsep + environment.get("PYTHONPATH", "")
    return subprocess.run(command, cwd=ROOT, text=True, check=check, env=environment)


def main() -> int:
    if not compileall.compile_dir(str(SRC), quiet=1):
        raise SystemExit("compileall failed")
    run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"])
    with tempfile.TemporaryDirectory() as directory:
        demo = Path(directory) / "demo"
        run([sys.executable, "-m", "arpstory", "demo", "--output-dir", str(demo)])
        if not (demo / "report.json").exists() or not (demo / "report.html").exists():
            raise SystemExit("demo did not produce all reports")
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    archive = dist / "arpstory-0.1.0.pyz"
    if archive.exists():
        archive.unlink()
    zipapp.create_archive(str(SRC), str(archive), interpreter="/usr/bin/env python3")
    run([sys.executable, str(archive), "--version"])
    print(f"release check passed: {archive}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
