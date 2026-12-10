"""Build ProxyPilot.exe, replacing the previous executable."""

from __future__ import annotations

import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"
APP = "ProxyPilot"
EXE = DIST / f"{APP}.exe"
TEMP_EXE = DIST / f"{APP}-new.exe"
BACKUP = DIST / f"{APP}.exe.old"


def running_pids(executable: str) -> list[str]:
    try:
        result = subprocess.run(
            ["tasklist", "/FI", f"IMAGENAME eq {executable}", "/FO", "CSV", "/NH"],
            capture_output=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    output = result.stdout.decode("mbcs", errors="ignore")
    pids = []
    for line in output.splitlines():
        fields = [field.strip('"') for field in line.split('","')]
        if len(fields) >= 2 and fields[0].lower() == executable.lower():
            pids.append(fields[1])
    return pids


def stop_running_apps() -> bool:
    targets = {
        name: pids
        for name in (f"{APP}.exe", f"{APP}-new.exe")
        if (pids := running_pids(name))
    }
    if not targets:
        return True
    for name, pids in targets.items():
        print(f"{name} is running (PID {', '.join(pids)}).")
    answer = input(
        "Close it and rebuild? This disconnects the SSH tunnel. [y/N] "
    ).strip().lower()
    if answer not in ("y", "yes"):
        print("Build cancelled.")
        return False
    for name in targets:
        subprocess.run(
            ["taskkill", "/IM", name, "/T", "/F"],
            capture_output=True,
            timeout=10,
        )
    for _ in range(40):
        if not any(running_pids(name) for name in targets):
            return True
        time.sleep(0.25)
    print("Could not close ProxyPilot. Close it manually and try again.")
    return False


def build() -> int:
    if not stop_running_apps():
        return 1

    if TEMP_EXE.exists():
        print(f"Removing {TEMP_EXE.name}.")
        TEMP_EXE.unlink()

    if DIST.exists():
        for stale in DIST.glob(f"{APP}.exe.old*"):
            try:
                stale.unlink()
            except OSError:
                pass

    build_dir = ROOT / "build" / APP
    if build_dir.exists():
        print("Removing the previous PyInstaller build directory.")
        shutil.rmtree(build_dir, ignore_errors=True)

    moved_old = False
    if EXE.exists():
        print(f"Removing the previous {EXE.name}.")
        if BACKUP.exists():
            BACKUP.unlink()
        EXE.rename(BACKUP)
        moved_old = True

    print("Building...")
    try:
        spec_file = ROOT / f"{APP}.spec"
        if spec_file.is_file():
            cmd = [sys.executable, "-m", "PyInstaller", "--noconfirm", str(spec_file)]
        else:
            cmd = [
                sys.executable,
                "-m",
                "PyInstaller",
                "--noconfirm",
                "--clean",
                "--onefile",
                "--windowed",
                "--name",
                APP,
                "--paths",
                str(ROOT / "src"),
                "--icon",
                str(ROOT / "assets" / "proxypilot.ico"),
                "--add-data",
                f"{ROOT / 'assets' / 'proxypilot.ico'};.",
                str(ROOT / "main.py"),
            ]
        result = subprocess.run(cmd, cwd=ROOT)
        if result.returncode == 0 and EXE.exists():
            if BACKUP.exists():
                BACKUP.unlink()
            bundled_core = ROOT / "bin" / "mihomo.exe"
            dist_core = DIST / "mihomo.exe"
            if bundled_core.is_file():
                need_copy = (
                    not dist_core.is_file()
                    or dist_core.stat().st_size != bundled_core.stat().st_size
                )
                if need_copy:
                    shutil.copy2(bundled_core, dist_core)
                    print(f"Copied bundled core: {dist_core}")
            print(f"Build complete: {EXE}")
            return 0
        print("Build failed; restoring the previous executable.")
        if EXE.exists():
            EXE.unlink()
        if moved_old and BACKUP.exists():
            BACKUP.rename(EXE)
        return result.returncode or 1
    except BaseException:
        if EXE.exists():
            EXE.unlink()
        if moved_old and BACKUP.exists():
            BACKUP.rename(EXE)
        raise


def main() -> int:
    return build()


if __name__ == "__main__":
    raise SystemExit(main())
