#!/usr/bin/env python3
"""Build script for the Sentinel backend (pure C11).

Usage:
    python engine/build.py            # build the program and the tests (-O2)
    python engine/build.py --test     # build, then run the tests
    python engine/build.py --debug    # -O0 -g, with undefined-behaviour checks

Compiler selection (first that works):
    1. $CC
    2. gcc / clang / cc on PATH
    3. Zig's C compiler from the project's .venv, or from this Python
       (pip install ziglang), for machines without a toolchain
engine/build.cmd (Windows, no Python needed) and CMakeLists.txt do the same job.
"""
import os
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BUILD = ROOT / "build"
EXE = ".exe" if os.name == "nt" else ""


def find_compiler():
    if os.environ.get("CC"):
        return os.environ["CC"].split()
    for c in ("gcc", "clang", "cc"):
        if shutil.which(c):
            return [c]
    for zig in (ROOT.parent / ".venv").glob("**/site-packages/ziglang/zig" + EXE):
        return [str(zig), "cc"]
    try:
        subprocess.run([sys.executable, "-m", "ziglang", "version"], check=True, capture_output=True)
        return [sys.executable, "-m", "ziglang", "cc"]
    except (OSError, subprocess.CalledProcessError):
        sys.exit("No C compiler found. Install gcc or clang, or run: pip install ziglang")


def run(cmd):
    r = subprocess.run([str(c) for c in cmd])
    if r.returncode != 0:
        sys.exit(r.returncode)


def main():
    debug = "--debug" in sys.argv
    cc = find_compiler()
    print("compiler:", " ".join(cc))
    out = BUILD / "debug" if debug else BUILD
    out.mkdir(parents=True, exist_ok=True)
    sanitize = ["-fsanitize=undefined"] if debug else []
    flags = ["-std=c11", "-pedantic", "-Wall", "-Wextra", "-I", ROOT / "include"]
    flags += (["-O0", "-g"] if debug else ["-O2"]) + sanitize
    libs = ["-lws2_32"] if os.name == "nt" else ["-lm"]

    headers = [*(ROOT / "include" / "sentinel").glob("*.h"), *(ROOT / "tests").glob("*.h")]
    newest_header = max(h.stat().st_mtime for h in headers)
    engine = sorted((ROOT / "src").glob("*.c"))
    tests = sorted((ROOT / "tests").glob("*.c"))
    objects, commands = {}, []
    for src in engine + tests:
        obj = objects[src] = out / f"{src.stem}.o"
        if not obj.exists() or obj.stat().st_mtime < max(src.stat().st_mtime, newest_header):
            commands.append([*cc, *flags, "-c", src, "-o", obj])
    with ThreadPoolExecutor(min(8, os.cpu_count() or 1)) as pool:
        codes = list(pool.map(lambda c: subprocess.run([str(x) for x in c]).returncode, commands))
    if any(codes):
        sys.exit(1)

    core = [objects[s] for s in engine if s.stem != "main"]
    program, test_program = out / f"sentinel_engine{EXE}", out / f"sentinel_tests{EXE}"
    run([*cc, *sanitize, *core, out / "main.o", "-o", program, *libs])
    run([*cc, *sanitize, *core, *(objects[s] for s in tests), "-o", test_program, *libs])
    print("built:", program)
    if "--test" in sys.argv:
        run([test_program])


if __name__ == "__main__":
    main()
