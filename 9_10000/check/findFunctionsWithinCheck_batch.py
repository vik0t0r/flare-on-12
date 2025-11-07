#!/usr/bin/env python3
"""
Batch runner for findFunctionsWithinCheck.main()

Usage:
  python findFunctionsWithinCheck_batch.py /path/to/in_dir /path/to/out_dir
"""

import argparse
import os
import sys
import traceback
from multiprocessing import Pool
from tqdm import tqdm  # pip install tqdm

# Module that exposes: main(in_path: str, out_path: str)
MODULE_NAME = "findFunctionsWithinCheck"


# ---------------------- Worker plumbing ----------------------

def _import_analyzer(module_name: str):
    mod = __import__(module_name)
    if not hasattr(mod, "main"):
        raise AttributeError(f"Module '{module_name}' has no 'main(in_path, out_path)'")
    return mod

def _worker_call(module_name: str, in_path: str, out_path: str) -> tuple[str, bool, str]:
    """
    Top-level worker function. Must be picklable (no lambdas/closures).
    Returns (filename, success, message).
    """
    try:
        analyzer = _import_analyzer(module_name)
        analyzer.main(in_path, out_path)  # call user's existing main()
        return (os.path.basename(in_path), True, "")
    except SystemExit as se:
        # Don't crash the whole batch if user's main() sys.exit()
        return (os.path.basename(in_path), False, f"SystemExit({se.code})")
    except Exception as e:
        tb = traceback.format_exc(limit=3)
        return (os.path.basename(in_path), False, f"{e}\n{tb}")

def _worker_run(args: tuple[str, str, str]) -> tuple[str, bool, str]:
    """
    Small adapter so we can pass a single tuple to imap_unordered.
    Keeps everything picklable (no partials/lambdas in the pool).
    """
    module_name, in_path, out_path = args
    return _worker_call(module_name, in_path, out_path)


# ---------------------- Batch driver ----------------------

def _list_dlls(in_dir: str):
    dlls = []
    with os.scandir(in_dir) as it:
        for entry in it:
            if entry.is_file() and entry.name.lower().endswith(".dll"):
                dlls.append(entry.path)
    dlls.sort()
    return dlls

def _ensure_out_dir(out_dir: str):
    os.makedirs(out_dir, exist_ok=True)

def _out_path_for(in_path: str, out_dir: str) -> str:
    base = os.path.splitext(os.path.basename(in_path))[0]
    return os.path.join(out_dir, base + ".json")

# --------------------------- Main -----------------------------

def main():
    in_dir = "/home/victor/Documents/flare-on12/09/resources"
    out_dir = "./function_calls"
    module_name = "findFunctionsWithinCheck"
    workers = 10
    chunksize = 2

    if not os.path.isdir(in_dir):
        print(f"[!] Input directory not found: {in_dir}", file=sys.stderr)
        sys.exit(2)

    _ensure_out_dir(out_dir)
    dlls = _list_dlls(in_dir)


    if not dlls:
        print(f"[!] No .DLL files found in: {in_dir}", file=sys.stderr)
        sys.exit(3)

    # Prepare task tuples: (module_name, input_path, output_path)
    tasks = [(module_name, p, _out_path_for(p, out_dir)) for p in dlls if not os.path.exists(_out_path_for(p, out_dir))]
    failures = []
    print(len(tasks))

    print(f"[+] Processing {len(tasks)} DLL files using {workers} cores...\n")

    with Pool(processes=workers) as pool:
        it = pool.imap_unordered(_worker_run, tasks, chunksize=chunksize)
        with tqdm(total=len(tasks), desc="Analyzing DLLs", unit="file", ncols=100) as pbar:
            for fname, ok, msg in it:
                if not ok:
                    failures.append((fname, msg))
                pbar.update(1)

    print(f"\n[+] Completed: {len(tasks) - len(failures)}/{len(tasks)} files.")
    if failures:
        print("[!] Failures:")
        for fname, msg in failures:
            first_line = msg.splitlines()[0] if msg else ""
            print(f"  - {fname}: {first_line}")


if __name__ == "__main__":
    main()