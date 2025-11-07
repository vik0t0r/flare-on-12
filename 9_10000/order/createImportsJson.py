#!/usr/bin/env python3
"""
Collect imports between 4-digit DLLs using pefile.

- Only process files named like ####.dll
- For each, include only imported DLLs also matching that pattern
- Writes a JSON mapping of { "0034.dll": ["0001.dll", "0042.dll"], ... }

Requires: pip install pefile
"""

import os
import re
import json
import pefile
from pefile import PEFormatError
from concurrent.futures import ThreadPoolExecutor, as_completed
from tqdm import tqdm

# ========================
# CONFIGURATION VARIABLES
# ========================

INPUT_DIR = "/home/victor/Documents/flare-on12/09/resources"
OUTPUT_JSON = "./imports.json"
THREADS = 8                # 0 = auto (use all cores)
EXISTING_ONLY = False       # if True, keep only imports that also exist as 4-digit DLLs in INPUT_DIR

# ========================

PATTERN = re.compile(r'^\d{4}\.dll$', re.IGNORECASE)


def is_4digit_dll(name):
    return bool(PATTERN.match(name))


def find_candidate_dlls(root):
    dlls = []
    for dirpath, _, filenames in os.walk(root):
        for fn in filenames:
            if is_4digit_dll(fn):
                dlls.append(os.path.join(dirpath, fn))
    return dlls


def read_imports(path):
    """Return list of imported DLL names, or [] on failure."""
    try:
        pe = pefile.PE(path, fast_load=True)
    except PEFormatError:
        return []
    except Exception:
        return []

    try:
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']]
        )
    except Exception:
        return []
    finally:
        try:
            pe.close()
        except Exception:
            pass

    names = []
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = entry.dll
        if isinstance(dll, bytes):
            dll = dll.decode("ascii", "ignore")
        names.append(dll)

    # dedupe case-insensitively
    seen = {}
    for n in names:
        if n:
            seen.setdefault(n.lower(), n)
    return list(seen.values())





def main():
    input_dir = os.path.abspath(INPUT_DIR)
    out_json = os.path.abspath(OUTPUT_JSON)

    if not os.path.isdir(input_dir):
        print(f"[!] Input directory not found: {input_dir}")
        return

    dll_paths = find_candidate_dlls(input_dir)
    present_lc = {os.path.basename(p).lower() for p in dll_paths}

    print(f"[*] Found {len(dll_paths)} candidate DLLs in {input_dir}")

    max_workers = THREADS if THREADS > 0 else None
    results = {}

    with tqdm(total=10000) as pbar:

        def process_one(path, present_lc):
            base = os.path.basename(path)
            imports = read_imports(path)
            filtered = [n for n in imports if is_4digit_dll(n)]

            if EXISTING_ONLY:
                filtered = [n for n in filtered if n.lower() in present_lc]

            uniq = {}
            for n in filtered:
                uniq.setdefault(n.lower(), n)
            pbar.update(1)
            return base, sorted(uniq.values(), key=lambda s: s.lower())

        with ThreadPoolExecutor(max_workers=max_workers) as ex:
            jobs = [ex.submit(process_one, p, present_lc) for p in dll_paths]
            for job in as_completed(jobs):
                try:
                    base, imports = job.result()
                    results[base] = imports
                except Exception as e:
                    print(f"[WARN] Worker failed: {e}")

        os.makedirs(os.path.dirname(out_json) or ".", exist_ok=True)
        tmp = out_json + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(dict(sorted(results.items(), key=lambda kv: kv[0].lower())),
                      f, indent=2, ensure_ascii=False)
        os.replace(tmp, out_json)

    print(f"[OK] Wrote {len(results)} entries to {out_json}")


if __name__ == "__main__":
    main()
