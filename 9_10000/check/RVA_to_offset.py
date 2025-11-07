#!/usr/bin/env python3
import json
import sys
from pathlib import Path
import pefile
from tqdm import tqdm
import os

def rva_to_file_offset_safe(pe, rva):
    try:
        return pe.get_offset_from_rva(rva)
    except pefile.PEFormatError:
        return None

def dump_symbols(pe_path, out_json):
    pe = pefile.PE(pe_path, fast_load=True)
    # Make sure directories we need are parsed:
    pe.parse_data_directories(
        directories=[
            pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT'],
            pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT'],
        ]
    )

    image_base = pe.OPTIONAL_HEADER.ImageBase
    rows = []

    # --- Exports ---
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            name = (sym.name.decode('utf-8', 'replace') if sym.name else f"ord_{sym.ordinal}")
            rva = sym.address
            va = image_base + rva
            file_off = rva_to_file_offset_safe(pe, rva)
            row = {
                "type": "export",
                "name": name,
                "virtual_address": f"0x{va:x}",
                "file_offset": (None if file_off is None else f"0x{file_off:x}")
            }
            if getattr(sym, "forwarder", None):
                row["forwarded_to"] = sym.forwarder.decode('utf-8', 'replace')
                row["file_offset"] = None  # forwarders are strings, not code bytes
            rows.append(row)

    # Write JSON
    Path(out_json).parent.mkdir(parents=True, exist_ok=True)
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(rows, f, indent=2, ensure_ascii=False)

    #print(f"Wrote {len(rows)} symbols to {out_json}")
    return len(rows)


def int_to_dll_path(path, n):
    dll_name = f"{n:04d}.DLL"
    return os.path.join(path, dll_name)

def int_to_json_path(path, n):
    dll_name = f"{n:04d}.json"
    return os.path.join(path, dll_name)

def _out_path_for(in_path: str, out_dir: str) -> str:
    base = os.path.splitext(os.path.basename(in_path))[0]
    return os.path.join(out_dir, base + ".json")

def main():
    folder = Path("/home/victor/Documents/flare-on12/09/resources")
    files = list(folder.glob("*"))   # only top-level


    # Filter only files (exclude directories)
    files = [f for f in files if f.is_file()]
    total = 0
    for file in tqdm(files, desc="Processing files", unit="file"):
        rows = dump_symbols(file, _out_path_for(file, "./rva_to_offset"))
        total += rows

    print(f"Wrote {total} symbols")



if __name__ == "__main__":
    main()
