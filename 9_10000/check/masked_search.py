#!/usr/bin/env python3
"""
Masked pattern search with captures (stand-alone, no Ghidra).

Pattern tokens:
  - Exact byte:   "AA" (two hex digits) => mask 0xFF, value 0xAA
  - Bit-masked:   "[01.0..1]" (8 chars '0','1','.') => '.' = don't care bit
  - Capture byte: "[........]" => mask 0x00 (full wildcard) and WILL BE CAPTURED

Examples:
  python masked_search.py binfile --pattern-literal "55 [01001...] 81 ec 10 01 00 00 [........]"
  python masked_search.py binfile --pattern-file pattern.txt --start 0x1000 --end 0x5000 --out hits.json
"""

import argparse
import json
import mmap
import os
import re
import sys
from typing import List, Tuple, Iterable, Dict, Any, Optional


HEX_BYTE_RE = re.compile(r"^[0-9A-Fa-f]{2}$")
BRACKET_MASK_RE = re.compile(r"^\[([01\.]{8})\]$")

class PatByte:
    __slots__ = ("value", "mask", "capture")
    def __init__(self, value: int, mask: int):
        self.value = value & 0xFF
        self.mask = mask & 0xFF
        self.capture = (self.mask == 0)

    def __repr__(self):
        return f"PatByte(value=0x{self.value:02x}, mask=0x{self.mask:02x}, cap={self.capture})"

def parse_pattern(raw: str) -> List[PatByte]:
    """
    Parse masked pattern string into a list of PatByte entries.
    Ignores unknown tokens (commas, stray punctuation, etc.).
    """
    tokens = (
        raw.replace(",", " ")
           .replace("\r", " ")
           .replace("\n", " ")
           .strip()
           .split()
    )

    out: List[PatByte] = []
    for t in tokens:
        if HEX_BYTE_RE.match(t):
            out.append(PatByte(int(t, 16), 0xFF))
            continue

        if t.startswith("[") and t.endswith("]"):
            inner = t[1:-1]
            if inner == "........":
                out.append(PatByte(0, 0x00))  # full wildcard, capture
                continue
            m = BRACKET_MASK_RE.match(t)
            if m:
                bits = m.group(1)
                mask = 0
                value = 0
                for i, c in enumerate(bits):
                    bit = 1 << (7 - i)  # MSB first
                    if c == '0':
                        mask |= bit    # value bit remains 0
                    elif c == '1':
                        mask |= bit
                        value |= bit
                    elif c == '.':
                        pass           # don't care
                    else:
                        # invalid char — ignore this token entirely
                        mask = 0
                        value = 0
                        break
                out.append(PatByte(value, mask))
                continue
        # else: ignore
    return out

def read_pattern_from_file(path: str) -> str:
    with open(path, "r", encoding="utf-8") as f:
        return f.read()

def iter_matches(mm: mmap.mmap, start: int, end: int, pattern: List[PatByte]) -> Iterable[Tuple[int, List[Tuple[int, bytes]]]]:
    """
    Slide over [start, end] (inclusive) and yield (offset, captures)
    where captures is a list of (capture_start_in_pattern, capture_bytes).
    """
    plen = len(pattern)
    if plen == 0:
        return
    # ensure end is inclusive in args, we need to stop at end - plen + 1
    limit = max(start, 0)
    stop = max(min(end, len(mm) - 1), -1)  # inclusive
    if stop - limit + 1 < plen:
        return

    view = memoryview(mm)
    pos = limit
    while pos <= stop - plen + 1:
        chunk = view[pos:pos+plen]
        # fast check
        ok = True
        for i, pb in enumerate(pattern):
            b = chunk[i]
            if (b & pb.mask) != (pb.value & pb.mask):
                ok = False
                break
        if not ok:
            pos += 1
            continue

        # build captures
        caps: List[Tuple[int, bytes]] = []
        i = 0
        while i < plen:
            while i < plen and not pattern[i].capture:
                i += 1
            if i >= plen:
                break
            cs = i
            while i < plen and pattern[i].capture:
                i += 1
            ce = i
            caps.append((cs, bytes(chunk[cs:ce])))
        yield pos, caps
        pos += 1

def bytes_to_hex(b: bytes) -> str:
    return b.hex()

def le_dwords_hex(b: bytes) -> str:
    if len(b) % 4 != 0:
        return ""
    out = []
    for i in range(0, len(b), 4):
        dw = b[i] | (b[i+1] << 8) | (b[i+2] << 16) | (b[i+3] << 24)
        out.append(f"0x{dw:08x}")
    return ", ".join(out)

def le_qwords_hex(b: bytes) -> str:
    if len(b) % 8 != 0:
        return ""
    out = []
    for i in range(0, len(b), 8):
        v = 0
        for k in range(8):
            v |= (b[i+k] & 0xFF) << (8 * k)
        out.append(f"0x{v:016x}")
    return ", ".join(out)

def main():
    ap = argparse.ArgumentParser(description="Masked pattern search with constant captures")
    ap.add_argument("binary", help="Input binary file")
    grp = ap.add_mutually_exclusive_group()
    grp.add_argument("--pattern-literal", help="Pattern string inline")
    grp.add_argument("--pattern-file", help="Path to pattern file")
    ap.add_argument("--start", help="Start offset (dec or 0xhex). Default: 0")
    ap.add_argument("--end", help="End offset inclusive (dec or 0xhex). Default: EOF-1")
    ap.add_argument("--out", help="Write JSON results to this file")
    ap.add_argument("--quiet", action="store_true", help="Suppress stdout match dump (JSON only)")
    args = ap.parse_args()

    # Resolve pattern text
    if args.pattern_file:
        raw_pattern = read_pattern_from_file(args.pattern_file)
    elif args.pattern_literal:
        raw_pattern = args.pattern_literal
    else:
        # Fall back to stdin if piped, else error
        if not sys.stdin.isatty():
            raw_pattern = sys.stdin.read()
        else:
            ap.error("Provide --pattern-literal, --pattern-file, or pipe the pattern via stdin.")

    pattern = parse_pattern(raw_pattern)
    if not pattern:
        print("Pattern parsed to zero bytes. Check syntax.", file=sys.stderr)
        sys.exit(2)

    file_size = os.path.getsize(args.binary)
    start =  0
    end = file_size - 1

    if start < 0 or end < 0 or start > end or end >= file_size:
        print(f"Invalid search range: start={start}, end={end}, file_size={file_size}", file=sys.stderr)
        sys.exit(2)

    results: List[Dict[str, Any]] = []

    with open(args.binary, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
        # Iterate matches
        for off, caps in iter_matches(mm, start, end, pattern):
            entry: Dict[str, Any] = {"offset": off, "captures": []}
            for idx, (cap_off, cap_bytes) in enumerate(caps):
                cap_info = {
                    "index": idx,
                    "pattern_offset": cap_off,
                    "length": len(cap_bytes),
                    "bytes": bytes_to_hex(cap_bytes)
                }
                if len(cap_bytes) % 4 == 0:
                    dws = le_dwords_hex(cap_bytes)
                    if dws:
                        cap_info["dwords_le"] = dws
                if len(cap_bytes) % 8 == 0:
                    qws = le_qwords_hex(cap_bytes)
                    if qws:
                        cap_info["qwords_le"] = qws
                entry["captures"].append(cap_info)
            results.append(entry)

            if not args.quiet:
                print(f"Hit @ file+0x{off:x}")
                for ci in entry["captures"]:
                    print(f"  capture[{ci['index']}] @ +0x{ci['pattern_offset']:02x} len={ci['length']}")
                    print(f"    bytes: {ci['bytes']}")
                    if "dwords_le" in ci:
                        print(f"    dwords(LE): {ci['dwords_le']}")
                    if "qwords_le" in ci:
                        print(f"    qwords(LE): {ci['qwords_le']}")

    if args.out:
        with open(args.out, "w", encoding="utf-8") as outf:
            json.dump({"matches": results}, outf, indent=2)
        if not args.quiet:
            print(f"\nWrote JSON: {args.out}")

# Assumes these helpers are defined elsewhere:
# read_pattern_from_file(), parse_pattern(), iter_matches(),
# bytes_to_hex(), le_dwords_hex(), le_qwords_hex(), to_int_offset()

def maskedPatternSearch(
    binary_path: str,
    pattern_literal: Optional[str] = None,
    pattern_file: Optional[str] = None,
    start: Optional[str] = None,
    end: Optional[str] = None,
    quiet: bool = False,
) -> Dict[str, Any]:
    """
    Programmatic equivalent of main(). Returns the match data as a dict.
    """
    # --- Resolve pattern text ---
    if pattern_file:
        raw_pattern = read_pattern_from_file(pattern_file)
    elif pattern_literal:
        raw_pattern = pattern_literal
    else:
        raise ValueError("Must provide pattern_literal, pattern_file, or pipe the pattern.")

    # --- Parse pattern ---
    pattern = parse_pattern(raw_pattern)
    if not pattern:
        raise ValueError("Pattern parsed to zero bytes. Check syntax.")

    file_size = os.path.getsize(binary_path)
    start_off = start if start else 0
    end_off = end if end else file_size - 1

    if start_off < 0 or end_off < 0 or start_off > end_off or end_off >= file_size:
        raise ValueError(f"Invalid search range: start={start_off}, end={end_off}, file_size={file_size}")

    results: List[Dict[str, Any]] = []

    # --- Perform search ---
    with open(binary_path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
        for off, caps in iter_matches(mm, start_off, end_off, pattern):
            entry: Dict[str, Any] = {"offset": off, "captures": []}
            for idx, (cap_off, cap_bytes) in enumerate(caps):
                cap_info = {
                    "index": idx,
                    "pattern_offset": cap_off,
                    "length": len(cap_bytes),
                    "bytes": bytes_to_hex(cap_bytes),
                }
                if len(cap_bytes) % 4 == 0:
                    dws = le_dwords_hex(cap_bytes)
                    if dws:
                        cap_info["dwords_le"] = dws
                if len(cap_bytes) % 8 == 0:
                    qws = le_qwords_hex(cap_bytes)
                    if qws:
                        cap_info["qwords_le"] = qws
                entry["captures"].append(cap_info)

            results.append(entry)

            if not quiet:
                print(f"Hit @ file+0x{off:x}")
                for ci in entry["captures"]:
                    print(f"  capture[{ci['index']}] @ +0x{ci['pattern_offset']:02x} len={ci['length']}")
                    print(f"    bytes: {ci['bytes']}")
                    if "dwords_le" in ci:
                        print(f"    dwords(LE): {ci['dwords_le']}")
                    if "qwords_le" in ci:
                        print(f"    qwords(LE): {ci['qwords_le']}")

    return {"matches": results}

if __name__ == "__main__":
    main()
