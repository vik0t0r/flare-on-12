#!/usr/bin/env python3
"""
Collect function calls from exported function "check" and resolve both internal and external callees.

Output JSON entries:
  {
    "symbolname": str|null,   # import name, export name, or None
    "filename":   str,        # module basename that owns the callee
    "offset":     int|null    # RVA within that module (external or internal)
  }

Requirements:
  pip install pefile capstone

Usage:
  python collect_calls_check_with_rvas.py <input.dll> <out.json>
"""

import os, sys, json
from collections import deque
from typing import Dict, Tuple, Set, Optional, List

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64, CS_GRP_CALL
from capstone.x86 import X86_OP_IMM, X86_OP_MEM

from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM
from capstone.x86_const import X86_REG_RIP

from capstone.x86_const import X86_REG_RIP
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG

def mem_operand_va(pe, ins, op_index: int):
    if op_index >= len(ins.operands):
        return None
    op = ins.operands[op_index]
    if op.type != X86_OP_MEM:
        return None
    mem = op.mem
    # absolute [imm]
    if mem.base == 0 and mem.index == 0:
        return mem.disp & 0xFFFFFFFFFFFFFFFF
    # RIP-relative
    if mem.base == X86_REG_RIP:
        return ins.address + ins.size + mem.disp
    return None


def same_reg(md: Cs, reg_a: int, reg_b: int) -> bool:
    # Compare architectural register ignoring size class (e.g., rax/eax/ax/al).
    # Capstone doesn’t expose a canonical “root” reg, so we fallback to name prefix.
    if reg_a == 0 or reg_b == 0:
        return False
    na = md.reg_name(reg_a)
    nb = md.reg_name(reg_b)
    # strip size suffixes by taking trailing x for general-purpose or first char match
    # Simple heuristic: compare last letter being 'x' bucket or just compare family prefixes.
    # A robust way is mapping, but this works well enough for x86-64 GPRs.
    fam_a = na.replace('r','').replace('e','')
    fam_b = nb.replace('r','').replace('e','')
    # Fall back to exact name if weird
    return fam_a == fam_b or na == nb

def mem_va_from_operand(pe: pefile.PE, ins) -> Optional[int]:
    """
    Extract absolute memory VA from a single memory operand in ins, supporting:
      - abs mem: [imm]
      - RIP-relative: [rip+disp]
    """
    if len(ins.operands) != 1 or ins.operands[0].type != X86_OP_MEM:
        return None
    mem = ins.operands[0].mem
    # Absolute memory: base==index==0
    if mem.base == 0 and mem.index == 0:
        return mem.disp & 0xFFFFFFFFFFFFFFFF
    # RIP-relative
    if 'rip' in ins.op_str.lower():
        return ins.address + ins.size + mem.disp
    return None

def resolve_reg_indirect_call_to_iat(
    pe,
    md,
    block_insns,    # list of capstone insns in this linear block
    call_idx: int,
    iat_map,        # VA -> (dll, name, ordinal)
):
    call_ins = block_insns[call_idx]
    if len(call_ins.operands) != 1 or call_ins.operands[0].type != X86_OP_REG:
        return None
    target_reg = call_ins.operands[0].reg

    MAX_BACK = 24  # give ourselves some room
    i = call_idx - 1
    while i >= 0 and (call_idx - i) <= MAX_BACK:
        ins = block_insns[i]
        mnem = ins.mnemonic

        # We ONLY care about a MOV that writes TARGET_REG in operand 0
        if mnem == 'mov' and len(ins.operands) == 2 and ins.operands[0].type == X86_OP_REG:
            if ins.operands[0].reg == target_reg:
                # Case: mov reg, [mem]  (rip-rel IAT or absolute IAT)
                if ins.operands[1].type == X86_OP_MEM:
                    va = mem_operand_va(pe, ins, 1)
                    if va is not None:
                        # IAT map must be VA-normalized (see patch 3 below)
                        if va in iat_map:
                            return iat_map[va]
                # Case: mov reg, imm  (sometimes the IAT slot VA or a thunk VA)
                elif ins.operands[1].type == X86_OP_IMM:
                    imm = ins.operands[1].imm & 0xFFFFFFFFFFFFFFFF
                    if imm in iat_map:
                        return iat_map[imm]
                    thunk = try_thunk_to_iat(pe, imm, iat_map)
                    if thunk:
                        return thunk
                # We found the defining MOV but couldn’t resolve it → stop.
                break

        # Stop walking if we hit another strong barrier before a defining MOV
        if ins.mnemonic == 'jmp' or ins.mnemonic.startswith('ret'):
            break
        # (Don’t break on other MOVs; keep walking until we see a MOV writing target_reg)
        i -= 1

    return None


# ----------------------------- PE helpers -----------------------------

def module_basename(pe: pefile.PE, in_path: str) -> str:
    # Try a few pefile attributes across versions, then fall back to the provided path
    for attr in ("filepath", "filename"):
        val = getattr(pe, attr, None)
        if val:
            try:
                return os.path.basename(str(val))
            except Exception:
                pass
    # Some builds had pe.__data__.name, but it's not reliable (mmap has no .name)
    return os.path.basename(in_path)

def detect_arch(pe: pefile.PE):
    m = pe.FILE_HEADER.Machine
    if m == 0x8664:
        return CS_ARCH_X86, CS_MODE_64
    if m == 0x14c:
        return CS_ARCH_X86, CS_MODE_32
    raise RuntimeError(f"Unsupported machine 0x{m:x}")

def image_base(pe: pefile.PE) -> int:
    return pe.OPTIONAL_HEADER.ImageBase

def rva_to_va(pe: pefile.PE, rva: int) -> int:
    return image_base(pe) + rva

def va_to_rva(pe: pefile.PE, va: int) -> int:
    return va - image_base(pe)

def section_ranges(pe: pefile.PE, executable_only=True):
    for s in pe.sections:
        ch = s.Characteristics
        is_exec = bool(ch & 0x20000000)  # IMAGE_SCN_MEM_EXECUTE
        if (not executable_only) or is_exec:
            start = rva_to_va(pe, s.VirtualAddress)
            end = start + max(s.Misc_VirtualSize, s.SizeOfRawData)
            yield (start, end)

def va_in_exec_section(pe: pefile.PE, va: int) -> bool:
    for (start, end) in section_ranges(pe, executable_only=True):
        if start <= va < end:
            return True
    return False

def read_bytes(pe: pefile.PE, va: int, size: int) -> bytes:
    return pe.get_data(va_to_rva(pe, va), size)

# ------------------------- Imports / IAT mapping ----------------------

def build_iat_map(pe):
    out = {}
    def add_dir(entry):
        if not entry:
            return
        for mod in entry:
            dll = (mod.dll or b"").decode(errors="ignore")
            for imp in (getattr(mod, 'imports', None) or []):
                addr = getattr(imp, 'address', 0) or 0
                if addr == 0:
                    continue
                # normalize to VA (delay imports sometimes expose RVA)
                if addr < pe.OPTIONAL_HEADER.ImageBase:
                    addr = pe.OPTIONAL_HEADER.ImageBase + addr
                name = imp.name.decode(errors="ignore") if imp.name else None
                ordv = getattr(imp, 'ordinal', None)
                out[addr] = (dll, name, ordv)
    add_dir(getattr(pe, 'DIRECTORY_ENTRY_IMPORT', None))
    add_dir(getattr(pe, 'DIRECTORY_ENTRY_DELAY_IMPORT', None))
    return out
# -------------------------- Export maps & resolve ---------------------

def export_va_to_name_map(pe: pefile.PE) -> Dict[int, str]:
    m = {}
    if not hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
        return m
    for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        if sym.name:
            m[rva_to_va(pe, sym.address)] = sym.name.decode(errors="ignore")
    return m

def find_export_va(pe: pefile.PE, name: str) -> Optional[int]:
    if not hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
        return None
    for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        if sym.name and sym.name.decode(errors="ignore") == name:
            return rva_to_va(pe, sym.address)
    return None

# Cache for external DLLs and their export maps
class ExtCache:
    def __init__(self, folder: str):
        self.folder = folder
        self.pe_by_path: Dict[str, pefile.PE] = {}
        # export maps: by name and by ordinal
        self.name_map_by_path: Dict[str, Dict[str, int]] = {}
        self.ord_map_by_path: Dict[str, Dict[int, int]] = {}
        self._path_cache: Dict[str, Optional[str]] = {}  # dll name -> resolved path (or None)

    def _resolve_dll_path(self, dll_name: str) -> Optional[str]:
        """
        Find the DLL in self.folder, case-insensitive, trying common variants.
        """
        if dll_name in self._path_cache:
            return self._path_cache[dll_name]

        want_base = os.path.basename(dll_name)
        candidates = [want_base, want_base.lower(), want_base.upper()]
        # Also try stripping any API-set redirection suffixes; but primarily rely on exact name in folder.

        # enumerate folder files once
        try:
            files = os.listdir(self.folder)
        except FileNotFoundError:
            files = []

        lower_map = {f.lower(): f for f in files}
        path = None
        for c in candidates:
            f = lower_map.get(c.lower())
            if f:
                path = os.path.join(self.folder, f)
                break

        self._path_cache[dll_name] = path
        return path

    def _load_pe(self, path: str) -> pefile.PE:
        if path in self.pe_by_path:
            return self.pe_by_path[path]
        pe = pefile.PE(path, fast_load=False)
        try:
            pe.parse_data_directories()
        except Exception:
            pass
        self.pe_by_path[path] = pe
        return pe

    def _build_export_maps(self, pe: pefile.PE) -> Tuple[Dict[str, int], Dict[int, int]]:
        name_map: Dict[str, int] = {}
        ord_map: Dict[int, int] = {}
        if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
            for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                rva = sym.address
                if sym.name:
                    name_map[sym.name.decode(errors="ignore")] = rva
                ord_map[sym.ordinal] = rva
        return name_map, ord_map

    def _ensure_maps(self, path: str):
        if path not in self.name_map_by_path:
            pe = self._load_pe(path)
            nmap, omap = self._build_export_maps(pe)
            self.name_map_by_path[path] = nmap
            self.ord_map_by_path[path] = omap

    def resolve_export_rva(self, dll_name: str, func_name: Optional[str], ordinal: Optional[int]) -> Tuple[Optional[str], Optional[int], Optional[str]]:
        """
        Resolve export RVA in a DLL in our folder. Returns (resolved_path_basename, rva, forwarder_string_if_any)
        If the export is forwarded, rva is None and forwarder is like "KERNELBASE.SleepEx".
        """
        path = self._resolve_dll_path(dll_name)
        if not path:
            return None, None, None
        self._ensure_maps(path)
        nmap = self.name_map_by_path[path]
        omap = self.ord_map_by_path[path]
        pe_ext = self.pe_by_path[path]

        if func_name and func_name in nmap:
            rva = nmap[func_name]
        elif ordinal is not None and ordinal in omap:
            rva = omap[ordinal]
        else:
            return os.path.basename(path), None, None

        # Handle forwarded export (address falls in export directory forwarder table)
        # pefile exposes forwarder strings via symbol.forwarder. Build a reverse lookup:
        fwd = None
        if hasattr(pe_ext, 'DIRECTORY_ENTRY_EXPORT'):
            for sym in pe_ext.DIRECTORY_ENTRY_EXPORT.symbols:
                if (sym.name and func_name and sym.name.decode(errors="ignore") == func_name) or \
                   (ordinal is not None and sym.ordinal == ordinal):
                    if sym.forwarder:
                        fwd = sym.forwarder.decode(errors="ignore")
                    break

        return os.path.basename(path), rva if not fwd else None, fwd

    def resolve_forwarder_chain(self, forwarder: str) -> Tuple[Optional[str], Optional[int]]:
        """
        Resolve a forwarder like "KERNELBASE.SleepEx" (or "API-MS-Win-Core-...#123").
        Returns (basename, rva) or (None, None) if not resolvable.
        """
        # Parse "DLL.Func" or "DLL.#Ordinal"
        if '.' not in forwarder:
            return None, None
        dll, sym = forwarder.split('.', 1)
        # Ensure it ends with .dll
        if not dll.lower().endswith('.dll'):
            dll = dll + '.dll'

        func_name = None
        ordinal = None
        if sym.startswith('#'):
            try:
                ordinal = int(sym[1:], 10)
            except ValueError:
                return None, None
        else:
            func_name = sym

        base, rva, fwd2 = self.resolve_export_rva(dll, func_name, ordinal)
        if base is None:
            return None, None
        if fwd2:
            # Recurse
            return self.resolve_forwarder_chain(fwd2)
        return base, rva

# --------------------- Disassembly & call analysis --------------------

def make_disassembler(pe: pefile.PE) -> Cs:
    arch, mode = detect_arch(pe)
    md = Cs(arch, mode)
    md.detail = True
    return md

def is_ret(ins) -> bool:
    return ins.mnemonic.startswith('ret')

def is_unconditional_jmp(ins) -> bool:
    return ins.mnemonic == 'jmp'

def branch_targets_x86(ins) -> Set[int]:
    s = set()
    if len(ins.operands) == 1 and ins.operands[0].type == X86_OP_IMM:
        s.add(ins.operands[0].imm)
    return s

def rip_mem_target(ins) -> Optional[int]:
    for op in ins.operands:
        if op.type == X86_OP_MEM and 'rip' in ins.op_str.lower():
            return ins.address + ins.size + op.mem.disp
    return None

def resolve_call_iat(pe: pefile.PE, ins, iat_map: Dict[int, Tuple[str, Optional[str], Optional[int]]]) -> Optional[Tuple[str, Optional[str], Optional[int]]]:
    # call [abs] on x86
    if len(ins.operands) == 1 and ins.operands[0].type == X86_OP_MEM:
        mem = ins.operands[0].mem
        if mem.base == 0 and mem.index == 0:
            addr = (mem.disp & 0xFFFFFFFFFFFFFFFF)
            return iat_map.get(addr)
    # call qword ptr [rip+disp] on x64
    m = rip_mem_target(ins)
    if m is not None and m in iat_map:
        return iat_map[m]
    return None

def try_thunk_to_iat(pe: pefile.PE, target_va: int, iat_map: Dict[int, Tuple[str, Optional[str], Optional[int]]]) -> Optional[Tuple[str, Optional[str], Optional[int]]]:
    stub = read_bytes(pe, target_va, 16)
    if not stub:
        return None
    md = make_disassembler(pe)
    for ins in md.disasm(stub, target_va):
        if ins.mnemonic == 'jmp':
            imp = resolve_call_iat(pe, ins, iat_map)
            if imp:
                return imp
        break
    return None

# ---------------------------- Collection ------------------------------

def collect_calls(
    pe: pefile.PE,
    start_va: int,
    iat_map: Dict[int, Tuple[str, Optional[str], Optional[int]]],
    exports_by_va: Dict[int, str],
    ext_cache: ExtCache,
    this_filename: str,
    max_block_bytes: int = 16512,
) -> List[dict]:

    md = make_disassembler(pe)
    visited: Set[int] = set()
    queue: deque[int] = deque([start_va])

    # Keep first-seen only, but preserve original (call-site) order
    seen_call_sites: Set[int] = set()  # call-site RVAs we’ve already recorded
    ordered: List[Tuple[int, str, Optional[int], Optional[str]]] = []  # (call_site_rva, filename, offset, symbolname)

    while queue:
        addr = queue.popleft()
        if addr in visited:
            continue
        visited.add(addr)
        if not va_in_exec_section(pe, addr):
            continue

        code = read_bytes(pe, addr, max_block_bytes)
        if not code:
            continue

        # Disassemble into a list so we can look backwards
        block_insns = list(md.disasm(code, addr))
        if not block_insns:
            continue

        # We still need to detect block end and enqueue fallthrough/branches,
        # so iterate with index.
        i = 0
        while i < len(block_insns):
            ins = block_insns[i]
            call_site_rva = va_to_rva(pe, ins.address)

            #if ins.group(CS_GRP_CALL) and len(ins.operands) == 1 and ins.operands[0].type == X86_OP_REG:
            #    if not imp:
            #        print(f"[dbg] missed reg-call @0x{ins.address:x}: {ins.mnemonic} {ins.op_str}")

            if ins.group(CS_GRP_CALL):
                imp = resolve_call_iat(pe, ins, iat_map)
                if not imp and len(ins.operands) == 1 and ins.operands[0].type == X86_OP_REG:
                    imp = resolve_reg_indirect_call_to_iat(pe, md, block_insns, i, iat_map)

                # NEW: handle 'call rax' / 'call rcx' etc.
                if not imp and len(ins.operands) == 1 and ins.operands[0].type == X86_OP_REG:
                    imp = resolve_reg_indirect_call_to_iat(pe, md, block_insns, i, iat_map)

                if imp:
                    dll, name, ordv = imp
                    base, rva, fwd = ext_cache.resolve_export_rva(dll, name, ordv)
                    if fwd:
                        base, rva = ext_cache.resolve_forwarder_chain(fwd)

                    final_name = name or (f"ord{ordv}" if ordv is not None else None)
                    final_file = base or dll
                    if call_site_rva not in seen_call_sites:
                        seen_call_sites.add(call_site_rva)
                        ordered.append((call_site_rva, final_file, rva, final_name))
                    i += 1
                    continue

                else:
                    # Direct internal/thunk path you already had:
                    for t in branch_targets_x86(ins):
                        if va_in_exec_section(pe, t):
                            rva = va_to_rva(pe, t)
                            sym = exports_by_va.get(t)
                            if call_site_rva not in seen_call_sites:
                                seen_call_sites.add(call_site_rva)
                                ordered.append((call_site_rva, this_filename, rva, sym))
                            #queue.append(t)
                        else:
                            t_imp = try_thunk_to_iat(pe, t, iat_map)
                            if t_imp:
                                dll, name, ordv = t_imp
                                base, rva, fwd = ext_cache.resolve_export_rva(dll, name, ordv)
                                if fwd:
                                    base, rva = ext_cache.resolve_forwarder_chain(fwd)

                                rva = va_to_rva(pe, t)
                                sym = exports_by_va.get(t)
                                if call_site_rva not in seen_call_sites:
                                    seen_call_sites.add(call_site_rva)
                                    ordered.append((call_site_rva, this_filename, rva, sym))

            # --- CFG handling (same logic as before), but using block_insns ---
            if ins.mnemonic.startswith('j') and ins.mnemonic != 'jmp':
                for t in branch_targets_x86(ins):
                    if va_in_exec_section(pe, t):
                        queue.append(t)
                # fallthrough continues
            elif ins.mnemonic == 'jmp':
                for t in branch_targets_x86(ins):
                    if va_in_exec_section(pe, t):
                        queue.append(t)
                break
            elif is_ret(ins):
                break

            i += 1
    # Finalize: order strictly by call-site RVA
    ordered.sort(key=lambda x: x[0])

    # Emit JSON entries in DLL/text order
    out: List[dict] = []
    for call_site_rva, filename, offset, symbolname in ordered:
        out.append({
            "symbolname": symbolname,
            "filename": filename,
            "offset": int(offset) if offset is not None else None
        })
    return out

# -------------------------------- Main --------------------------------

def main(in_path: str, out_path: str):
    folder = os.path.dirname(os.path.abspath(in_path))
    pe = pefile.PE(in_path, fast_load=False)
    try:
        pe.parse_data_directories()
    except Exception:
        pass

    start_va = find_export_va(pe, "_Z5checkPh")
    if start_va is None:
        print('Export "check" not found.', file=sys.stderr)
        sys.exit(2)

    iat_map = build_iat_map(pe)
    exports_by_va = export_va_to_name_map(pe)
    ext_cache = ExtCache(folder)

    this_filename = module_basename(pe, in_path)          # <-- use helper
    calls = collect_calls(pe, start_va, iat_map, exports_by_va, ext_cache, this_filename)

    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(calls, f, indent=2)

    #print(f"Wrote {len(calls)} entries to {out_path}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Usage: python calls_from_check.py <path_to_dll> otuput")
        sys.exit(1)
    main(sys.argv[1], sys.argv[2])