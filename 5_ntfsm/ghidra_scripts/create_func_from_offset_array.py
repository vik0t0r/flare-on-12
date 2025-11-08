# Create functions from an array of 4-byte file offsets
# and name them target_1..target_N.

# --- CONFIG ---
ARRAY_ADDR = 0x140c687b8   # <== VA of the array in memory
COUNT      = 0x1629c            # number of entries
MODE       = "file_offset" # "file_offset" (default) or "rva"
# -------------


from ghidra.program.model.symbol import SourceType
from ghidra.program.model.address import Address

mem = currentProgram.getMemory()
fm  = currentProgram.getFunctionManager()
image_base = currentProgram.getImageBase()

def va_from_file_offset(file_off):
    """
    Map a raw file offset to a loaded VA by consulting MemoryBlock source info.
    Works even when sections have different raw/virt layouts.
    """

    return image_base.add(file_off)


def disassemble_first(addr):
    """
    Try to ensure there's disassembly starting at 'addr'.
    If something blocks it (data/code), clear that item at the address and retry.
    """
    listing = currentProgram.getListing()
    if listing.getInstructionAt(addr) is not None:
        return  # already code

    # If there is data or mixed stuff at this address, clear that address only.
    cu = listing.getCodeUnitAt(addr)
    if cu is not None and cu.getMinAddress() == addr:
        try:
            clearListing(addr)
        except Exception as e:
            print("  clearListing failed at %s: %s" % (addr, e))

    # Try disassembling from the address
    try:
        disassemble(addr)
    except CancelledException:
        pass
    except Exception as e:
        print("  disassemble failed at %s: %s" % (addr, e))

def make_function(addr):
    """
    Create a function at 'addr' (assumes we've disassembled already).
    If a function exists, reuse it.
    """
    func = getFunctionAt(addr)
    if func is None:
        try:
            func = createFunction(addr, None)
        except Exception as e:
            # Sometimes something still blocks creation; clear and retry
            try:
                clearListing(addr)
                disassemble(addr)
                func = createFunction(addr, None)
            except Exception as e2:
                raise RuntimeError("createFunction failed at %s: %s / %s" % (addr, e, e2))
    return func

def make_or_rename(addr, name):
    func = getFunctionAt(addr)
    if func is None:
        func = createFunction(addr, name)
    else:
        func.setName(name, SourceType.USER_DEFINED)
    return func

array_addr = toAddr(ARRAY_ADDR)


for i in range(1, COUNT + 1):
    off = getInt(array_addr.add((i - 1) * 4)) & 0xffffffff
    if off == 0:
        print("Entry %02d: 0 -> skipped" % i)
        continue

    va =  image_base.add(off)
    name = "target_%02d" % (i-1)

    print("Entry %02d: offset=0x%x -> VA %s" % (i, off, va))

    # 1) Disassemble first (as requested)
    disassemble_first(va)

    # 2) Create (or get) the function
    try:
        func = make_function(va)
    except Exception as e:
        print("  ERROR creating function at %s: %s" % (va, e))
        continue

    # 3) Rename to target_XX
    try:
        func.setName(name, SourceType.USER_DEFINED)
    except Exception as e:
        print("  rename failed for %s -> %s: %s" % (va, name, e))

print("Done.")
