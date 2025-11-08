#@category Functions
# Marks functions with fewer than N instructions as inline.
# Adjust INSTR_THRESHOLD as needed.

from ghidra.util import Msg

INSTR_THRESHOLD = 6  # "less than 5" means 0..4 instructions

program   = currentProgram
listing   = program.getListing()
fm        = program.getFunctionManager()
monitor   = getMonitor()

marked = 0
scanned = 0

tx = program.startTransaction("Mark small functions inline")
try:
    funcs = fm.getFunctions(True)  # forward order
    for func in funcs:
        if monitor.isCancelled():
            break
        scanned += 1

        # Skip functions we can't or shouldn't mark
        if func is None or func.isExternal() or func.isThunk():
            continue
        body = func.getBody()
        if body is None:
            continue

        # Count up to the threshold (early-out for speed)
        count = 0
        it = listing.getInstructions(body, True)
        while it.hasNext() and count < INSTR_THRESHOLD:
            it.next()
            count += 1

        if count < INSTR_THRESHOLD and count > 1:
            if not func.isInline():
                func.setInline(True)
                marked += 1
except Exception as e:
    Msg.showError(None, None, "Inline Marking Error", str(e))
finally:
    program.endTransaction(tx, True)

print("Scanned functions: {}".format(scanned))
print("Marked inline (< {} instr): {}".format(INSTR_THRESHOLD, marked))
