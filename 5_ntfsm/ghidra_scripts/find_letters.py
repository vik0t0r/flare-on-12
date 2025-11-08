# Search a bitmask pattern like:
# "01001... 11000111 10000100 ..100... ........ ........ ..."
# - '0' and '1' are fixed bits
# - '.' is a wildcard bit
# - each group is exactly 8 chars (one byte)
# Scans functions whose name starts with "target_" and prints first operand of the instruction at the first match.

from jarray import zeros
from ghidra.util.task import TaskMonitor
from ghidra.program.model.scalar import Scalar
from ghidra.program.model.lang import Register
from ghidra.program.model.symbol import RefType
import json

# ======= EDIT THIS STRING IF YOU NEED A DIFFERENT PATTERN =======
pattern_text = (
    "01001... 11000111 10000100 ..100... "
    "........ ........ ........ ........ ........ ........ ........ ........ "
    "01001... 10001011 10...100 ..100... "
    "........ ........ ........ ........ "
    "01001... 11111111 11000..."
)
# ================================================================

func_mgr = currentProgram.getFunctionManager()
listing = currentProgram.getListing()
mem = currentProgram.getMemory()
monitor = TaskMonitor.DUMMY

graph = {}

def parse_bit_group(g):
    """Return (value, mask) for an 8-char group of 0/1/.   mask bit=1 means value bit is significant."""
    if len(g) != 8:
        raise ValueError("All groups must be 8 chars; got: '{}'".format(g))
    val = 0
    msk = 0
    for i, ch in enumerate(g):
        bit = 7 - i
        if ch == '0':
            msk |= (1 << bit)
            # val bit stays 0
        elif ch == '1':
            msk |= (1 << bit)
            val |= (1 << bit)
        elif ch == '.':
            # wildcard bit: mask 0
            pass
        else:
            raise ValueError("Invalid char '{}' in group '{}'".format(ch, g))
    return (val, msk)

def build_pattern_vm(pattern_str):
    """Convert pattern string into parallel lists of byte values and masks."""
    groups = [g for g in pattern_str.split() if g.strip()]
    vals = []
    masks = []
    for g in groups:
        v, m = parse_bit_group(g)
        vals.append(v)
        masks.append(m)
    return vals, masks

VALS, MASKS = build_pattern_vm(pattern_text)
PAT_LEN = len(VALS)

def matches(buf, idx):
    """Check match of VALS/MASKS against buf (Java byte[]) starting at idx."""
    for off in range(PAT_LEN):
        b = buf[idx + off] & 0xff  # unsigned
        m = MASKS[off]
        v = VALS[off]
        if (b & m) != v:
            return False
    return True

def fmt_op(obj):
    try:
        if isinstance(obj, Scalar):
            val = obj.getValue()
            return "Scalar(0x%x, %d)" % (val, val)
        if isinstance(obj, Register):
            return "Register(%s)" % obj.getName()
        return str(obj)
    except Exception as e:
        return "<op err: %s>" % e



def get_branch_sources_with_prev_op(dest_addr):
    """
    Given a destination address, return a list of tuples:
      (branch_source_addr, branch_instr, prev_instr, prev_second_operand)
    Uses ReferenceManager only.
    """
    refman = currentProgram.getReferenceManager()
    refs = refman.getReferencesTo(dest_addr)
    results = []

    for r in refs:
        rt = r.getReferenceType()
        if not rt.isFlow():
            continue

        src = r.getFromAddress()
        branch_ins = getInstructionAt(src)
        if not branch_ins:
            continue

        # previous instruction
        prev_ins = branch_ins.getPrevious()
        prev_op = None
        if prev_ins and prev_ins.getNumOperands() >= 2:
            try:
                prev_op = prev_ins.getOpObjects(1)  # second operand (index = 1)
            except:
                prev_op = None

        results.append((src, branch_ins, prev_ins, prev_op))

    return results



found_total = 0

for func in func_mgr.getFunctions(True):
    name = func.getName()
    if not name.startswith("target_"):
        continue

    try:
        target_index = int(name[7:])
    except ValueError:
        continue

    body = func.getBody()
    start = body.getMinAddress()
    end = body.getMaxAddress()
    length = int(end.getOffset() - start.getOffset() + 1)
    if length < PAT_LEN:
        print("%s: no match (function too small: %d bytes)" % (name, length))
        continue

    # Read function bytes
    buf = zeros(length, "b")  # Java byte[]
    try:
        mem.getBytes(start, buf)
    except Exception as e:
        print("%s: failed to read bytes: %s" % (name, e))
        continue

    # Scan
    hit_addr_array = []
    for i in range(0, length - PAT_LEN + 1):
        if matches(buf, i):
            hit_addr_array.append(start.add(i))

    if len(hit_addr_array) == 0:
        print("%s: no match" % name)
        continue

    graph_destination_array = []

    for hit_addr in hit_addr_array:
        # Get instruction at match (try to disassemble if needed)
        instr = listing.getInstructionAt(hit_addr)
        if instr is None:
            instr = listing.getInstructionContaining(hit_addr)
        if instr is None:
            try:
                disassemble(hit_addr, monitor)  # GhidraScript helper
                instr = listing.getInstructionAt(hit_addr)
            except Exception:
                pass

        if instr is None:
            print("%s: match at %s, but no instruction available" % (name, hit_addr))
            found_total += 1
            continue

        target_state = -1
        # Print first operand
        try:
            ops = instr.getOpObjects(1)
            if ops and len(ops) > 0:
                target_state = int(ops[0].getValue())
                print("target state:", type(target_state))
                print("%s: %s -> %s  | operand[1]=%s" % (name, hit_addr, instr, target_state))
            else:
                op_repr = instr.getDefaultOperandRepresentation(1)
                print("%s: %s -> %s  | operand[1]=%s" % (name, hit_addr, instr, op_repr))
        except Exception as e:
            print("%s: %s -> %s  | operand parse error: %s" % (name, hit_addr, instr, e))

        found_total += 1

        # Print compared value
        branches = get_branch_sources_with_prev_op(hit_addr)

        letter = ""

        if not branches:
            print("No branch sources found for {}".format(hit_addr))
        else:
            for src, br_ins, prev_ins, prev_op in branches:
                print("Branch @ {}: {}".format(src, br_ins))
                if prev_ins:
                    print("   Prev: {}".format(prev_ins))
                    if prev_op:
                        letter = chr(prev_op[0].getValue())
                        print("   Second operand: {}".format(prev_op[0]))

        graph_destination_array.append((target_state,letter))

    graph[target_index] = graph_destination_array

print("Done. Matched in %d function(s)." % found_total)
print(graph)

# Ask for the destination file
out_file = askFile("Select destination file", "Save")
if out_file is None:
    exit()  # cancelled

# Warn if it exists
if out_file.exists():
    if not askYesNo("Overwrite?", "File exists:\n{}\nOverwrite?".format(out_file.getAbsolutePath())):
        exit()

# Write as UTF-8
with open(out_file.getAbsolutePath(), "wb") as fh:
    json.dump(graph, fh, indent=2)

println("Saved to: " + out_file.getAbsolutePath())
