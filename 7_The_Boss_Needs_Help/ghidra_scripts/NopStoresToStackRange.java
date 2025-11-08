//@category Deobfuscation
//@menupath Deobfuscation.NOP Stores → Stack Variable Range
//@toolbar
//@keybinding

import java.util.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.Processor;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.StackReference;

public class NopStoresToStackRange extends GhidraScript {

    private static final boolean DEBUG = true; // set to false to reduce logs

    private static class VarChoice {
        final Variable var;
        final long off;  // stack offset
        final int  size; // bytes
        final String kind; // "local" or "param"
        VarChoice(Variable v, String kind) {
            this.var  = v;
            this.off  = v.getVariableStorage().getStackOffset();
            this.size = Math.max(1, v.getLength());
            this.kind = kind;
        }
        @Override public String toString() {
            return String.format("%s  (%s, off=%+d, size=%d)", safeName(var), kind, off, size);
        }
    }

    @Override
    public void run() throws Exception {
        Function func = getFunctionContaining(currentAddress);
        if (func == null) {
            printerr("Place the cursor inside a function.");
            return;
        }

        // We emit x86/x64 NOPs (0x90). Swap bytes if you need another arch.
        Processor proc = currentProgram.getLanguage().getProcessor();
        if (!"x86".equalsIgnoreCase(proc.toString())) {
            printerr("This script assumes x86/x86-64 (NOP = 0x90).");
            return;
        }

        // Collect stack-backed locals and parameters
        List<VarChoice> choices = new ArrayList<>();
        for (Variable v : func.getLocalVariables()) {
            if (v.getVariableStorage() != null && v.getVariableStorage().isStackStorage()) {
                choices.add(new VarChoice(v, "local"));
            }
        }
        for (Parameter p : func.getParameters()) {
            if (p.getVariableStorage() != null && p.getVariableStorage().isStackStorage()) {
                choices.add(new VarChoice(p, "param"));
            }
        }
        if (choices.isEmpty()) {
            printerr("No stack-based locals or parameters found in this function.");
            return;
        }

        // Ask for start and end variables
        VarChoice startVar = askChoice(
            "Start stack variable",
            "Choose the FIRST variable of the continuous stack range (inclusive).",
            choices, choices.get(0)
        );
        VarChoice endVar = askChoice(
            "End stack variable",
            "Choose the LAST variable of the continuous stack range (inclusive).",
            choices, choices.get(Math.min(1, choices.size()-1))
        );

        // Normalize to an inclusive range that spans both vars
        long a0 = startVar.off;
        long a1 = startVar.off + startVar.size; // exclusive
        long b0 = endVar.off;
        long b1 = endVar.off + endVar.size;     // exclusive

        long rangeStart = Math.min(a0, b0);
        long rangeEndEx = Math.max(a1, b1);
        int  rangeLen   = (int)Math.max(1, rangeEndEx - rangeStart);

        println(String.format("[*] Target range in %s:", func.getName()));
        println(String.format("    start: %s (%s) off=%+d size=%d",
                safeName(startVar.var), startVar.kind, startVar.off, startVar.size));
        println(String.format("    end  : %s (%s) off=%+d size=%d",
                safeName(endVar.var), endVar.kind, endVar.off, endVar.size));
        println(String.format("    => continuous stack interval: [%+d .. %+d)  (len=%d)",
                rangeStart, rangeEndEx, rangeLen));

        // Optional: warn if there seems to be a gap (they said it's continuous; we just inform)
        // (We can check known vars between the offsets but proceed regardless.)
        // -- omitted for simplicity --

        // Scan instructions in this function
        Listing listing = currentProgram.getListing();
        InstructionIterator it = listing.getInstructions(func.getBody(), true);
        AddressSet toNop = new AddressSet();

        int visited = 0, matched = 0;
        while (it.hasNext()) {
            Instruction ins = it.next();
            visited++;

            boolean include = false;
            String reason = null;

            for (Reference ref : ins.getReferencesFrom()) {
                if (!(ref instanceof StackReference)) continue;

                StackReference sref = (StackReference) ref;
                RefType rt = ref.getReferenceType();
                boolean isWrite = (rt != null && rt.isWrite());
                long off = sref.getStackOffset();

                boolean overlap = overlaps(off, 1, rangeStart, rangeLen);

                if (DEBUG) {
                    println(String.format(" [scan] @%-16s %-8s write=%s  stackOff=%+d  inRange=%s",
                            ins.getMinAddress(), ins.getMnemonicString(), isWrite, off, overlap));
                }

                if (isWrite && overlap) {
                    include = true;
                    reason = String.format("WRITE to stack off=%+d within range [%+d..%+d)", off, rangeStart, rangeEndEx);
                    break;
                }
            }

            if (include) {
                toNop.add(ins.getMinAddress());
                matched++;
                if (DEBUG) {
                    println(String.format("   ↳ mark NOP: %s  len=%d  (%s)  mnem=%s",
                            ins.getMinAddress(), ins.getLength(), reason, ins.getMnemonicString()));
                }
            }
        }

        if (DEBUG) {
            println(String.format("[*] Instruction scan summary: visited=%d, matches=%d", visited, matched));
        }

        if (toNop.isEmpty()) {
            println("No store instructions into the selected stack range were found in this function.");
            return;
        }

        // Patch them (NOP)
        Memory mem = currentProgram.getMemory();
        int txId = currentProgram.startTransaction("NOP stores to stack range");
        int done = 0;
        try {
            for (Address a : toNop.getAddresses(true)) {
                Instruction ins = listing.getInstructionAt(a);
                if (ins == null) ins = listing.getInstructionContaining(a);
                if (ins == null) {
                    if (DEBUG) println("  ! No instruction at/containing " + a);
                    continue;
                }
                int len = ins.getLength();
                byte[] nops = new byte[len];
                Arrays.fill(nops, (byte)0x90);

                if (DEBUG) {
                    println(String.format(" [NOP] %-16s len=%d mnem=%s",
                            ins.getMinAddress(), len, ins.getMnemonicString()));
                }

                clearListing(ins.getMinAddress(), ins.getMaxAddress());
                mem.setBytes(ins.getMinAddress(), nops);
                done++;
            }
        } finally {
            currentProgram.endTransaction(txId, true);
        }

        println(String.format("Done. NOPed %d instruction(s) writing to stack range [%+d..%+d) in %s",
                done, rangeStart, rangeEndEx, func.getName()));
    }

    // ------ helpers ------

    private static boolean overlaps(long aOff, int aLen, long bOff, int bLen) {
        long a1 = aOff + Math.max(1, aLen);
        long b1 = bOff + Math.max(1, bLen);
        return aOff < b1 && bOff < a1;
    }

    private static String safeName(Variable v) {
        String n = v.getName();
        return (n != null && !n.isEmpty()) ? n : "(unnamed)";
    }
}
