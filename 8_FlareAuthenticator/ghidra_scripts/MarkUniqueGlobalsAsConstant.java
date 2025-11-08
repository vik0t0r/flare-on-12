// Iterate over references to data addresses and mark those data items CONSTANT
// only if they have exactly one xref (anywhere in the program).
// If the cursor is inside a function, scans that function; otherwise scans the whole program.
// Tested on Ghidra 11.4.2
// @category Analysis

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.data.*;
import ghidra.program.model.symbol.RefType;

import java.util.*;

public class MarkUniqueGlobalsAsConstant extends GhidraScript {

    @Override
    public void run() throws Exception {

        Listing listing = currentProgram.getListing();
        Memory memory = currentProgram.getMemory();
        ReferenceManager refMgr = currentProgram.getReferenceManager();

        // Determine scope: current function if available, else entire initialized memory
        Function func = getFunctionContaining(currentAddress);
        AddressSetView scope;
        String scopeDesc;
        if (func != null) {
            scope = func.getBody();
            scopeDesc = "function " + func.getName();
        } else {
            scope = memory.getAllInitializedAddressSet();
            scopeDesc = "entire program";
        }

        // Collect unique data items referenced by instructions in the scope
        Set<Address> dataStarts = new LinkedHashSet<>();

        InstructionIterator insIt = listing.getInstructions(scope, true);
        while (insIt.hasNext() && !monitor.isCancelled()) {
            Instruction ins = insIt.next();

            for (Reference r : ins.getReferencesFrom()) {
                Address to = r.getToAddress();
                if (to == null) continue;

                MemoryBlock blk = memory.getBlock(to);
                if (blk == null) continue;
                if (blk.isExecute()) continue; // skip code targets

                // Consider references that are "to data" or read-like
                RefType rt = r.getReferenceType();
                if (!(rt.isData() || rt.isRead())) continue;

                // Resolve to defined Data item that contains the referenced byte
                Data d = listing.getDefinedDataAt(to);
                if (d == null) d = listing.getDefinedDataContaining(to);
                if (d == null) continue; // can't set mutability without a Data

                dataStarts.add(d.getMinAddress());
            }
        }

        println("Scope: " + scopeDesc + " → candidate data items: " + dataStarts.size());

        int changed = 0, multiXref = 0, zeroXref = 0, missing = 0;

        for (Address a : dataStarts) {
            if (monitor.isCancelled()) break;

            Data d = listing.getDefinedDataAt(a);
            if (d == null) { // shouldn’t happen, but be defensive
                missing++;
                continue;
            }

            // Count ALL xrefs to any byte inside this data item
            int totalRefs = 0;
            long len = d.getLength();
            for (long off = 0; off < len && totalRefs <= 1 && !monitor.isCancelled(); off++) {
                Address byteAddr = a.add(off);

                ReferenceIterator toIt = refMgr.getReferencesTo(byteAddr);
                while (toIt.hasNext()) {
                    toIt.next();
                    totalRefs++;
                    if (totalRefs > 1) break; // early out
                }
            }

            if (totalRefs == 1) {
                // Set mutability to CONSTANT if not already
                int cur = MutabilitySettingsDefinition.DEF.getChoice(d);
                if (cur != MutabilitySettingsDefinition.CONSTANT) {
                    MutabilitySettingsDefinition.DEF.setChoice(d, MutabilitySettingsDefinition.CONSTANT);
                    changed++;
                    println("  → CONSTANT: " + d.getAddress() + " (" + d.getDataType().getDisplayName() + ")");
                }
            } else if (totalRefs == 0) {
                zeroXref++;
            } else {
                multiXref++;
            }
        }

        println("Done. Marked " + changed + " item(s) as CONSTANT. " +
                "[multi-xref: " + multiXref + ", zero-xref: " + zeroXref + ", missing: " + missing + "]");
    }
}
