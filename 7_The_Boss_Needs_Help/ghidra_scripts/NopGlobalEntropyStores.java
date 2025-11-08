// @category Deobfuscation
// @menupath Deobfuscation.NOP Stores To global_entrop*

import java.lang.reflect.Method;
import java.util.Arrays;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;     // <-- add
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.LanguageDescription;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolType;

public class NopGlobalEntropyStores extends GhidraScript {

    private static final String PREFIX = "global_entrop";
    private static final String BOOKMARK_CAT = "Deobf";

    @Override
    public void run() throws Exception {
        Program program = currentProgram;
        if (program == null) {
            printerr("No program open.");
            return;
        }

        LanguageDescription ld = program.getLanguage().getLanguageDescription();
        String langID = ld.getLanguageID().toString().toLowerCase();
        if (!langID.contains("x86")) {
            printerr("This script currently only NOPs on x86/x64 (language: " + ld.getLanguageID() + ").");
            return;
        }

        Listing listing = program.getListing();
        InstructionIterator it = listing.getInstructions(true);
        int patched = 0, examined = 0;

        int tx = program.startTransaction("NOP global_entrop stores (clear first)");
        try {
            while (it.hasNext() && !monitor.isCancelled()) {
                Instruction instr = it.next();
                examined++;

                if (writesToTargetGlobal(instr)) {
                    Address start = instr.getAddress();
                    int len = instr.getLength();
                    Address end = start.add(len - 1);

                    clearInstructionsAndBookmarks(listing, start, end);

                    byte[] nops = new byte[len];
                    Arrays.fill(nops, (byte) 0x90);

                    try {
                        program.getMemory().setBytes(start, nops);
                        createBookmark(start, BOOKMARK_CAT, "NOP store -> " + PREFIX + "*");
                        println(String.format("Cleared+NOP'd @ %s (len=%d) : %s", start, len, instr));
                        patched++;
                    } catch (MemoryAccessException e) {
                        printerr("Failed to patch at " + start + ": " + e.getMessage());
                    }
                }

                if (examined % 10000 == 0) {
                    monitor.setMessage("Scanned " + examined + " instructions; patched " + patched);
                }
            }
        } finally {
            program.endTransaction(tx, true);
        }

        println(String.format("Done. Examined %,d instructions; NOP'd %,d.", examined, patched));
    }

    private boolean writesToTargetGlobal(Instruction instr) {
        int opCount = instr.getNumOperands();
        for (int i = 0; i < opCount; i++) {
            RefType rt = instr.getOperandRefType(i);
            if (rt == null || !rt.isWrite()) continue;

            Object[] objs = instr.getOpObjects(i);
            for (Object o : objs) {
                if (o instanceof Address) {
                    Address addr = (Address) o;
                    Symbol s = getSymbolAt(addr);
                    if (s == null) continue;
                    String name = s.getName();
                    if (name == null) continue;

                    if (name.startsWith(PREFIX) && isGlobalMemorySymbol(s)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private boolean isGlobalMemorySymbol(Symbol s) {
        AddressSpace sp = s.getAddress().getAddressSpace();
        if (sp == null || !sp.isMemorySpace()) return false;

        boolean inGlobalNs = false;
        Namespace ns = s.getParentNamespace();
        if (ns != null) {
            try { inGlobalNs = ns.isGlobal(); }
            catch (Throwable t) { inGlobalNs = "Global".equalsIgnoreCase(ns.getName()); }
        }

        boolean external = false;
        try { external = s.isExternal(); } catch (Throwable t) { external = false; }

        SymbolType t = s.getSymbolType();
        boolean notObviousNonData = (t != SymbolType.FUNCTION && t != SymbolType.NAMESPACE);

        return notObviousNonData && (inGlobalNs || external);
    }

    private void clearInstructionsAndBookmarks(Listing listing, Address start, Address end) {
        boolean cleared = false;
        try {
            Method m = Listing.class.getMethod("clearCodeUnits", Address.class, Address.class, boolean.class);
            m.invoke(listing, start, end, Boolean.TRUE);
            cleared = true;
        } catch (Throwable ignored) {}

        if (!cleared) {
            try {
                Method m2 = Listing.class.getMethod("clearListing", Address.class, Address.class);
                m2.invoke(listing, start, end);
                cleared = true;
            } catch (Throwable ignored) {}
        }

        if (!cleared) {
            try {
                Method m3 = Listing.class.getMethod("clearCodeUnits", Address.class, Address.class);
                m3.invoke(listing, start, end);
            } catch (Throwable ignored) {}
        }

        // ✅ Correct bookmark removal overload: AddressSet + category + monitor
        try {
            AddressSet set = new AddressSet(start, end);
            currentProgram.getBookmarkManager().removeBookmarks(set, BOOKMARK_CAT, monitor);
        } catch (Throwable ignored) {
            // Older API? Best-effort no-op.
        }
    }
}
