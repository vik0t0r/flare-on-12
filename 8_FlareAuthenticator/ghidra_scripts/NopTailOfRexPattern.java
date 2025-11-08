// @category Patching
// Finds a specific REX.W-masked byte pattern and NOPs the last two bytes (FF E0 -> 90 90).
// If those bytes are currently defined as code/data, they are cleared first.

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;

public class NopTailOfRexPattern extends GhidraScript {

    @Override
    public void run() throws Exception {
        Memory mem = currentProgram.getMemory();
        Listing listing = currentProgram.getListing();

        // Pattern with masked REX.W prefixes:
        // For each [01001...] we put 0x48 in the pattern and mask it with 0xF8 so it matches 0x48..0x4F.
        byte[] pat = new byte[] {
            (byte)0x48, (byte)0x21, (byte)0xC1,
            (byte)0x48, (byte)0x29, (byte)0xC8,
            (byte)0x48, (byte)0x89, (byte)0xC1,
            (byte)0x48, (byte)0x09, (byte)0xD1,
            (byte)0x48, (byte)0x21, (byte)0xD0,
            (byte)0x48, (byte)0x01, (byte)0xC8,
            (byte)0xFF, (byte)0xE0
        };

        // Byte-wise masks (same length as pat). 0xF8 on REX to accept 0x48..0x4F; 0xFF for exact matches.
        byte[] msk = new byte[] {
            (byte)0xF8, (byte)0xFF, (byte)0xFF,
            (byte)0xF8, (byte)0xFF, (byte)0xFF,
            (byte)0xF8, (byte)0xFF, (byte)0xFF,
            (byte)0xF8, (byte)0xFF, (byte)0xFF,
            (byte)0xF8, (byte)0xFF, (byte)0xFF,
            (byte)0xF8, (byte)0xFF, (byte)0xFF,
            (byte)0xFF, (byte)0xFF
        };

        final int tailLenToNop = 2; // FF E0 -> 90 90
        int patched = 0;

        println("Searching program for masked REX.W pattern (" + pat.length + " bytes)...");
        monitor.setMessage("Searching for pattern...");

        Address searchFrom = currentProgram.getMinAddress();
        while (searchFrom != null && !monitor.isCancelled()) {
            Address hit = mem.findBytes(searchFrom, pat, msk, true, monitor);
            if (hit == null) break;

            Address tailStart = hit.add(pat.length - tailLenToNop);
            Address tailEnd   = tailStart.add(tailLenToNop - 1);

            // Clear any code/data before writing new bytes
            listing.clearCodeUnits(tailStart, tailEnd, false);

            // Write 90 90
            mem.setBytes(tailStart, new byte[] { (byte)0x90, (byte)0x90 });

            patched++;
            println(String.format("Patched at %s -> wrote 90 90", tailStart));

            // Move one byte forward to allow overlapping/adjacent matches
            searchFrom = hit.add(1);
            monitor.setMessage("Patched " + patched + " occurrence(s)...");
        }

        println("Done. Total occurrences patched: " + patched);
    }
}
