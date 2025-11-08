# The Boss Needs Help
- [hopeanddreams.exe.gzf](hopeanddreams.exe.gzf): Ghidra file ready to import.

To be fair, I have almost forgotten how I did solve this.

## Anti debugging
At the beginning I though that the program had some anti debugging technique as it crashed before opening, turns out that I just had an old MSVCP140 with [this bug](https://developercommunity.visualstudio.com/t/Access-violation-in-_Thrd_yield-after-up/10664660). Who would say that msvcp140 has multiple versions!!!

## Deobfuscation
Apparently this challenge uses  what’s called Mixed Boolean Arithmetic. It just inserst unnecessary code between the real code instructions. This makes the decompiler output messy.


![MBA not found](img/mba.png)

[ghidra_scripts/NopGlobalEntropyStores.java](ghidra_scripts/NopGlobalEntropyStores.java) Is a ghidra script that finds the symbols starting with "global_entrop" and nops out the writes to it. 

[ghidra_scripts/NopStoresToStackRange.java](ghidra_scripts/NopStoresToStackRange.java) Is a ghidra script that removes the writes to a range of stack variables (you specify first and last stack variable). Finding where the obfuscation variables start its easy because real variables are 64 bits while obfuscation (useless) variables are 32 bits and are always at the end of the stack frame.

![MBA final not found](img/mba_final.png)


The previous two scripts make the decompiler simplify the output as most obfuscation operations end up doing nothing. To end up cleaning up the the output we just need to fix up the function signatures removing the useless parameters (this have been missinterpreted by the decompiler).

## String Deobfuscation
The program does some crazy sheet with the TLS for string deobfuscation. So I just run the program on the debugger and break after deobfuscation and rename the functions.

## Solving the  challenge
Actually, I don't remember how I exactly solved this challenge. It was all about breakpointing at the AES key derivation function and then using cyberchef to decrypt the payloads from the pcap file.

![deriveKey](img/deriveKey_usage.png)


