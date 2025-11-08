# FlareAuthenticatior
- [FlareAuthenticator.exe.gzf](FlareAuthenticator.exe.gzf): Ghidra file ready to import.

## Removing code flow obfuscation
 Although the disassembler knows that the code flow is falling through, the decompiler gets lost. We can also check this by running with x64dbg and seeing that the jmp target is the next instruction.

![falthrough not found](img/fallthrough1.png)

Using the [ghidra_scripts/NopTailOfRexPattern.java](ghidra_scripts/NopTailOfRexPattern.java) we can search this patterns on the program and nop out the last jmp instruction giving an easier time to the decompiler:

![falthrough_solved not found](img/fallthrough_solved1.png)

## Marking globals as constants
Globals are marked by ghidra as RW by default and as such the decompiler prints everything in reference to the variable name. We can solve this just by marking the global as constant.

![globals_as_constant not found](img/globals_constant.png)

Using the [ghidra_scripts/MarkUniqueGlobalsAsConstant.java](ghidra_scripts/MarkUniqueGlobalsAsConstant.java) we can search for global variables in the current function that have just one reference and mark them as constant.

![globals_as_constant not found](img/globals_constant_solve.png)

## Inlining small functions
[ghidra_scripts/automatic_inline_small_functions.py](ghidra_scripts/automatic_inline_small_functions.py): Ghidra script which inlines functions with less than N instructions (usefull for removing function calls to empty functions from the decompiler)

## Finding button press callback
Qt is a pain in the ass. The only way I found of finding what was the button press callback was putting a breakpoint on the warning@QMessageBox and watching the stacktrace

callback root:

![callback root not found](img/callback1.png)

 Qt does use c++ dark magic and all the signals connected to this slot get placed in the dispatcher, so here we can see all the QButton callbacks for all three button types:

![callback dispatcher not found](img/callback2.png)


## Solving the  challenge

 Each button press adds a "random" number to a variable which at the end will get compared to a constant. This "random" number depends on the index and the digit introduced. If we retrieve all 250 posible (10 for each one of the 25 positions) "random" numbers we can solve with Z3 and find the passcode: [z3_solve.py](z3_solve.py)



