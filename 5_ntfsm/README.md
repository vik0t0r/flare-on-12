# ntfsm
[ntfsm.exe.gzf](ntfsm.exe.gzf): Ghidra file ready to import.

## Monitoring ntfsm alternate streams with frida:

The app creates 4 alternate data streams on the executable. This are used to store the current state of the program. This are: `state`, `position`, `transitions` and `input`. For each "iteration", the ADS are update and a the program calls itself. 

1. [logFiles.js](logFiles.js): frida script which monitors ADS and other windows apis.
2. [child_gating_oficial.py](child_gating_oficial.py): Python script that injects the previous frida script into child processes.

![frida run](img/frida_run.png)
 
## Solving the challenge

At each iteration the state gets updated based on which was the current char. The end of the function varies depending of the current state (there is a huge jumptable).

![main function](img/unrecoverable_jumptable.png)

Here is the first state jump:
![frida run](img/target_00.png)

We need to find which letters allows us to continue execution, at the end, we want to process 16 chars without exiting.

1. [ghidra_scripts/create_func_from_offset_array.py](ghidra_scripts/create_func_from_offset_array.py): Generate functions for each target of the jump table. (This gets a bit messy as stack variables do not cros function boundaries for ghidra, although you can always overwrite the calling convention)
2. [ghidra_scripts/find_letters.py](ghidra_scripts/find_letters.py): For each state, retrieve which letters brings you to the next states.
3. [traverse_graph.py](traverse_graph.py): Loops trhough the previous json finding a chain in the graph which starts at state 0 and has length 16.