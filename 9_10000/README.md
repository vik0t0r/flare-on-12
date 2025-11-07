# 10000

## Dll order solvers:

1. [order/dump_dlls_x64dbg.txt](order/dump_dlls_x64dbg.txt): x64dbg script for dumping each of the dlls stored in the resources (really slow, it took 24h)
2. [order/createImportsJson.py](order/createImportsJson.py): Uses pefile to retrieve all the dlls imported by each one of the dlls.
3. [order/createImportsJsonRecursively.py](order/createImportsJsonRecursively.py): Apply recursivity to the previous json to get which dlls are loaded on each iteration.
4. [order/create_eq_rhsJson.py](order/create_eq_rhsJson.py): Script which parses the `copy as python bytes` from ghidra and writes a json.
5. [order/solveIndexEcuation.py](order/solveIndexEcuation.py): Script which takes the previously generated json files and calculates at which position is loaded each dll with Z3-solver. (This is too complex and does never return)
6. [order/solveIndexEcuation_easier.py](order/solveIndexEcuation_easier.py): Easier version of the previous script which takes into account the fact that not all dlls are used across multiple dlls. For example a dll can be used only once and then the results array will reveal the index at which this dll was loaded. It solves easy equations (equations with less variables) first.

## Check function solver:
1. [check/findFunctionsWithinCheck.py](check/findFunctionsWithinCheck.py): Python script which leverages capstone and pefile to find which functions are called from the `_Z5checkPh`. For each function writes symbolname, filename and RVA offset within the file to a json file. This script seems really bad optimized as other participant have been able to run something similar x10 times faster. 
2. [check/findFunctionsWithinCheck_batch.py](check/findFunctionsWithinCheck_batch.py): Python script that calls the previous one in parallel. This allowed me to find all the calls using all the processor cores (even though it took 12h to execute with 16 cores).
3. [check/RVA_to_offset.py](check/RVA_to_offset.py): Takes the output of the previous script and calculates the file offset for each RVA. 
4. **[check/masked_search.py](check/masked_search.py)**: `LEGENDARY` script. This allows to use the `search for instruction patterns` from ghidra to define a pattern. This script will search all the coincidences of that pattern and return for each of them a list with the values of the masked literals. 
5. [check/invertFirstPass.py](check/invertFirstPass.py): From the retrieved constants of each check() function, calculate the correct 32 bytes (intermediate value).
6. [check/invertFirstPassBatch.py](check/invertFirstPassBatch.py): Calls the previous script for each dll in parallel. As there is only one check() function in each dll, uses directly masked_search.
7. [check/generate_intermediate_lists.py](check/generate_intermediate_lists.py): Calculates the intermediates states for the dll-order buffer, which are needed for inverting each function.
8. [check/function_prototypes](check/function_prototypes): Code for inverting the transformation functions. There are only 3 fundamental types and the other ones just change constants.
9. [check/solve.py](check/solve.py): For each dll, takes the output from invertFirstPass and calculates the input needed by the check() function. Of course, in parallel ;). 

## Final solution
1. [real_definitive_solution_create_license_file.py](real_definitive_solution_create_license_file.py): Takes the output of the solve script and mounts the license file. This runs instantly.


# Notes
There is no .gzf file for this challenge because the size of the executable is 1GB and github does not allow large files.