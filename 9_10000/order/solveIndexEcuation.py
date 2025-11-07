# solve_system_z3.py
# Python 3.x
# pip install z3-solver

from z3 import Solver, Int, Distinct, Sum, And, Or, sat, set_param
import json
import os
import csv
from collections import defaultdict
from pprint import pprint

# ======================
# CONFIG (edit here)
# ======================

# If True, read JSONs from disk; else use the inline dicts below.
LOAD_FROM_FILES = True
VAR_TO_EQ_JSON_PATH = "importsRecursive.json"    # {"0":[0,4,9], "1":[1,4], ...} (keys may be str or int)
EQ_RHS_JSON_PATH   = "eq_rhs.json"        # {"0": 12345, "1": 999, ...}



# Number of variables (and domain 0..9999)
N = 10000
DOMAIN_LOW  = 0
DOMAIN_HIGH = 9999

# If not loading from files, define inputs inline (tiny example placeholder).
# Replace with your own data or set LOAD_FROM_FILES=True to read from disk.
var_to_eq_inline = {
    # "0": [0, 1, 7],
    # "1": [3, 7],
    # ...
}
eq_rhs_inline = {
    # "0": 1234,
    # "1": 5678,
    # ...
}

# Z3 params (tweak if you wish)
# A global timeout helps avoid infinite runs if the model is extremely hard.
SOLVER_TIMEOUT_MS = 0  # 0 = no timeout. Set e.g. 600000 (10 min) for long runs.

# Output
WRITE_SOLUTION_CSV = True
SOLUTION_CSV_PATH = "solution.csv"

# ======================
# Helpers
# ======================

def coerce_int_keys(d):
    """Turn possibly string keys into ints (common after json.load)."""
    out = {}
    for k, v in d.items():
        ki = int(k) if isinstance(k, str) and k.isdigit() else int(k)
        out[ki] = v
    return out

def load_inputs():
    if LOAD_FROM_FILES:
        with open(VAR_TO_EQ_JSON_PATH, "r") as f:
            var_to_eq = json.load(f)
        with open(EQ_RHS_JSON_PATH, "r") as f:
            eq_rhs = json.load(f)
    else:
        var_to_eq = dict(var_to_eq_inline)
        eq_rhs = dict(eq_rhs_inline)

    # Coerce keys to ints to be safe
    var_to_eq = coerce_int_keys(var_to_eq)
    eq_rhs = coerce_int_keys(eq_rhs)

    # Ensure lists are of ints
    for k, lst in var_to_eq.items():
        var_to_eq[k] = [int(x) for x in lst]

    return var_to_eq, eq_rhs

def invert_var_to_eq(var_to_eq):
    """Build equation -> list of variables appearing in it."""
    eq_to_vars = defaultdict(list)
    for var_idx, eq_ids in var_to_eq.items():
        for e in eq_ids:
            eq_to_vars[e].append(var_idx)
    return dict(eq_to_vars)

def min_sum_k(k):
    # 0+1+...+(k-1) = k*(k-1)/2
    return k * (k - 1) // 2

def max_sum_k(k, vmax):
    # vmax + (vmax-1) + ... + (vmax-k+1) = k*vmax - k*(k-1)/2
    return k * vmax - k * (k - 1) // 2

# ======================
# Main build & solve
# ======================

def main():
    var_to_eq, eq_rhs = load_inputs()

    # Basic sanity: Expect N variables 0..N-1
    if len(var_to_eq) != N:
        raise ValueError(f"Expected {N} variables in var_to_eq, got {len(var_to_eq)}")

    # Build eq -> vars
    eq_to_vars = invert_var_to_eq(var_to_eq)
    #eq_to_vars = var_to_eq
    #pprint(eq_to_vars)
    #exit()
    print("Variables inverted")

    # Create Z3 variables (x_0 .. x_{N-1})
    X = [Int(f"x_{i}") for i in range(N)]

    s = Solver()
    if SOLVER_TIMEOUT_MS > 0:
        set_param("timeout", SOLVER_TIMEOUT_MS)

    # Domain constraints: 0 <= x_i <= 9999
    for xi in X:
        s.add(xi >= DOMAIN_LOW, xi <= DOMAIN_HIGH)

    # All-different: no repeats across 0..9999
    # This encodes the global "no repeated numbers" requirement.
    # s.add(Distinct(X))

    # Subset-sum equations: Sum_{i in vars(e)} x_i == RHS[e]
    # Optional: immediate UNSAT check via tight bound filter
    #           to catch inconsistencies early.
    vmax = DOMAIN_HIGH
    for e, rhs in eq_rhs.items():
        vars_in_e = eq_to_vars.get(e, [])
        k = len(vars_in_e)
        if k == 0:
            # If an equation contains no variables, only consistent if rhs == 0
            if rhs != 0:
                print(f"UNSAT early: equation {e} has no variables but rhs={rhs}!=0")
                print("Result: UNSAT")
                return
            # Else skip (0 == rhs)
            continue

        # Tight theoretical bounds given distinct values over 0..vmax
        mn = min_sum_k(k)
        mx = max_sum_k(k, vmax)
        if not (mn <= rhs <= mx):
            print(f"UNSAT early: equation {e} with k={k} has rhs={rhs} outside [{mn}, {mx}]")
            print("Result: UNSAT")
            return
        s.add(Sum([X[i] for i in vars_in_e]) == rhs)

    # (Optional) A global implied sum for all variables; not necessary, but harmless:
    # total_sum = sum 0..9999 = 9999*10000/2 = 49_995_000
    # s.add(Sum(X) == 9999*10000//2)

    # Solve
    print("Solving...")
    r = s.check()
    print("Result:", r)
    if r != sat:
        return

    m = s.model()
    solution = [m.evaluate(X[i]).as_long() for i in range(N)]

    # Show a small preview
    print("First 20 assignments:", solution[:20], "...")

    if WRITE_SOLUTION_CSV:
        with open(SOLUTION_CSV_PATH, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["index", "value"])
            for i, v in enumerate(solution):
                w.writerow([i, v])
        print(f"Wrote solution to {os.path.abspath(SOLUTION_CSV_PATH)}")

if __name__ == "__main__":
    main()
