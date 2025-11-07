#!/usr/bin/env python3
"""
progressive_subset_sums.py

Pipeline:
  1) Unit/propagation on length-1 (and cascading 1-left), plus a targeted len-2 pairing rule.
  2) Build Z3 with remaining vars/eqs.
  3) Add constraints by increasing equation size (k=2,3,...) and check incrementally.

Input:
  - var_to_eq.json : {"0":[0,4,9], "1":[1,4], ...}
  - eq_rhs.json    : {"0": 12345, "1": 999, ...}

Assumptions:
  - N variables x_0..x_{N-1}, each in [0, 9999], all distinct.
  - Each equation is a sum of its (distinct) variables with coefficient 1.

Requires:
  pip install z3-solver
"""

import json
import os
from collections import defaultdict, deque
from z3 import Solver, Int, Sum, Distinct, set_param, sat, unknown, And

# -------------------
# Config
# -------------------
N = 10000
DOMAIN_LOW, DOMAIN_HIGH = 0, 9999

VAR_TO_EQ_JSON = "importsRecursive.json"
EQ_RHS_JSON    = "eq_rhs.json"

# Z3 resource caps (optional safety)
Z3_MEMORY_MB = 8096   # 0 = unlimited; else Z3 returns 'unknown' on cap
Z3_TIMEOUT_MS = 0     # 0 = unlimited

# Batch size policy (how many equations to add per check)
BATCH_SIZE = 2000   # tune if you want finer checks; smaller = more incremental steps

# -------------------
# Helpers
# -------------------
def load_json(path):
    with open(path, "r") as f:
        return json.load(f)

def coerce_int_keys(d):
    return {int(k): v for k, v in d.items()}

def invert_var_to_eq(var_to_eq):
    eq_to_vars = defaultdict(list)
    for v, eqs in var_to_eq.items():
        for e in eqs:
            eq_to_vars[int(e)].append(int(v))
    return dict(eq_to_vars)

def min_sum_k(k):
    return k * (k - 1) // 2

def max_sum_k(k, vmax=DOMAIN_HIGH):
    return k * vmax - k * (k - 1) // 2

# -------------------
# Propagation engine
# -------------------
def propagate(var_to_eq, eq_rhs):
    """
    Deterministic propagation:
      - Assign from k==1 equations and cascading "1 unassigned left".
      - Special len-2 pairing when only one feasible unordered pair remains.
    Returns:
      assigned: dict var->value (fixed by propagation)
      remaining_eqs: dict eq_id -> {'vars':[...unassigned...], 'rhs': reduced_rhs}
      used_values: set of values already taken (to enforce all-different)
    Raises:
      ValueError on clear UNSAT during propagation.
    """
    # Build equation-centric view
    eq_to_vars = invert_var_to_eq(var_to_eq)

    # Work copies
    remaining = {e: {'vars': list(vs), 'rhs': int(eq_rhs[e])} for e, vs in eq_to_vars.items()}
    assigned = {}
    used_values = set()

    # Initial quick bound checks
    for e, rec in remaining.items():
        k = len(rec['vars'])
        rhs = rec['rhs']
        if k == 0 and rhs != 0:
            raise ValueError(f"UNSAT: equation {e} has no vars but rhs={rhs}!=0")
        if k > 0 and not (min_sum_k(k) <= rhs <= max_sum_k(k)):
            raise ValueError(f"UNSAT: equation {e} (k={k}) has rhs={rhs} outside [{min_sum_k(k)},{max_sum_k(k)}]")

    # Index: var -> equations containing it
    var_to_eqs_local = defaultdict(set)
    for e, rec in remaining.items():
        for v in rec['vars']:
            var_to_eqs_local[v].add(e)

    # Queue equations whose structure changed
    Q = deque(e for e in remaining.keys())

    def assign_var(v, val):
        if v in assigned:
            if assigned[v] != val:
                raise ValueError(f"UNSAT: var {v} assigned {assigned[v]} and {val}")
            return
        if not (DOMAIN_LOW <= val <= DOMAIN_HIGH):
            raise ValueError(f"UNSAT: var {v} out of domain with {val}")
        if val in used_values:
            raise ValueError(f"UNSAT: value {val} already used by another variable")
        assigned[v] = val
        used_values.add(val)
        # Push updates to all equations containing v
        for e in list(var_to_eqs_local[v]):
            rec = remaining[e]
            if v in rec['vars']:
                rec['vars'].remove(v)
                rec['rhs'] -= val
                Q.append(e)

    # Seed with explicit len-1 equations
    for e, rec in remaining.items():
        if len(rec['vars']) == 1:
            v = rec['vars'][0]
            assign_var(v, rec['rhs'])

    # Propagation loop
    while Q:
        e = Q.popleft()
        if e not in remaining:
            continue
        rec = remaining[e]
        vars_left = rec['vars']
        rhs = rec['rhs']
        k = len(vars_left)

        # Bound feasibility check
        if k == 0:
            if rhs != 0:
                raise ValueError(f"UNSAT: equation {e} reduced to 0 vars but rhs={rhs}")
            # solved; can keep as empty or drop
            continue
        if rhs < min_sum_k(k) or rhs > max_sum_k(k):
            raise ValueError(f"UNSAT: during propagation eq {e} (k={k}) rhs={rhs} outside feasible bounds")

        # If only one variable left, force it
        if k == 1:
            v = vars_left[0]
            assign_var(v, rhs)
            continue

        # Optional: targeted len-2 pairing.
        if k == 2:
            v1, v2 = vars_left
            # Feasible unordered pairs (a,b) with a!=b, a,b not used, in [0..9999], a+b=rhs.
            # Efficiently iterate a in feasible range, compute b=rhs-a and check.
            a_min = max(DOMAIN_LOW, rhs - DOMAIN_HIGH)
            a_max = min(DOMAIN_HIGH, rhs - DOMAIN_LOW)
            candidates = []
            # Be careful: distinct and not reusing used_values
            for a in range(a_min, a_max + 1):
                b = rhs - a
                if a == b:  # must be distinct
                    continue
                if a in used_values or b in used_values:
                    continue
                if not (DOMAIN_LOW <= b <= DOMAIN_HIGH):
                    continue
                # canonicalize unordered pair (min,max) to avoid duplicates
                pair = (a, b) if a < b else (b, a)
                candidates.append(pair)
                if len(candidates) > 1:
                    break
            if len(candidates) == 0:
                raise ValueError(f"UNSAT: eq {e} has no available distinct pair summing to {rhs}")
            if len(candidates) == 1:
                a, b = candidates[0]
                # Assign both; arbitrary mapping var->value is okay (Distinct handles global uniqueness)
                assign_var(v1, a)
                assign_var(v2, b)
                continue
        # else: leave for Z3
    # Clean equations by removing solved ones and updating rhs/vars
    remaining_eqs = {}
    for e, rec in remaining.items():
        if len(rec['vars']) == 0:
            # must have rhs==0 or we already raised
            continue
        remaining_eqs[e] = rec

    return assigned, remaining_eqs, used_values

# -------------------
# Z3 incremental build
# -------------------
def solve_incremental(assigned, remaining_eqs):
    # Safety: resource caps
    if Z3_MEMORY_MB > 0:
        set_param('memory_max_size', Z3_MEMORY_MB)
    if Z3_TIMEOUT_MS > 0:
        set_param('timeout', Z3_TIMEOUT_MS)

    s = Solver()

    # Variables and domains
    X = [Int(f"x_{i}") for i in range(N)]
    for xi in X:
        s.add(DOMAIN_LOW <= xi, xi <= DOMAIN_HIGH)

    # All-different across all N
    s.add(Distinct(X))

    # Fixed assignments from propagation
    for v, val in assigned.items():
        s.add(X[v] == val)

    # Group remaining equations by size
    by_k = defaultdict(list)
    for e, rec in remaining_eqs.items():
        by_k[len(rec['vars'])].append(e)

    # Add in increasing k, batched
    for k in sorted(by_k.keys()):
        eq_ids = by_k[k]
        # quick feasibility (still)
        for e in eq_ids:
            rhs = remaining_eqs[e]['rhs']
            if rhs < min_sum_k(k) or rhs > max_sum_k(k):
                return None, f"UNSAT early before adding k={k} eq {e}"
        # Add in chunks
        for i in range(0, len(eq_ids), BATCH_SIZE):
            chunk = eq_ids[i:i+BATCH_SIZE]
            for e in chunk:
                idxs = remaining_eqs[e]['vars']
                rhs = remaining_eqs[e]['rhs']
                s.add(Sum([X[v] for v in idxs]) == rhs)
            # Check incrementally
            r = s.check()
            if r != sat:
                return None, f"{r} while adding equations of size {k} (batch {i//BATCH_SIZE})"

    # Final model
    r = s.check()
    if r != sat:
        return None, str(r)
    m = s.model()
    sol = [m.evaluate(X[i]).as_long() for i in range(N)]
    return sol, "SAT"

# -------------------
# Main
# -------------------
def main():
    var_to_eq = coerce_int_keys(load_json(VAR_TO_EQ_JSON))
    eq_rhs    = coerce_int_keys(load_json(EQ_RHS_JSON))

    # Basic sanity
    if len(var_to_eq) != N:
        raise SystemExit(f"Expected {N} variables, got {len(var_to_eq)}")
    if min(var_to_eq.keys()) != 0 or max(var_to_eq.keys()) != N-1:
        raise SystemExit("var_to_eq keys must be 0..N-1")

    # 1) Propagation
    print("[info] Starting propagation …")
    try:
        assigned, remaining_eqs, used = propagate(var_to_eq, eq_rhs)
    except ValueError as e:
        print(f"[result] UNSAT during propagation: {e}")
        return

    print(f"[info] Propagation fixed {len(assigned)} variables; "
          f"{len(remaining_eqs)} equations remain; used values = {len(used)}")

    # 2) Incremental Z3 on the rest
    print("[info] Building Z3 and adding constraints by increasing k …")
    sol, status = solve_incremental(assigned, remaining_eqs)
    print(f"[result] {status}")
    if sol is not None:
        # Optional: write solution
        out = "solution.csv"
        with open(out, "w") as f:
            f.write("index,value\n")
            for i, v in enumerate(sol):
                f.write(f"{i},{v}\n")
        print(f"[info] Wrote solution to {os.path.abspath(out)}")

if __name__ == "__main__":
    main()
