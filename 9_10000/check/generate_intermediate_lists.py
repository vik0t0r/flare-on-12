import csv
import json
from pathlib import Path
from typing import List, Dict, Iterable, Union, Optional
from collections import defaultdict, deque
import numpy as np
from tqdm import tqdm

def create_intermediate_arrays(
    csv_path: Union[str, Path] = "../solution_dll_order.csv",
    imports_json_path: Union[str, Path] = "../importsRecursive.json",
    total: int = 10_000,
    dtype: str = "int32",
    memmap_path: Optional[Union[str, Path]] = None,
    as_lists: bool = False,
):
    print("Creating intermediate arrays")
    """
    Build a (total x total) cumulative matrix of updates.

    Row i (0-based) equals row i-1 plus the updates for iteration i:
      - iteration i uses DLL index dll_idx = solution_order[i] from CSV (row with index==i)
      - look up affected indices in importsRecursive.json under key dll_idx
      - add value i to each affected position
      - snapshot the whole 'current' vector into row i

    Args:
        csv_path: CSV with columns 'index,value' (index 0..total-1).
        imports_json_path: JSON mapping {dll_idx: [affected_index, ...]}.
        total: Number of iterations and width/height of the output.
        dtype: NumPy dtype for storage, e.g. 'int32' or 'int64'.
        memmap_path: If provided, store the (total x total) result as a NumPy memmap on disk.
        as_lists: If True, convert the final NumPy array to a Python list-of-lists before returning
                  (warning: very large in memory and slow).

    Returns:
        NumPy ndarray (shape (total, total)) or a list of lists if as_lists=True.
    """
    csv_path = Path(csv_path)
    imports_json_path = Path(imports_json_path)

    # --- Load solution order from CSV into fixed-size list ---
    solution_order: List[Optional[int]] = [None] * total
    with csv_path.open("r", newline="") as f:
        reader = csv.DictReader(f)
        if not {"index", "value"}.issubset(reader.fieldnames or set()):
            raise ValueError("CSV must have headers: index,value")
        for row in reader:
            try:
                idx = int(row["index"])
                val = int(row["value"])
            except (KeyError, ValueError) as e:
                raise ValueError(f"Bad CSV row: {row}") from e
            if not (0 <= idx < total):
                raise ValueError(f"CSV index {idx} out of range 0..{total-1}")
            solution_order[val] = idx
    missing = [i for i, v in enumerate(solution_order) if v is None]
    if missing:
        raise ValueError(f"Missing rows in CSV for indices: {missing[:10]}{'...' if len(missing) > 10 else ''}")

    # --- Load imports map from JSON; coerce keys/values to int/list[int] ---
    with imports_json_path.open("r") as f:
        raw_map = json.load(f)

    imports_map: Dict[int, List[int]] = {}
    for k, v in raw_map.items():
        key_int = int(k) if not isinstance(k, int) else k
        if v is None:
            imports_map[key_int] = []
        elif isinstance(v, list):
            imports_map[key_int] = [int(x) for x in v]
        elif isinstance(v, dict):
            imports_map[key_int] = [int(x) for x in v.values()]
        else:
            imports_map[key_int] = [int(v)]

    # Sanitize affected indices to be within [0, total)
    for k in list(imports_map.keys()):
        imports_map[k] = [x for x in imports_map[k] if isinstance(x, int) and 0 <= x < total]

    # --- Allocate output (NumPy array in RAM or memmap on disk) ---
    if memmap_path is not None:
        memmap_path = Path(memmap_path)
        out = np.memmap(memmap_path, mode="w+", dtype=dtype, shape=(total, total))
    else:
        out = np.zeros((total, total), dtype=dtype)  # will be fully filled below

    # Track current cumulative values (vector of length 'total')
    current = np.zeros((total,), dtype=dtype)



    # --- Main loop: cumulative updates and snapshot each row ---
    for i in range(total):
        dll_idx = solution_order[i]  # type: ignore
        affected: Iterable[int] = imports_map.get(dll_idx, [])
        if affected:
            # Vectorized in one go
            current[np.fromiter(affected, dtype=dtype)] += i
        # Snapshot the full current state into row i
        out[i, :] = current
    print("intermediate arrays Created")

    if as_lists:
        # WARNING: converting a 10k x 10k array to lists is very heavy in time & memory.
        return out.tolist()
    return out
if __name__ == "__main__":
    x = create_intermediate_arrays()
    print(x[1750].tolist())