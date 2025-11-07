#!/usr/bin/env python3
import os, re, json
from concurrent.futures import ThreadPoolExecutor, as_completed
import pefile
from pefile import PEFormatError
from tqdm import tqdm

# ===== CONFIGURATION =====
INPUT_DIR     = "/home/victor/Documents/flare-on12/09/resources"
OUTPUT_JSON   = "./importsRecursive.json"
THREADS       = 8          # 0 = auto
EXISTING_ONLY = False       # only include imports that actually exist in folder
# =========================

PATTERN = re.compile(r'^\d{4}\.dll$', re.IGNORECASE)

def is_4digit(name): return bool(PATTERN.match(name))

def dll_to_int(name):
    """ Convert '0034.dll' -> int(34) """
    return int(os.path.splitext(name)[0])

def find_dlls(root):
    out = []
    for dp, _, files in os.walk(root):
        for fn in files:
            if is_4digit(fn):
                out.append(os.path.join(dp, fn))
    return out

def read_imports(path):
    """Return list of imported DLL names, [] on failure."""
    try:
        pe = pefile.PE(path, fast_load=True)
    except PEFormatError:
        return []
    except Exception:
        return []
    try:
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']]
        )
    except Exception:
        return []
    finally:
        try: pe.close()
        except: pass

    out = []
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = entry.dll
        if isinstance(dll, bytes):
            dll = dll.decode('ascii', 'ignore')
        out.append(dll)
    # dedupe
    seen = {}
    for n in out:
        if n: seen.setdefault(n.lower(), n)
    return list(seen.values())

def build_graph(input_dir, threads):
    dll_paths = find_dlls(input_dir)
    present = {os.path.basename(p).lower() for p in dll_paths}
    graph = {}

    with tqdm(total=10000) as pbar:

        def process_one(p):
            name = os.path.basename(p)
            imports = read_imports(p)
            imports = [n for n in imports if is_4digit(n)]
            if EXISTING_ONLY:
                imports = [n for n in imports if n.lower() in present]
            seen = {}
            for n in imports: seen.setdefault(n.lower(), n)
            seen.setdefault(name,name)
            pbar.update(1)
            return name, list(seen.values())

        maxw = threads if threads > 0 else None
        with ThreadPoolExecutor(max_workers=maxw) as ex:
            futures = [ex.submit(process_one, p) for p in dll_paths]
            for future in as_completed(futures):
                try:
                    k,v = future.result()
                    graph[k] = v
                except:
                    pass
    return graph

def compute_recursive(graph):
    # lower-case version for DFS
    lower_graph = {k.lower(): [x.lower() for x in v] for k,v in graph.items()}
    memo = {}

    def dfs(u, visited):
        if u in memo: return memo[u]
        acc = set()
        for v in lower_graph.get(u, []):
            acc.add(v)
            if v not in visited:
                visited.add(v)
                acc.update(dfs(v, visited))
                visited.remove(v)
        memo[u] = acc
        return acc

    out = {}
    for name in graph:
        base_l = name.lower()
        reachable = dfs(base_l, set([base_l]))
        # convert lower-case names to int
        ints = []
        for dll_l in reachable:
            dll_full = dll_l.upper() + ".dll" if not dll_l.endswith(".dll") else dll_l
            try:
                ints.append(dll_to_int(dll_l))
            except:
                print("ERROR")
                pass
        ints.append(dll_to_int(name))
        out[dll_to_int(name)] = sorted(set(ints))

    return out

def main():
    input_dir = os.path.abspath(INPUT_DIR)
    out_json  = os.path.abspath(OUTPUT_JSON)
    if not os.path.isdir(input_dir):
        print("Input not found:", input_dir)
        return

    print("[*] Building graph...") #11:26 MIN
    #graph = build_graph(input_dir, THREADS)
    graph = {}
    with open("imports.json") as inputJson:
        graph = json.load(inputJson)

    print("[*] Computing recursive dependencies...") #
    result_ints = compute_recursive(graph)

    os.makedirs(os.path.dirname(out_json) or ".", exist_ok=True)
    tmp = out_json + ".tmp"
    with open(tmp, "w") as f:
        json.dump(result_ints, f, indent=2, sort_keys=True)
    os.replace(tmp, out_json)

    print("[OK] Wrote:", out_json)

if __name__ == "__main__":
    main()
