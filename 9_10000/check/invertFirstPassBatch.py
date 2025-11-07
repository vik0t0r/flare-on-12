from invertFirstPass import invert_first_pass
from masked_search import maskedPatternSearch
from pprint import pprint
from pathlib import Path
from tqdm import tqdm
import json
import base64

def print_list_info(lst):
    print(f"Length: {len(lst)}")
    for i, val in enumerate(lst):
        print(f"[{i:04d}] 0x{val:016x}")



def find_starting_values(filepath):
    foundPat = maskedPatternSearch(filepath, None, "../patterns/invertFirstPass_startingValues.txt", quiet=True)

    captures = foundPat["matches"][0]["captures"]

    p = int(captures[0]["qwords_le"],16)
    E = int(captures[1]["qwords_le"],16)

    SEED_ODD = [int(x["qwords_le"], 16) for x in captures[2:18]]

    return p, E, SEED_ODD


def find_end_values(filepath):
    foundPat = maskedPatternSearch(filepath, None, "../patterns/invertFirstPass_lastComparision.txt",quiet=True)
    captures = foundPat["matches"][0]["captures"]
    T_even_vals = [int(x["qwords_le"], 16) for x in captures[0:16]]

    return T_even_vals



def get_first_pass_solution_from_file(filepath):
    p, E, SEED_ODD = find_starting_values(filepath)
    T_even_vals = find_end_values(filepath)
    return invert_first_pass(p, E, SEED_ODD, T_even_vals, quiet=True)


def main():
    path = "/home/victor/Documents/flare-on12/09/resources"

    folder = Path(path)
    files = list(folder.glob("*"))   # only top-level


    # Filter only files (exclude directories)
    files = [f for f in files if f.is_file()]

    solution = b""

    output_dict = {}

    for file in tqdm(files, desc="Processing files", unit="file"):
        solution = get_first_pass_solution_from_file(file)

        output_dict[file.stem] = base64.b64encode(solution).decode('utf-8')
        # decode be like ->     return base64.b64decode(output_dict[file.stem])

    with open("firstpass_inversions.json", "w", encoding="utf-8") as f:
        json.dump(output_dict, f, indent=2)

if __name__ == "__main__":
    main()