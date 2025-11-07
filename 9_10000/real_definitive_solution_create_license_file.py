from solve import getSolutionOrder, create_intermediate_arrays, int_to_json_path
from tqdm import tqdm
import json
import base64

def getDllSolutionArray(dll_number):
    path = int_to_json_path("./solutions_arrays/",dll_number)
    with open(path, "r") as f:
        data = json.load(f)

    return base64.b64decode(data["preimage"])


def main():
    print("Initializing...")
    solution_order = getSolutionOrder()

    #imports_non_recursive_dict = load_imports_json("../imports.json")
    print("Initialization END:")

    with open("output.bin", "wb") as f:
        with tqdm(total=10000) as pbar:
            i = 0
            for current_dll_int in solution_order:
                counter_bytes = current_dll_int.to_bytes(2, "little", signed=False)
                null_bytes = getDllSolutionArray(current_dll_int)
                f.write(counter_bytes + null_bytes)
                i += 1
                pbar.update(1)

if __name__=="__main__":
    main()