#!/usr/bin/env python3
import json
import sys
from typing import Dict, List, Tuple, Iterable

Adj = Dict[str, List[Tuple[str, str]]]

def load_graph(path: str) -> Adj:
    with open(path, "r", encoding="utf-8") as f:
        raw = json.load(f)
    # Normalize to string keys and string dests
    g: Adj = {}
    for k, edges in raw.items():
        k_str = str(k)
        g[k_str] = [(str(dst), str(ch)) for dst, ch in edges]
    return g

def gen_strings(g: Adj, start_nodes: Iterable[str], length: int = 16):
    """Iterative DFS that yields strings of exactly `length` letters."""
    for s in start_nodes:
        stack = [(s, "")]  # (current_node, built_string)
        while stack:
            node, built = stack.pop()
            if len(built) == length:
                yield built
                continue
            # No outgoing edges? dead-end
            for nxt, ch in g.get(node, []):
                stack.append((nxt, built + ch))

def main():
    graph_path = "graph.json"
    start =  "0"
    length =  16

    g = load_graph(graph_path)


    start_nodes = [str(start)]

    for s in gen_strings(g, start_nodes, length):
        print(s)

if __name__ == "__main__":
    main()

#f1n1t3_st4t3_m4ch1n3s_4r3_fun@flare-on.com