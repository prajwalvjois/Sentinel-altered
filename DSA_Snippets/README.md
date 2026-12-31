# DSA Snippets

The data structures and algorithms of the Sentinel backend, one per file, for viva revision.

Every function and struct here was **copied unchanged from the project's own C code**; only comments and layout differ. (One exception: `Choke_Point_Analysis.c` shortens the large `Engine` struct to the single field it uses.) Each file starts with its original source file, function names, purpose and complexity, then has two parts:

1. **Supporting code**: the structs and helpers needed to compile the file on its own.
2. **The implementation**: the part to study.

The files contain functions only, no `main`. To check that one compiles:

```
gcc -std=c11 -Wall -Wextra -c BFS.c
```

`Choke_Point_Analysis.c` gives "unused function" warnings, because its functions are `static` in the project.

Notation: V = vertices, E = edges, n = stored elements, m = table capacity, L = length of a word, k = results returned.

## Summary

| File | Original source | Main functions | Time | Space |
|---|---|---|---|---|
| **Graphs** | | | | |
| [Graph_Adjacency_List.c](Graph_Adjacency_List.c) | [graph.c](../engine/src/graph.c) | `graph_add_vertex`, `graph_add_edge`, `graph_remove_edge`, `graph_remove_vertex`, `graph_find_edge` | Add vertex O(1) amortised; add, find or remove edge O(out-degree); remove vertex O(V + E) | O(V + E) |
| [Graph_Transpose.c](Graph_Transpose.c) | [graph.c](../engine/src/graph.c) | `graph_transpose` | O(V + Σ in-degree²), near O(V + E) if sparse | O(V + E) |
| [BFS.c](BFS.c) | [graph.c](../engine/src/graph.c) | `graph_bfs` | O(V + E) | O(V) |
| [DFS.c](DFS.c) | [graph.c](../engine/src/graph.c) | `graph_dfs`, `next_enabled` | O(V + E) | O(V) + back edges |
| [Cycle_Detection.c](Cycle_Detection.c) | [graph.c](../engine/src/graph.c) | `graph_find_cycle` | O(V + E) | O(V) |
| [Dijkstra.c](Dijkstra.c) | [graph.c](../engine/src/graph.c) | `graph_dijkstra` | O((V + E) log V) | O(V) |
| [All_Simple_Paths.c](All_Simple_Paths.c) | [graph.c](../engine/src/graph.c) | `graph_paths`, `search_from` | Exponential: O(b^h), b = branching, h = hop limit | O(V + h) + stored paths |
| [Path_Reconstruction.c](Path_Reconstruction.c) | [graph.c](../engine/src/graph.c) | `graph_path_to` | O(path length) | O(path length) |
| [Adjacency_Matrix.c](Adjacency_Matrix.c) | [graph.c](../engine/src/graph.c) | `matrix_from_graph` | Build O(V² + E), edge test O(1) | O(V²) |
| [Matrix_BFS.c](Matrix_BFS.c) | [graph.c](../engine/src/graph.c) | `matrix_bfs` | O(V²) | O(V) |
| [Floyd_Warshall.c](Floyd_Warshall.c) | [graph.c](../engine/src/graph.c) | `matrix_floyd_warshall` | O(V³) | O(V²) |
| [Choke_Point_Analysis.c](Choke_Point_Analysis.c) | [analysis.c](../engine/src/analysis.c) | `reach_without`, `benefit_key` | O(V + E) per candidate | O(V) |
| **Linear structures** | | | | |
| [Circular_Queue.c](Circular_Queue.c) | [linear.c](../engine/src/linear.c) | `queue_enqueue`, `queue_dequeue`, `queue_front`, `queue_grow` | O(1); enqueue amortised | O(n) |
| [Stack.c](Stack.c) | [linear.c](../engine/src/linear.c) | `stack_push`, `stack_pop`, `stack_top` | O(1) | O(n) |
| [Doubly_Linked_List.c](Doubly_Linked_List.c) | [linear.c](../engine/src/linear.c) | `list_push_back`, `list_pop_front`, `list_at` | O(1); position i O(min(i, n − i)) | O(n) |
| [Dynamic_Array.c](Dynamic_Array.c) | [util.c](../engine/src/util.c) | `iv_push`, `iv_contains`, `iv_reverse`, `iv_copy` | Push O(1) amortised; the others O(n) | O(n) |
| [String_Buffer.c](String_Buffer.c) | [util.c](../engine/src/util.c) | `sb_write`, `sb_reserve`, `sb_printf` | O(1) amortised per character | O(length) |
| **Trees and heap** | | | | |
| [AVL_Tree.c](AVL_Tree.c) | [avl_tree.c](../engine/src/avl_tree.c) | `avl_insert`, `avl_erase`, `avl_find`, `rebalance`, `rotate_left`, `rotate_right`, `avl_inorder`, `avl_range`, `avl_first_k` | Insert, erase, find O(log n); in-order O(n); range and top-k O(log n + k) | O(n) |
| [Trie.c](Trie.c) | [trie.c](../engine/src/trie.c) | `trie_insert`, `trie_erase`, `trie_contains`, `trie_count_prefix`, `trie_autocomplete` | O(L); autocomplete O(L + nodes explored) | O(nodes × 41 pointers) |
| [Min_Heap.c](Min_Heap.c) | [min_heap.c](../engine/src/min_heap.c) | `heap_push`, `heap_pop`, `heap_update_key`, `heap_remove`, `sift_up`, `sift_down` | O(log n); peek O(1) | O(n + largest handle) |
| [Heapify.c](Heapify.c) | [min_heap.c](../engine/src/min_heap.c) | `heap_build` | O(n) | O(n) |
| **Hashing** | | | | |
| [Polynomial_Hash.c](Polynomial_Hash.c) | [hash_table.c](../engine/src/hash_table.c) | `poly_hash` | O(L) | O(1) |
| [Hash_Table_Chaining.c](Hash_Table_Chaining.c) | [hash_table.c](../engine/src/hash_table.c) | `chained_insert`, `chained_find`, `chained_erase`, `chained_rehash` | O(1) average, O(n) worst; rehash O(n + m) | O(n + m) |
| [Hash_Table_Linear_Probing.c](Hash_Table_Linear_Probing.c) | [hash_table.c](../engine/src/hash_table.c) | `open_insert`, `open_find`, `open_erase`, `open_locate`, `open_rehash` | O(1) average, O(m) worst; rehash O(n + m) average | O(m) |
| **Other algorithms** | | | | |
| [Binary_Search.c](Binary_Search.c) | [json.c](../engine/src/json.c) | `find_key`, `json_set`, `json_get` | Search O(log n); sorted insert O(n) | O(1) extra |
| [SplitMix64.c](SplitMix64.c) | [util.c](../engine/src/util.c) | `rng_next`, `rng_range`, `rng_unit` | O(1) | O(1) |

Hash-table times count key comparisons; hashing and comparing a key also takes O(L).

## How each one works

### Graphs

- **Adjacency list:** an array of vertices, each with a linked list of outgoing edges. Devices are vertices; an edge means "an attacker here could move there". Removed vertices leave a dead slot so other ids stay valid.
- **Transpose:** builds a copy with every edge reversed. BFS on it finds everything that can reach a given device.
- **BFS:** enqueue the sources, then repeatedly dequeue a vertex and enqueue its unseen neighbours. The queue gives fewest hops first. Used for the blast radius.
- **DFS:** pushes a frame (vertex, next edge) on a stack and always continues from the top. An edge to a vertex still on the path is a back edge.
- **Cycle detection:** the same DFS with three colours. Reaching a grey vertex means a cycle; parent pointers list its members.
- **Dijkstra:** always settles the closest unsettled vertex, then relaxes its edges, lowering keys in the heap. Edge cost is −ln(probability), so the cheapest path is the most probable attack.
- **All simple paths:** choose a neighbour, explore it, undo the choice. A hop limit and a path limit keep it practical.
- **Path reconstruction:** follow parent pointers from the target back to the source, then reverse.
- **Adjacency matrix:** an n × n table of costs in one memory block. Fast edge test, but it uses V² space even when most cells are empty.
- **BFS on the matrix:** the same algorithm, but finding neighbours means scanning a whole row.
- **Floyd-Warshall:** for each middle vertex k, checks whether going i → k → j is cheaper than the best i → j so far.
- **Choke points:** ignores one device or connection, runs BFS again and counts what is still reachable. The biggest drop is the best place to defend. Trying every device costs O(V(V + E)).

### Linear structures

- **Circular queue:** an array used as a ring. The rear is `(head + size) % cap`, so nothing is ever shifted. Doubles when full. Used by BFS.
- **Stack:** a linked list whose head is the top. Used by DFS and by undo in the what-if simulator.
- **Doubly linked list:** `head` and `tail` pointers, with `prev` and `next` in each node. Used for the investigation timeline.
- **Dynamic array and string buffer:** double the capacity when full, so the average cost of an append stays constant.

### Trees and heap

- **AVL tree:** a binary search tree whose left and right heights differ by at most 1. After an insert or delete, rotations (LL, RR, LR, RL) repair the balance. Used for the risk and CVSS indexes.
- **Trie:** one node per character, so words with the same beginning share nodes. Each node counts the words below it. Used by the search box.
- **Min-heap:** a complete binary tree in an array; the parent of `i` is `(i − 1) / 2`. A second array stores each item's position, which makes decrease-key fast. Used by Dijkstra and the priority queues.
- **Heapify:** puts all keys in the array, then sifts down from the last parent to the root. O(n) instead of O(n log n).

### Hashing

- **Polynomial hash:** `h = h * 31 + character`, modulo 2⁶⁴.
- **Separate chaining:** each bucket holds a linked list. The table doubles when the load factor passes 0.75. Used for device ids, hostnames and vulnerability ids.
- **Linear probing:** a collision moves on to the next slot. A deleted entry leaves a tombstone so later searches do not stop too early. Grows before the load passes 0.6. Used for IP addresses.

### Other algorithms

- **Binary search:** halves the range of sorted keys each time. If the key is missing, it returns the position where it should be inserted.
- **SplitMix64:** a random number generator that repeats exactly for the same seed, so the example network is always the same.

## Not included, and why

- **Sorting:** the project has no sorting algorithm of its own. It calls the C library's `qsort` with comparison functions such as `compare_targets` in [investigate.c](../engine/src/investigate.c). The benchmark in [lab.c](../engine/src/lab.c) also pushes and then pops every key of the min-heap, which outputs them in sorted order.
- **Plain binary search tree:** the only search tree is the AVL tree.
- **JSON tree and parser:** [json.c](../engine/src/json.c) has an n-ary tree and a recursive-descent parser. They are supporting code for talking to the web page; they are explained by comments in that file.
