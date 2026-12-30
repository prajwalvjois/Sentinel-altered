# Architecture

```
┌──────────────────────────── web/ (React 19 + TypeScript + Vite) ────────────────────────────┐
│ Command centre │ Topology │ Investigation │ Vulnerabilities │ Simulator │ DSA lab │ Reports │
│ store.tsx caches engine answers; NetworkCanvas (SVG) draws positions, states and overlays    │
└───────────────────────────────────────────┬─────────────────────────────────────────────────┘
                                            │ POST /api/<command>  {args}
┌───────────────────────────────────────────▼─────────────────────────────────────────────────┐
│ engine/ (C11, one program)                                                                  │
│                                                                                             │
│  main.c         --serve, --demo, or JSON lines on stdin/stdout                              │
│  server.c       HTTP: poll() loop, command allow-list, request limits, static files         │
│        │ engine_reply(engine, cmd, args)                                                    │
│  engine.c       state, indexes, edge weighting, risk scoring, topology editing, timeline    │
│  dataset.c      deterministic network, scenarios        model.c  catalogue, formulas        │
│  investigate.c  investigation pipeline, metrics, blast radius, explanation                  │
│  analysis.c     traversals, path comparison, reachers, vulnerabilities, choke points        │
│  simulator.c    what-if interventions and undo                                              │
│  report.c       Ask Sentinel, report, overview                                              │
│  lab.c          DSA lab sandboxes, adjacency matrix, benchmarks, complexity table           │
│                                                                                             │
│  graph · min_heap · hash_table · avl_tree · trie · linear (queue, stack, list) · json       │
└─────────────────────────────────────────────────────────────────────────────────────────────┘
```

## Responsibilities

| Layer | Owns | Never does |
|---|---|---|
| Engine | All state, every data structure, every algorithm, scoring, explanations | Networking, UI |
| Server (`server.c`) | HTTP, request validation (command allow-list, sizes, JSON), static files | Any analysis |
| Web UI | Layout, interaction, animation of engine traces | Computing findings or scores |

## Investigation pipeline (`investigate.c`)

1. **Hash lookup**: resolve each compromised device through `id_index` (separate chaining) and record bucket and comparisons.
2. **BFS** (multi-source) gives the reachable set, hop layers and parents.
3. **DFS** from the first source gives the discovery order and back edges; `graph_find_cycle` returns one example cycle.
4. **Dijkstra** (multi-source) gives the most probable path to every crown jewel. Each path also gets a **DFS census** of alternative simple paths.
5. **Vulnerability records** on reachable devices are loaded into a heap with **Floyd heapify**, and the top 10 are extracted.
6. **Min-heap queue**: reachable devices are pushed with key `100 − risk`, then extract-min ×12. Every swap is recorded for the UI replay.
7. **AVL update**: the risk index is re-keyed and the rotations are recorded.
8. **Classification**: confirmed (simulated) compromise, potentially reachable, vulnerable and reachable, critical assets exposed.
9. **Narrative**: deterministic sentences built from the results above. Timeline events are appended to the doubly linked list.

## Edge weighting

`engine_recompute_edges` runs whenever a vulnerability is patched or a device is hardened, so every algorithm sees current weights:

```
p  = baseP(protocol)                         // e.g. SMB 0.50, RDP 0.45, LDAP 0.25, CRED 0.75
p  = 1 − (1 − p)(1 − 0.9·cvss/10)            // best open vuln on the target over that protocol
p *= 0.5   if target.hardened                // MFA + EDR
p *= 0.6   if edge.inspected                 // crosses a newly added inspection firewall
cost = −ln(clamp(p, 0.01, 0.99))
```

## What-if and undo

`cmd_intervene` mutates the model (connections disabled, vulnerability records patched, device status, criticality, or a new firewall vertex plus inspected edges), recomputes the weights, re-keys the AVL index and pushes an `UndoRecord` onto the `LinkedStack`. `cmd_undo` pops the record and inverts exactly the recorded changes. The baseline metrics are captured when a scenario loads (or on demand), and the simulator compares the current metrics with them.

## Determinism

- SplitMix64 PRNG with the fixed seed `0x5E471E1` for generated workstations and their weaknesses.
- Edge lists keep insertion order; heap ties break by handle; sorting ties break by id.
- The test `engine_deterministic_dataset` checks that two engines produce byte-identical topology, and `engine_scenario_a_investigation` checks that repeated investigations produce identical paths.

## Error handling

- C has no exceptions. A function that can fail returns `NULL` (or -1) after storing a user-facing message with `engine_fail` ("no device matches 'X'", "connection already exists", "the open-addressing table is full…"). Callers pass the failure up, and `engine_reply` turns it into `{ok:false, error}`.
- The server returns 404 for unknown commands, 400 for invalid JSON, malformed requests or engine errors, 405 for other methods, 413 for bodies over 1 MB and 431 for oversized headers.
- The UI shows errors as toasts or inline notes and every page has an empty state, so no control fails silently.

## Memory and connections

- Each type has an init and a free function, and headers state who owns what: `json_set` and `json_push` take ownership, `json_get` lends. All allocations go through `x_malloc` / `x_free`, which count live blocks; every test checks that the count returns to its starting value.
- The generic containers (AVL tree, stack, doubly linked list) store copies of `elem_size` bytes and take a comparison function, like `qsort`.
- One thread serves up to 64 connections with `poll()` (`WSAPoll` on Windows). Idle connections close after 15 seconds. The server listens on this computer only unless `HOST` says otherwise.
