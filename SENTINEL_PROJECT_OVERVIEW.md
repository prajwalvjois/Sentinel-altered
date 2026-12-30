# Sentinel: Project Overview

**Intelligent Cyberattack Investigation Engine** · DSA Engineering Laboratory project

## 1. Introduction

Sentinel is a cybersecurity investigation engine. It models an organisation's network as a **weighted directed graph** and answers one question: *if this device were compromised, where could an attacker go next, and what should we fix first?*

You mark a device as compromised, and Sentinel works out the **blast radius** (everything an attacker could reach), the **most probable attack path** to each critical asset ("crown jewel"), **which systems to investigate first**, and **how a patch, firewall rule or isolation would change that exposure**. Every number it shows can be traced back to a formula or a measured change in the graph.

The complete backend, including the web server, is written in **pure C (C11)**, and every core data structure (graph, queue, stack, heap, hash tables, AVL tree, trie, linked lists, matrix) is **implemented from scratch**. The web interface only displays what the engine computes.

All data is a deterministic, **synthetic** network ("Northwind Logistics": 45 devices, 152 connections, 8 network segments). The CVE identifiers and CVSS scores are real (from NVD), but where they sit in the network is simulated. Reachable devices are *possible* attacker movement, not observed intrusions.

## 2. Problem Statement

Most security tools produce long lists of alerts and vulnerabilities, each scored on its own. A CVSS 9.8 flaw on an isolated test machine looks more urgent than a CVSS 7.5 flaw on a server that sits one hop from the domain controller. In reality the second one is often far more dangerous.

Real attacks are **chains**: an attacker gets into one machine and moves laterally, step by step, until they reach something valuable. Understanding risk therefore means understanding **relationships**: who can connect to whom, over which protocol, and how likely each step is to succeed. That is naturally a graph problem.

Security teams also have limited time. They need to know which few actions remove the most risk, and they need to justify those decisions. Sentinel addresses both needs: it finds the attack chains and it explains and measures every recommendation.

## 3. How Sentinel Works

The user loads a scenario (for example, Scenario A: a phished finance workstation, `WS-FIN-01`) and runs an investigation. The engine executes an eight-step pipeline:

1. **Resolve the device** (hash table): the device ID, IP address or hostname is looked up in O(1) average time.
2. **Blast radius** (BFS): a multi-source breadth-first search finds every reachable device, layered by hop distance.
3. **Trust cycles and path census** (DFS): depth-first search finds loops (e.g. DC-01 ⇄ DC-02 replication) and counts all simple routes to each crown jewel (838 in Scenario A).
4. **Most probable paths** (Dijkstra): each connection has a success likelihood *p*; its edge cost is −ln *p*, so the cheapest path is the most probable one.
5. **Investigation queue** (min-heap): reachable devices are ordered so the most urgent one comes out first.
6. **Vulnerability queue** (Floyd heapify): open vulnerabilities on reachable devices are built into a heap in O(n) and the top ten are extracted.
7. **Risk index** (AVL tree): changed device risk scores are re-keyed in a balanced tree, giving ranked lists and range queries.
8. **Narrative and recommendations**: the results are assembled into a readable report.

The user can then compare paths, open the **What-If Simulator** to patch, isolate or block, and watch the exposure numbers change, or replay the investigation step by step.

**Why use −ln p as the cost?** Because cost(path) = −ln *p*₁ − ln *p*₂ − … = −ln(*p*₁·*p*₂·…), minimising total cost is the same as maximising the path's probability. Since 0 < *p* ≤ 1, every cost is ≥ 0, which is exactly what Dijkstra's algorithm requires.

## 4. Data Structures and Algorithms

| Structure (custom C) | Why it is used | What it does in Sentinel |
|---|---|---|
| **Graph** (adjacency list) | The network is sparse (≈7.7% density), so a list uses O(V + E) memory | Represents devices and connections; edges can be disabled for firewall rules |
| **BFS** + circular queue | Explores level by level, O(V + E) | Blast radius, hop layers, fewest-hop path, "who can reach this database?" (BFS on the reversed graph) |
| **DFS** + linked stack (iterative) | Explores deeply; detects back edges | Trust-cycle detection, counting all simple paths (capped by depth and count) |
| **Dijkstra** | Optimal paths with non-negative costs, O((V + E) log V) | Most probable attack path to each crown jewel |
| **Indexed binary min-heap** | O(log n) push, pop and decrease-key; O(n) build | Dijkstra frontier, investigation queue, vulnerability queue, choke-point ranking |
| **Hash table** (separate chaining) | O(1) average lookup; resizes at load factor 0.75 | Device-ID and hostname index |
| **Hash table** (open addressing) | Linear probing with tombstones for safe deletion | IP-address index |
| **AVL tree** (LL, RR, LR, RL rotations) | Always balanced, so O(log n) insert, delete and search | Device risk index, CVSS severity index, top-k and range queries |
| **Trie** (41-way) | Prefix search in O(L), independent of the number of terms | Global search autocomplete over 222 terms |
| **Stack** | Last-in, first-out matches "undo the latest change" | What-if undo history; undo restores the exact previous state |
| **Doubly linked list** | O(1) step forwards and backwards | Investigation timeline replay |
| **Adjacency matrix** | Constant-time edge checks; suited to all-pairs work | List-vs-matrix comparison, Floyd–Warshall entry-point × crown-jewel heat map |

Each structure solves a real need in the product rather than being a stand-alone exercise. The engine also reports its own work (edges examined, heap comparisons, AVL rotations, trie nodes visited), so the cost of each algorithm can be seen live. For example, from `WS-FIN-01`, BFS on the adjacency list examines **95 edges**, while BFS on the matrix scans **1,260 cells**.

The code is tested by a custom C test harness (**48 tests, over 1,000 checks**) covering hash collisions, tombstones, all four AVL rotations, heap decrease-key, unreachable targets, equal-cost ties, exact undo, malformed input and the HTTP server. Every test also checks that all allocated memory was freed.

## 5. Novelty and Unique Features

Conventional network monitoring tools watch traffic and raise alerts; typical DSA projects implement one structure in isolation. Sentinel differs in the following ways, all of which are implemented:

- **Attack blast-radius analysis.** Instead of asking "is this device vulnerable?", Sentinel asks "if this device falls, what falls with it?" Multi-source BFS shows every reachable device in concentric hop layers.
- **Probability-based attack paths.** Using −ln *p* edge costs turns Dijkstra into a "most probable route" finder. Each hop's likelihood depends on the protocol, the target's worst open vulnerability, hardening (MFA/EDR) and firewalls.
- **Attack path comparison.** For the same source and target, Sentinel shows three different "worst" routes side by side: **fewest hops** (BFS), **most probable** (Dijkstra) and **highest vulnerability exposure** (DFS path census). This shows that there is no single answer to "the shortest attack path".
- **Interactive what-if simulation.** The user can patch a CVE, isolate a device, block a protocol between segments, add a firewall or harden a host, and immediately see measured changes in paths, reachable devices and the exposure index. A stack-based history lets every change be undone exactly. In Scenario C, four actions cut the paths from 948 to 439 and the exposure index from 53.0 to 43.1.
- **Choke-point analysis.** Sentinel virtually removes each device, connection or vulnerability in turn and measures how much exposure disappears, then ranks the candidates with the heap. This answers "which single fix helps most?"
- **Explainable risk prioritisation.** Device risk is a transparent six-factor formula: 100 × (0.30·severity + 0.20·criticality + 0.20·reach + 0.10·known-exploited + 0.10·exposure + 0.10·downstream). Every weight and contribution is shown, and devices are labelled **Act** (≥ 65), **Attend** (≥ 40) or **Track**.
- **Reverse reachability.** BFS on the transposed graph answers the defender's question "who could reach this database?" (Scenario B: 38 devices).
- **Investigation replay.** Every action is recorded in a doubly linked list timeline, which can be replayed forwards and backwards.
- **Ask Sentinel.** Plain-English questions (e.g. "path from WS-FIN-01 to DC-01" or "who can reach DB-CUST-01?") are answered by running the same graph analyses. It is rule-based, with no AI model or external API.
- **DSA laboratory.** Live, interactive demonstrations of hash collisions, AVL rotations, heap operations, trie search and list-vs-matrix benchmarks, using the same code that powers the product.
- **One integrated engine.** Over ten custom data structures work together in a single pipeline. The output is deterministic: fixed random seed and ID-based tie-breaking mean two runs produce byte-identical results, which a unit test checks.

## 6. Technology Stack

| Layer | Technology |
|---|---|
| Backend (engine and web server) | **C11**, using only the C standard library and the operating system's sockets |
| Web interface | **React 19**, **TypeScript**, **Vite**, **Tailwind CSS v4**, Framer Motion; custom SVG network canvas |
| Build and tests | Windows and Python build scripts (gcc, clang or Zig), CMake; custom C test harness |

The browser sends a command (e.g. `investigate`) over HTTP to the C program, whose built-in web server calls the engine directly and returns its answer as JSON. The same program also serves the web interface. All state and all analysis live in C.

## 7. Expected Outcome and Applications

Sentinel turns a list of devices and vulnerabilities into an **explained, prioritised investigation**: where an attacker can go, the most likely route, which assets are at risk, and which fixes reduce that risk the most, with numbers to back every claim.

The same ideas are useful in:

- **Security operations and incident response**: estimating the impact of a compromised device and deciding what to check first.
- **Vulnerability management**: patching by real-world reachability and impact, not by CVSS score alone.
- **Network design and segmentation**: testing firewall rules or isolation before deploying them.
- **Education**: showing how graph algorithms, heaps, hashing and balanced trees solve a real-world problem together.
- **Other dependency networks**: the same model applies to supply chains, power grids or software dependencies, wherever failure can spread along links.

*Sentinel is an educational simulation. It does not scan real networks.*
