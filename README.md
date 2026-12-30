<div align="center">

# 🛡️ Sentinel

### Intelligent Cyberattack Investigation Engine

**A pure C data-structures-and-algorithms engine for network topology analysis, attack-path discovery, vulnerability prioritisation and what-if security simulation.**

![C11](https://img.shields.io/badge/C-11-A8B9CC?logo=c&logoColor=white)
![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)
![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178C6?logo=typescript&logoColor=white)
![Tests](https://img.shields.io/badge/tests-48%20passing-2ea44f)
![License](https://img.shields.io/badge/license-MIT-blue)

</div>

---

## 📖 Introduction

Sentinel models an organisation's network as a **weighted directed graph**. You mark a device as compromised (a *simulation*), and Sentinel works out:

- **where an attacker could move next** (the blast radius),
- **the most probable route** to each critical asset ("crown jewel"),
- **which systems to investigate first**, and why,
- **how a patch, a firewall rule or isolating a device changes that exposure**, measured rather than guessed.

It does not just list alerts. It explains the relationships behind them: every path, score and recommendation can be traced to a formula and to a measured change in the graph.

Every data structure (graph, queues, stacks, heap, hash tables, AVL tree, trie, linked lists, matrix) is **implemented from scratch in pure C (C11)**, and so is the web server. The web interface only renders what the engine computes.

> [!NOTE]
> All data is a deterministic **synthetic** network ("Northwind Logistics": 45 devices, 152 connections, 8 segments). CVE identifiers and CVSS v3.x scores are real (from NVD), but their placement on devices is simulated. Reachable systems are *potential* attacker movement, never observed intrusions.

---

## ✨ Key features

| Feature | What it does | Powered by |
|---|---|---|
| 🎯 **Attack-path discovery** | The most probable route from a compromised device to every crown jewel | Dijkstra on `−ln p` edge costs + indexed min-heap |
| 💥 **Blast radius** | Everything reachable, layered by hop distance | Multi-source BFS (circular queue) |
| 🔀 **Path comparison** | Fewest hops vs most probable vs highest vulnerability exposure, side by side | BFS · Dijkstra · DFS path census |
| 🔁 **Reverse reachability** | "Who could reach this database?" | BFS on the transposed graph |
| 🔄 **Trust-cycle detection** | Finds loops such as domain-controller replication | DFS colouring (back edges) |
| 📊 **Explainable risk scoring** | Six-factor device score with every weight and contribution shown | AVL-tree risk index, range queries |
| 🧯 **Vulnerability prioritisation** | CVSS + criticality + reachability + KEV + exposure | Floyd heapify + extract-min |
| 🧪 **What-if simulator** | Patch, isolate, block protocols, add firewalls, harden; see the exposure change; undo exactly | Stack-based undo history |
| 🚧 **Choke-point analysis** | Which single device, edge or patch removes the most exposure | Virtual removal + BFS/Dijkstra, ranked by heap |
| 🔎 **Global search** | Autocomplete over IDs, hostnames, IPs and CVEs | 41-way trie |
| 🎞️ **Investigation replay** | Step through the timeline forwards and backwards | Doubly linked list |
| 🧠 **Ask Sentinel** | Plain-English questions answered from graph analyses (rule-based, no LLM, no paid API) | Hash indexes + the same algorithms |
| 🔬 **DSA laboratory** | Interactive hash collisions, AVL rotations, heap operations, trie, list-vs-matrix and benchmarks | Each structure, live |

---

## 🖼️ Screenshots

Captured from the running application (Scenario A loaded).

| Command centre | Investigation workspace |
|---|---|
| ![Command centre](docs/screenshots/command-centre.png) | ![Investigation](docs/screenshots/investigation.png) |
| **Network topology** | **What-if simulator** |
| ![Network topology](docs/screenshots/topology.png) | ![What-if simulator](docs/screenshots/simulator.png) |
| **DSA laboratory** | **Vulnerability intelligence** |
| ![DSA laboratory](docs/screenshots/lab.png) | ![Vulnerabilities](docs/screenshots/vulnerabilities.png) |

---

## 🏗️ Architecture

```mermaid
flowchart LR
    subgraph WEB["Web UI - web/"]
        UI["React 19 + TypeScript<br/>Vite, Tailwind CSS v4<br/>custom SVG network canvas"]
    end
    subgraph ENG["One C program - engine/"]
        HTTP["HTTP server on port 8787<br/>command allow-list, request limits<br/>static files, no libraries"]
        CORE["Engine state and dispatcher<br/>about 40 commands"]
        DSA["Custom DSA library<br/>graph, heap, hash, AVL, trie, lists"]
        DATA["Seeded dataset<br/>scenarios A, B, C"]
        CORE --> DSA
        CORE --> DATA
    end
    UI -->|"POST /api/command (JSON)"| HTTP
    HTTP -->|"function call"| CORE
    HTTP -->|"JSON result and timing"| UI
```

- **The C engine owns all state.** The UI never computes a finding; it renders engine answers.
- **One program, one thread.** The server handles all connections in a single `poll()` loop and calls the engine directly, so commands never overlap and no locks are needed.
- **Deterministic.** SplitMix64 with a fixed seed, heap ties broken by ID, edge lists kept in insertion order. Two runs give byte-identical output, and a unit test checks this.

### The investigation pipeline

```mermaid
flowchart LR
    A["1. Hash lookup<br/>resolve ID, IP, hostname"] --> B["2. BFS<br/>blast radius, hop layers"]
    B --> C["3. DFS<br/>trust cycles, path census"]
    C --> D["4. Dijkstra<br/>most probable paths"]
    D --> E["5. Min-heap<br/>investigation queue"]
    E --> F["6. Floyd heapify<br/>vulnerability queue"]
    F --> G["7. AVL re-key<br/>risk index"]
    G --> H["8. Narrative<br/>and recommendations"]
```

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · API reference: [docs/API.md](docs/API.md)

---

## 🧰 Technology stack

| Layer | Technology |
|---|---|
| Backend (engine and web server) | **C11**, only the C standard library and the operating system's sockets |
| Build | `engine/build.cmd` (Windows), `engine/build.py` or `CMakeLists.txt`; gcc, clang or Zig's C compiler |
| Frontend | **React 19**, **TypeScript**, **Vite**, **Tailwind CSS v4**, Framer Motion, Lucide icons |
| Fonts | Archivo (variable), JetBrains Mono (self-hosted via Fontsource) |
| Tests | Custom C test harness: 48 tests, over 1,000 checks, covering the structures, the engine, the HTTP server and memory leaks |

---

## 🧮 DSA concepts and their applications

| Structure (custom C) | Used for in Sentinel |
|---|---|
| **Graph** (adjacency list, linked edge lists) | The network itself; every attack-path algorithm; transpose for reverse reachability |
| **BFS** (circular queue) | Blast radius, hop layers, fewest-hop paths, "who can reach this asset?" |
| **DFS** (linked stack, iterative) | Exploration order, trust-cycle detection (back edges), simple-path census |
| **Dijkstra** (indexed min-heap) | Most probable attack path, since edge cost = `−ln p` |
| **Indexed binary min-heap** (decrease-key, remove, Floyd build) | Dijkstra frontier, investigation queue, vulnerability queue, choke-point ranking |
| **Hash table, separate chaining** (resize at 0.75) | Device-ID and hostname index |
| **Hash table, open addressing** (linear probing, tombstones) | IP-address index |
| **AVL tree** (LL, RR, LR, RL rotations) | Device risk index, CVSS severity index, range queries, top-k |
| **Trie** (41-way, prefix counts) | Search-bar autocomplete over 222 terms |
| **Stack** | What-if undo history (LIFO) |
| **Doubly linked list** | Investigation timeline replay |
| **Adjacency matrix** | List-vs-matrix comparison, Floyd–Warshall entry-point × crown-jewel heat map |

### Why `−ln p`?

Each connection has a success likelihood `p`. Setting the edge cost to `−ln p` means:

```
cost(path) = −ln p₁ − ln p₂ − … − ln pₖ = −ln(p₁ · p₂ · … · pₖ)
```

so **the cheapest path is the most probable attack path**, and `e^(−cost)` is its likelihood. Because `0 < p ≤ 1`, every cost is ≥ 0, which is exactly what Dijkstra requires.

### Transparent scoring

- **Hop likelihood:** `p = baseP(protocol)`, raised by the worst open vulnerability on the target: `p' = 1 − (1 − p)(1 − 0.9·CVSS/10)`. It is halved for hardened targets (MFA/EDR) and multiplied by 0.6 behind an inspection firewall.
- **Device risk (0–100):** `100 × (0.30·severity + 0.20·criticality + 0.20·reach + 0.10·KEV + 0.10·exposure + 0.10·downstream)`. **Act** ≥ 65, **Attend** ≥ 40, otherwise **Track**.
- **Vulnerability priority:** `100 × (0.40·CVSS/10 + 0.20·criticality + 0.20·reach + 0.10·KEV + 0.10·exposure)`.

Full explanations, invariants and proofs: [docs/DSA.md](docs/DSA.md). Domain research and sources: [docs/RESEARCH.md](docs/RESEARCH.md).

---

## 🚀 Installation

### Prerequisites

| Tool | Version | Notes |
|---|---|---|
| **C11 compiler** | gcc or clang | see below if you have none |
| **Node.js** | 20 or newer | only to build the web UI; not needed to run Sentinel |
| **Python** | 3.9 or newer | optional: only for `engine/build.py` |

No C compiler? Install Zig's portable clang toolchain into a virtual environment; the build scripts detect it automatically:

```bash
python -m venv .venv
# Windows:      .venv\Scripts\pip install ziglang
# macOS/Linux:  .venv/bin/pip install ziglang
```

> The first build with Zig can take several minutes while it builds its runtime cache; later builds take seconds.

### Get the code and build

```bash
git clone https://github.com/shivamrana112/Sentinel.git
cd Sentinel

# 1. Build the C backend and run its tests
python engine/build.py --test      # any system
engine\build.cmd test              # Windows, without Python

# 2. Install and build the web UI
npm --prefix web install
npm --prefix web run build
```

Or, with CMake: `cmake -S engine -B engine/build && cmake --build engine/build`.

---

## ▶️ Running locally

```bash
engine/build/sentinel_engine --serve          # Windows: engine\build\sentinel_engine --serve
```

Open **http://localhost:8787**. That is the whole app: one C program serves the built UI and answers its requests. Stop it with Ctrl+C.

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `8787` | HTTP port (or give it on the command line: `--serve 9000`) |
| `HOST` | `127.0.0.1` | bind address (local only by default) |

See [`.env.example`](.env.example). Sentinel needs **no API keys or secrets**.

**UI development with hot reload:** keep the server running and start `npm --prefix web run dev` (Vite on :5173 proxies `/api` to :8787).

**Terminal demo without the UI:** `engine/build/sentinel_engine --demo`.

**Scripting:** without options the program reads one JSON command per line from standard input and writes one JSON reply per line: `{"id": 1, "cmd": "investigate"}`.

---

## 🧪 Testing

```bash
python engine/build.py --test             # build, then run all 48 tests
engine\build.cmd test                     # the same on Windows, without Python
python engine/build.py --debug --test     # with undefined-behaviour checks
```

The tests cover: empty and disconnected graphs, duplicate devices, forced hash collisions, tombstones, a full open-addressing table, resizing, all four AVL rotations and two-child deletion, AVL height bounds after 2,000 random operations, empty heaps, decrease-key, missing trie prefixes, unreachable destinations, equal path costs, dynamic graph updates, deterministic output, undo restoring state exactly, malformed JSON, and the HTTP server over real sockets (all three scenarios, bad requests, split and parallel requests, path traversal). Every test also checks that all memory was freed.

> On Windows, stop the running server before rebuilding: the linker cannot overwrite a program that is in use.

---

## 🕵️ Example investigation workflow

```mermaid
sequenceDiagram
    actor Analyst
    participant UI as Web UI
    participant E as C engine
    Analyst->>UI: Load Scenario A (WS-FIN-01 phished)
    UI->>E: loadScenario {id: "A"}
    Analyst->>UI: Run investigation
    UI->>E: investigate
    E-->>UI: 27 reachable · 7 crown jewels · 838 paths
    Analyst->>UI: Compare paths to DC-01
    UI->>E: comparePaths
    E-->>UI: BFS vs Dijkstra vs DFS routes
    Analyst->>UI: Patch, block SMB, isolate JUMP-01
    UI->>E: intervene ×3
    E-->>UI: exposure before → after
    Analyst->>UI: Undo ×3
    E-->>UI: baseline restored exactly
```

| Scenario | Starting point | What Sentinel shows |
|---|---|---|
| **A** Compromised finance workstation | `WS-FIN-01` | 27 reachable devices, 7 crown jewels exposed, 838 simple paths. The ledger database is one SQL hop away (81%); DC-01 is reached through the EternalBlue file server and PrintNightmare (80%). |
| **B** Exposed customer database | `DB-CUST-01` | 38 devices can reach it. Log4Shell on the customer portal and MOVEit are one-hop entry points (80.5%). |
| **C** Security intervention | `INTERNET` | Baseline: 948 paths, exposure index 53.0. Patching ProxyLogon and Log4Shell, blocking SMB from CORP to SRV and isolating JUMP-01 gives 439 paths and exposure 43.1. Undo restores the baseline exactly. |

A step-by-step demo script is in [docs/DEMO.md](docs/DEMO.md).

---

## ⏱️ Algorithm complexity

| Operation | Time | Space |
|---|---|---|
| BFS / DFS (adjacency list) | O(V + E) | O(V) |
| BFS (adjacency matrix) | O(V²) | O(V²) |
| Dijkstra (indexed binary heap) | O((V + E) log V) | O(V) |
| Floyd–Warshall | O(V³) | O(V²) |
| Simple-path enumeration (DFS) | O(b^k), capped by depth and count | O(k) |
| Heap push / pop / decrease-key / remove | O(log n) | O(n) |
| Heap build (Floyd) | O(n) | — |
| Hash insert / find / erase | O(1) average, O(n) worst | O(n) |
| AVL insert / erase / find | O(log n) | O(n) |
| AVL range query / top-k | O(log n + k) | — |
| Trie insert / prefix count | O(L) | O(41 · nodes) |
| Choke-point analysis (vertices) | O(V · (V + E)) | O(V) |
| Undo (stack pop) / timeline step | O(1) | — |

Measured in the DSA laboratory: from WS-FIN-01, list BFS examines **95 edges** while matrix BFS scans **1,260 cells**; 2,000 trie prefix searches over 20,000 names take about **40 ms** against about **650 ms** for a linear scan (timings vary by machine).

---

## 📁 Project structure

```
Sentinel/
├── engine/                     the whole backend, in C11
│   ├── include/sentinel/       one header per module
│   ├── src/
│   │   ├── graph.c             adjacency list, BFS, DFS, Dijkstra, matrix
│   │   ├── min_heap.c          indexed binary min-heap
│   │   ├── hash_table.c        chaining + open addressing
│   │   ├── avl_tree.c          AVL with LL/RR/LR/RL rotations
│   │   ├── trie.c              41-way trie
│   │   ├── linear.c            circular queue, linked stack, doubly linked list
│   │   ├── model.c             protocols, CVE catalogue, scoring formulas
│   │   ├── dataset.c           seeded network, scenarios A/B/C
│   │   ├── engine.c            indexes, edge weights, topology editing, commands
│   │   ├── investigate.c       the investigation pipeline
│   │   ├── analysis.c          path comparison, reachers, choke points, queries
│   │   ├── simulator.c         what-if interventions and undo
│   │   ├── report.c            overview, report, Ask Sentinel
│   │   ├── lab.c               DSA laboratory and benchmarks
│   │   ├── json.c, util.c      JSON values, checked allocation, string buffers
│   │   ├── server.c            HTTP server
│   │   └── main.c              --serve, --demo, line protocol
│   ├── tests/                  test_main.c, test_server.c
│   ├── build.py, build.cmd     build scripts
│   └── CMakeLists.txt
├── web/                        React + TypeScript UI
│   └── src/
│       ├── pages/              CommandCentre, Topology, Investigation,
│       │                       Vulnerabilities, Simulator, Lab, Reports
│       └── components/         NetworkCanvas, DeviceDrawer, HeapTree, …
├── docs/                       ARCHITECTURE, DSA, API, DEMO, RESEARCH, screenshots
├── .env.example
├── LICENSE
└── README.md
```

---

## 🔭 Future improvements

- **Richer attack semantics:** model privileges and credentials as separate graph layers (as MulVAL and BloodHound do), not one protocol per directed pair.
- **Live threat data:** EPSS and CISA KEV feeds instead of the illustrative values.
- **More algorithms:** Yen's k-shortest paths, dominator trees for guaranteed choke points, min-cut segmentation suggestions.
- **Real topology import:** Nmap XML, BloodHound JSON or cloud inventory exports.
- **Persistence:** a B+ tree on-disk vulnerability index and saved investigations.
- **Optional narration:** an LLM could rephrase the deterministic findings, without being allowed to invent any.

---

## 👥 Contributors

Built as a **DSA Engineering Laboratory** project.

| Contributor | Role |
|---|---|
| [@shivamrana112](https://github.com/shivamrana112) | Design, C engine, web UI, documentation |

Contributions are welcome: open an issue or a pull request. Please run the tests before submitting.

---

## 📄 License

Released under the [MIT License](LICENSE).

<div align="center"><sub>Sentinel is an educational simulation. It does not scan real networks and makes no claims about real systems.</sub></div>
