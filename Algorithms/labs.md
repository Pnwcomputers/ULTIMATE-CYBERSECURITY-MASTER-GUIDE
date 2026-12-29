# 🧪 Offline Algorithm Labs: Pathfinding, Search, Detection & Data Integrity

**⚡ Jump to:** [Reproducibility Checklist](#️-reproducibility-checklist)

[Algorithm Index](./README.md) | [Lab Source Code](./labs/algorithm_lab.py)

<a id="purpose--scope"></a>
## 🎯 Purpose

These hands-on exercises use **synthetic data only**, the **Python 3 standard library**, and no network connections or privileged operations. The included source file is a teaching implementation, not a production router, SIEM, crypto library, or rate-limiting service.

**Prerequisites:** Python 3.10+ and a local checkout of this repository. The script uses typing annotations and data structures from the standard library. No pip install is required.

<a id="run-the-exercises"></a>
## 🏋️ Run The Exercises

From the repository root:

~~~bash
python3 Algorithms/labs/algorithm_lab.py
python3 Algorithms/labs/algorithm_lab.py --demo
~~~

On a system where Python is invoked as **python** rather than **python3**, replace the command accordingly. These commands run only local assertions and print toy examples. They do not send traffic, query real networks, change router configuration, or collect user data.

> [!NOTE]
> **Validation status:** The exercises include self-contained unit tests and deterministic fixtures. They should be executed in CI or locally before merging; the presence of tests is not a claim that they have already run successfully.

<a id="exercise-1-dijkstra--a-on-a-four-node-network"></a>
## 🏋️ Exercise 1: Dijkstra & A* On A Four-Node Network

Read [Graphs & Routing](./graphs-and-routing.md). The script stores a directed graph:

| Directed Edge | Cost |
|---|---:|
| A → B | 2 |
| A → C | 5 |
| B → C | 1 |
| B → D | 4 |
| C → D | 2 |

The table matches the explicit graph dictionary in the lab source.

**Predict:** What is the cheapest A → D path? A → B → C → D with weight 5. Dijkstra must reject negative weights. A* should return the same optimum using the supplied heuristic, which is a valid lower bound for these synthetic nodes.

**Try:** Increase B → C from 1 to 10; rerun the tests. Which route is now optimal? Adjust the expected result deliberately and show both the path and total. Then test an unreachable destination. Do not change OSPF costs on a production router for this exercise.

<a id="exercise-2-binary-search--ordered-records"></a>
## 🏋️ Exercise 2: Binary Search & Ordered Records

Read [Search & Indexing](./search-sorting-and-indexing.md). The lab implements a **lower-bound** binary search and compares it against Python's bisect_left:

~~~text
ordered = [2, 4, 4, 7]
target = 4
expected lower-bound index = 1
~~~

**Try:** Test an absent target, repeated values, and an empty list. Then intentionally provide an unsorted list. The routine has no way to infer the missing precondition: this illustrates why testing must establish **sortedness** rather than treating every returned integer as valid.

**Security application:** ordered asset identifiers, bounded lookup in a locally cached reference set, or locating the earliest event meeting a timestamp condition. In a production database, study the query plan and actual index rather than assuming it literally invokes this function.

<a id="exercise-3-sliding-windows--baselines"></a>
## 🏋️ Exercise 3: Sliding Windows & Baselines

Read [Detection & Streaming](./detection-and-recommendations.md).

The window-count lab uses invented event times 0, 5 and 10 seconds, with window 10:

| Event Time | Events In (t-10, t] |
|---|---:|
| 0 | 1 |
| 5 | 2 |
| 10 | 2 |

The event exactly at 0 has exited the window by time 10. This **open-left, closed-right** convention is explicit. Change the event ordering to trigger the validation error; real streaming engines must use watermarks or other event-time policies for late data.

**EWMA demonstration:** For values [10, 10, 20] and alpha 0.5, the baselines are [10, 10, 15]. With alpha 0.1, the third baseline is 11; with alpha 0.9, it is 19.

**Try:** Model an innocent scheduled backup that causes an event spike. Would the baseline alone justify an emergency block? It would not. Attach context and investigate false positives.

<a id="exercise-4-token-bucket-rate-limiting"></a>
## 🏋️ Exercise 4: Token Bucket Rate Limiting

A token bucket has a **refill rate** and a **burst capacity**.

Default fixture: capacity 2, rate 1 token/second. Two requests at time 0 are allowed, the third at 0 is rejected, one at 1 is allowed, and an additional request at time 1 is rejected.

**Try:** Increase capacity while keeping the rate constant. Observe that bursts become larger but sustained allowance stays bounded. Then model many users behind one NAT: why can a single-IP limiter block innocent requests? Review identity, distributed coordination and failure policy before transferring the idea to a production system.

<a id="exercise-5-compression--sha-256"></a>
## 🏋️ Exercise 5: Compression & SHA-256

The lab compresses a repeated **synthetic** byte string using Python zlib, checks that decompression returns identical bytes, and computes SHA-256. The test asserts that the repetitive input compresses smaller under this selected fixture.

**Try:** Replace the input with a short string and observe why the compressed size can be larger due to headers and overhead. Replace it with high-entropy random bytes and explain why little gain is expected. Use strictly bounded sample sizes.

**Trust question:** If a threat actor controls both a download and its advertised digest, does a match prove the file came from a trustworthy publisher? **No.** See [Compression, Hashing & Cryptography](./compression-hashing-and-crypto.md) and [Applied Cryptography](../Cryptography/applied-crypto.md).

<a id="exercise-6-build-a-detection-evaluation-table"></a>
## 🏋️ Exercise 6: Build A Detection Evaluation Table

Without accessing any real user or client logs, invent 1,000 events: 10 positive and 990 negative. Suppose a detector finds 9 positives but also flags 20 negatives. Compute:

| Metric | Calculation |
|---|---|
| Precision | 9 / (9 + 20) ≈ 31.0% |
| Recall | 9 / (9 + 1) = 90% |
| False-positive rate | 20 / 990 ≈ 2.02% |

This illustrates how base rate affects operator workload even when recall is high. Change the threshold in your hypothetical detector; record precision, recall, operating costs and missed detections.

<a id="visual-review--further-learning"></a>
## 🎓 Visual Review & Further Learning

| Diagram | What To Check |
|---|---|
| [Algorithm Families](../assets/diagrams/algorithm-families-cybersecurity-map.svg) | Where each technique belongs |
| [Weighted Graphs](../assets/diagrams/algorithms-dijkstra-astar-ospf-bgp.svg) | Cost versus policy versus latency |
| [Search & Indexing](../assets/diagrams/algorithms-search-index-ranking.svg) | Retrieval vs ranking vs authorization |
| [Compression, Hashing & AEAD](../assets/diagrams/algorithms-compression-hashing-encryption.svg) | Security properties not shared across algorithms |
| [TLS 1.3 Algorithms](../assets/diagrams/algorithms-tls13-cryptographic-pipeline.svg) | Authentication, KDF & AEAD composition |
| [Detection Pipeline](../assets/diagrams/algorithms-detection-evaluation-pipeline.svg) | Sensor coverage, correlation & validation |

For deeper security-specific comparisons, read [Cryptographic Algorithm Parallels](./cryptography-parallels.md).

<a id="reproducibility-checklist"></a>
## ☑️ Reproducibility Checklist

- Record interpreter version (**python3 --version**) and exact commit SHA.
- Run the included tests on a clean checkout; archive success/failure output.
- Run the demo and check Dijkstra and A* both report the same expected path.
- Explain whether measurements are **theoretical complexity** or actual observed wall-clock performance.
- Separate clean synthetic results from claims about real product/router implementations.
- Keep test data private, synthetic and clearly labeled; do not introduce production secrets.
- Require review and rollback controls before turning a toy score into a blocking rule.

<a id="extension-ideas"></a>
## 🗺️ Extension Ideas

| Extension | What You Would Measure |
|---|---|
| BFS vs Dijkstra | Hop count vs weighted cost on the same graph |
| A* heuristics | Number of nodes expanded with zero vs admissible spatial heuristic |
| Merge sort vs Python sort | Stability, performance, memory at increasing dataset sizes |
| Bloom filter | Approximate false-positive rate with different bit sizes/hash counts |
| Aho–Corasick matcher | Many patterns scanned once; normalization effects |
| Rate-limit keys | Fairness for multiple users on one IP |
| Compression safety | Expansion limit behavior on a deliberately **small, bounded** fixture |
| Anomaly thresholds | Precision, recall and base-rate impact |

<a id="references--related-repository-work"></a>
## 📎 See Also & Sources

| Resource | Why It Helps |
|---|---|
| [Python unittest](https://docs.python.org/3/library/unittest.html) | Run deterministic tests |
| [Python bisect](https://docs.python.org/3/library/bisect.html) | Reference sorted lookup |
| [Python heapq](https://docs.python.org/3/library/heapq.html) | Priority queues |
| [Wireshark Investigation](../Documentation/wireshark-defensive-investigations.md) | Cross-check real-world network evidence |
| [Wazuh/Snort/nzyme Architecture](../IncidentResponse/IDS%26IPS/unified-network-visibility-architecture.md) | Apply validated detection ideas to a real sensor stack |

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
