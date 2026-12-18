# RQ3 lab test: per-destination counters under load

Run 2026-12-18T18:28:07+00:00 on Linux 7.0.0-1020-azure (target namespace).
Kernel boot log: `IP idents hash table entries: 16384 (order: 5, 131072 bytes, linear)`

| Touched sources (N) | Observers A/B | Triples with a sample source | A stepped by 2 | Control triples | A stepped by 2 (control) | Extra from sharing |
|---|---|---|---|---|---|---|
| 10 | per_dest | 5,000 | 18.6% | 5,000 | 18.72% | -0.12 pts |
| 100 | per_dest | 5,000 | 18.72% | 5,000 | 17.06% | 1.66 pts |
| 1,000 | per_dest | 5,000 | 16.46% | 5,000 | 14.76% | 1.7 pts |
| 10,000 | per_dest | 5,000 | 19.18% | 5,000 | 18.0% | 1.18 pts |
| 100,000 | per_dest | 5,000 | 18.08% | 5,000 | 17.5% | 0.58 pts |

A global counter would make A step by 2 in almost every triple with a sample source (extra near 100 points). A per-destination (hashed) counter gives the same small rate with and without a sample source (extra near 0), whatever N is.

Positive control (middle packet sent from A itself, so the counter is shared by definition): A stepped by 2 in 100.0% of 1,000 triples, against 11.5% in the control.
