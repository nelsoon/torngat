# #157 follow-up: the API's key checks in flight per address, 2026-12-19

Criterion (lab plan 12.56; spec of the change): (1) the load tool at its defaults (32 creates and
16 joins at once) from one address, creates and provisioning together: no `429`; (2) valid
requests at once from one address: those over 128 in flight get the in-flight `429` (its own
message, `Retry-After: 1`), their connection kept, nothing counted, the rest succeed; (3) bad
keys in parallel from one address: the source is held back after its refusals, no more than 137
keys judged in the window.
Commit: `3559121c` (#498's branch, `apiserver/auth-inflight`, merged with main at `cb6281f3`),
release build. For comparison, main before it (`5987cc28`).
Setup: one controller (as in [2026-12-19-158-budget-evidence.md](2026-12-19-158-budget-evidence.md)),
its store of about 64,000 instances and 5,800 nodes; requests to its network API listener.
Items 1 and 2b from one load generator (one address); items 2a, 2c and 3 from the controller's
own machine through the network listener (one address), with a small Python client: one process
per connection, each connection opened first, then every request sent at the same instant.

| Item | Parameter | Numbers |
|------|-----------|---------|
| 1, main (`5987cc28`) | 300 joins (16 at once) and 3,000 creates (32 at once) together | **882 creates `429`** "too many failed authentications" (29 %); the provisioning failed (joins refused `429`) |
| 1 | 1,000 joins (16 at once) and 10,000 creates (32 at once) together | **no `429`**: 1,000 joined in 1.9 s, 10,000 created (p99 16 ms) |
| 1, more | 1,000 joins (16) and two create runs of 32 at once (64 + 16 in flight) | no `429`: 1,000 joined, 10,000 created |
| 2, main | 200 valid requests at once | 11 `429` "too many failed authentications", no `Retry-After`, connection closed |
| 2a | 200 valid requests at once | all 200 succeeded (the checks did not overlap 128 deep) |
| 2b | the load tool, 5,000 creates at 200 in flight | 4,685 created, **315 `429`** (the tool does not retry) |
| 2c | 400 valid requests at once | 318 succeeded, **82 `429`** "too many requests from this address are being authenticated at once: retry", **`Retry-After: 1`**; each of the 82 sent again on its own connection 1.1 s later: **82 succeeded** (connection kept, nothing counted) |
| 3 | 200 processes with a key the cluster does not hold, 75 s | **10 keys judged** (`401`) in the 60 s from the first refusal, 10 more after it; 191,543 answers `429` "too many failed authentications"; no in-flight `429`; a valid request from the same address after the window succeeded |

Verdict: **holds.** At the load tool's defaults from one address nothing is refused (main
refused 29 % of the creates and failed the joins). Over the cap, the in-flight `429` has its own
message and `Retry-After: 1`, keeps the connection, counts nothing, and the retry passes. Bad keys
from one address: 10 judged in the window, under the bound of 137.

Notes:
- 200 requests at once from the Python client did not reach the cap: the key check is short on
  an idle single controller, so fewer than 128 overlapped. 400 at once, and the load tool at 200
  in flight, did. The exact number in flight was not observed, only the answers.
- Item 3 reached 10 judged keys, not the bound: the processes' requests did not overlap enough to
  have many checks in flight when the tenth refusal came. It shows the bound holds; it does not
  show how close to 137 the worst case comes.
