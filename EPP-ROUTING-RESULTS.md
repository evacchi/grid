# Grid site routing through the llm-d EPP: work and results

Goal: stop duplicating llm-d's endpoint picker (EPP) in Grid's
`grid_site_route`. Grid keeps policy and dials the sites; the EPP only
ranks the sites Grid allows.

```text
grid-gateway                                   EPP (sidecar, loopback)
  feed thread: POST /v1/snapshots  ----------->  every site + its load, 1/s
  per request: POST /v1/classify/<path>  ----->  allowed sites only
               <------------------------------  ranked sites, outcomeId
  dials the site itself
  on 2xx headers: POST /v1/outcomes/{id}  ---->  EPP stores the prefix
```

Grid still decides where a request may go: admission, sovereignty,
selection group, health, silence, fullness, shedding, stored-state pins.
Without a usable answer (error, timeout, unknown site, EPP down) Grid
picks the site as before. Off unless the filter has an `epp` block.

## Branches (local, not pushed)

### llm-d-router `feat/external-scheduling`

Based on main `44990d77`. Every commit signed off.

| Commit | Change |
|---|---|
| `61784e53` | classify endpoint |
| `8ba50b80` | snapshot ingest |
| `830a373e` | screen requests to allowed endpoints |
| `577d84aa` | report the outcome of a classified request |
| `33801eec` | keep fractional and cleared snapshot metrics |
| `1f950d5e` | keep only the longest prefix match sticky (`deepestOnly`) |
| `44ec716e` | docs: `docs/external_scheduling.md` |
| `d87b7440` | snapshot `address`/`port` optional (both or neither) |

Checks: `make presubmit`, golangci-lint (0 issues), full
`go test -race ./cmd/... ./pkg/...`, `make verify-helm-charts`.
Not run: Kubernetes e2e.

Suggested upstream split: deepestOnly; snapshot ingest + fixes +
optional address; classify; screener; outcome; docs.

### grid `feat/epp-site-routing`

Commit `b1b51220` `feat(gateway): rank sites with an llm-d EPP`.

- `ai-grid-filters/src/epp.rs`: settings (loopback only, 50 ms timeout,
  1 s push), client, feed thread, `grid_route_epp_calls_total{call,result}`.
- `route.rs`: ask the EPP, validate the answer, fall back, report outcome
  on success only.
- `signals/llm_d.rs`: pool load sent in the snapshot.
- Docs: `docs/site-selection.md`, `docs/reference/metrics.md`.
- Tests: unit tests, `tests/epp_routing.rs` (stub EPP: refuses, hangs,
  gone, disallowed site; real EPP behind `GRID_TEST_EPP_BIN`).

Checks: `make gateway-lint`, full gateway test suite (twice), real-EPP
test (3/3). The gateway's `cargo doc -D warnings` fails on `main` too
(`pin.rs:230`, unresolved `pinned_body`); not touched.

## Kind test

Setup: repo topology `grid-llmd-pool-metrics` (two kind clusters, each
with Grid operator, pool EPP, simulators, provider gateway, mTLS relay),
plus the Grid gateway in pool-a with the new EPP as a sidecar
(`doc.yaml` config from `docs/external_scheduling.md`). Images built
from source: operator, gateway, overlay-sync, EPP, Praxis AI `v0.7.0`
(debug; published images have no arm64 build).

### Functional checks

| Check | Result |
|---|---|
| EPP ranks both sites | new conversations split 22/18; 34 of 40 turns kept their site |
| pool-b KV 60%, no queue | 14 of 30 new conversations to pool-b (scoring predicts ~41%) |
| pool-b queue 9 | all traffic to pool-a, but by Grid's full rule, not the EPP |
| EPP address dead (live reload) | all requests served by Grid's own picking |
| EPP address restored | EPP ranks again within a second |

### Grid's own picking vs EPP

Simulators: one per site, real KV cache, 1 ms prefill per uncached
token, 10 ms per output token, 4 request slots. Cached prompt: first
token ~0.1 s; uncached 1500-token prompt: ~1.75 s. Each run: caches
cleared, same conversations replayed. 3 runs per mode. 0 errors in 1,200
requests.

Moderate: 12 conversations, 10 turns, 150 words/turn, ~1 s think.

| | Grid's own | EPP |
|---|---|---|
| Turns that changed site | 7–15% | 0% |
| Mean time to first token | 0.25–0.27 s | 0.22 s |
| p99 | 0.65–0.83 s | 0.47 s |

Heavy: 28 conversations against 8 slots (both sites overloaded).

| | Grid's own | EPP |
|---|---|---|
| Turns that changed site | 35–45% | 23–28% |
| Median | 1.12–1.68 s | 0.65–1.14 s |
| Mean | 1.93–2.21 s | 1.85–1.97 s |
| p99 | 9.0–11.4 s | 10.5–11.5 s |

Reading: the EPP keeps conversations where their prompt is cached, so
it avoids repeated prefills. Under overload, queueing dominates and
neither can add capacity. Keeping conversations still can split them
unevenly (one moderate run: 80/40).

Limits: 3 runs, simulated servers, two sites, one gateway replica,
default EPP config, debug provider proxy in both modes.

## Findings

1. **Grid's full rule pre-empts the EPP's load logic.** Grid marks a
   site full at about one waiting request per server and stops offering
   it. The EPP moves a conversation only when its site's queue leads by
   about 2. Align the two before relying on the EPP for load.
2. **Grid's own affinity loses short conversations.** With the EPP down,
   46% of turns changed site on short conversations.
3. **Operator publishes one candidate after a gateway restart.** The
   serving ConfigMap briefly held only pool-a; the gateway ran ~90 s on
   one site. Pre-existing operator behaviour.
4. **Snapshot needed placeholder addresses.** Fixed by `d87b7440`.

## Open

- Helm chart: render the `epp` block and the EPP sidecar.
- Real model servers and more than two sites.
- Remove Grid's own picking only after that comparison; it is the
  fallback today, so the change adds code for now.
- Not done: upstream PRs, port access control on the EPP API, the EPP
  `/metrics` name clash on main.
