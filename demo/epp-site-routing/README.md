# Demo: Grid site routing with an llm-d EPP

Two Grid gateways in the same site carry the same kind of traffic to two sites.
One asks an llm-d EPP, running beside it, which site to use. The other picks
sites itself, as Grid does today. The page shows every turn of every
conversation, which site served it, whether the site had the prompt cached, and
how long the first token took.

```
                     pool-a                                          pool-b
 demo  --+--> grid-epp-gateway [praxis | site-epp] --+--mTLS-->  provider-gateway -> vcr-1
 server  |                                           |
         +--> grid-own-gateway [praxis] -------------+-------->  provider-gateway -> vcr-1
                                                         (pool-a's own)
```

Grid still decides which sites a request may use (sovereignty, health, full
sites). The EPP only ranks those, from Grid's per-site load and its own prefix
index. If it does not answer within 50 ms, the gateway picks the site itself.

Each site runs one llm-d inference simulator with a real KV cache: 4 requests at
a time, 1 ms of prefill per uncached prompt token, 10 ms per output token. A
conversation that changes site pays the prefill again.

## Run

Needs Docker (or Podman), kind, kubectl, helm, Go 1.26 and Python 3.

```console
./setup.sh                    # ~10 minutes; prints the next command
go run . --kubeconfig <kubeconfig> --prefix <prefix>
```

Open <http://127.0.0.1:8095> and press Start.

`setup.sh` uses these local images; set the variables to use other tags:

| Variable | Default | Built from |
|---|---|---|
| `OPERATOR_IMAGE` | `grid-operator:dev` | this branch, `crates/operator` |
| `GRID_GATEWAY_IMAGE` | `grid-gateway:dev` | this branch, `crates/gateway` |
| `OVERLAY_SYNC_IMAGE` | `grid-overlay-sync:dev` | this branch, `crates/grid-overlay-sync` |
| `PRAXIS_IMAGE` | `praxis-ai:dev` | Praxis AI v0.7.0 (a debug build works) |
| (fixed) | `grid-site-epp:dev` | llm-d-router branch `feat/external-scheduling`, `cmd/epp` |

## Things to try

- **Watch it settle.** Solid squares are turns whose prompt the site already
  held. A bar before a square marks a conversation that moved site.
- **Pause the EPP.** It is stopped with `SIGSTOP`. Its gateway keeps
  serving, picking sites itself after the 50 ms timeout ("Grid picked itself"
  climbs). Resume it and the EPP is back within a second.
- **Empty a site's cache.** This restarts the site's server. In-flight turns
  there fail, and its conversations prefill again.
- **Add conversations** past the 8 that both sites can run at once. Queues
  build. Keeping a conversation where its prompt is cached then competes with
  spreading the load.

## What it shows, and what it does not

- Both gateways keep conversations on their site at light load; the EPP moves
  fewer of them.
- Under overload, Grid marks a site full once roughly one request per slot
  waits, before the EPP's queue scorer would move anything. Then both gateways
  send new turns to the other site together, and the load swings between sites.
  That comes from Grid's full-site rule, not from the EPP.
- The two gateways share the same servers, so each one's traffic affects the
  other's waits. Compare them over a minute or more, not turn by turn.

## Files

| File | |
|---|---|
| `main.go` | Port-forwards, load, metrics poller, controls, event stream |
| `index.html`, `app.js`, `style.css` | The page; no build step |
| `cluster.py` | Adds the gateways and servers to the harness's clusters |
| `epp-config.yaml` | The EPP's plugins: allowed sites, prefix affinity, queue and KV-cache scores |
| `setup.sh` | Clusters from scratch |
